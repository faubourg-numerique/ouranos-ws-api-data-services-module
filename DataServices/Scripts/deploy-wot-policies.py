import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

import yaml


class RouteConflict(Exception):
    pass


UUID_PATTERN = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
ROUTE_MEMBERS_COMMENT = "# ouranos-ws-wot-credentials: "


def route_digest(uri):
    return hashlib.sha256(uri.encode()).hexdigest()[:16]


def route_package(uri):
    return "wot_route_" + route_digest(uri)


def credential_package(uuid):
    return "wot_" + uuid.replace("-", "_")


def build_route(settings, uri, scheme, port):
    return {
        "id": "wot-route-" + route_digest(uri),
        "uri": uri,
        "plugins": {
            "openid-connect": {
                "client_id": "ouranos-ws-wot",
                "discovery": settings["oidcDiscoveryUrl"],
                "bearer_only": True,
                "use_jwks": True,
                "set_userinfo_header": False,
                "claim_validator": {"audience": {"match_with_client_id": True}},
            },
            "opa": {"host": settings["opaUrl"], "policy": route_package(uri) + "/main"},
        },
        "upstream": {
            "type": "roundrobin",
            "scheme": scheme,
            "nodes": {f'{settings["upstreamHost"]}:{port}': 1},
        },
    }


def read_shared_members(policy_file, policies):
    try:
        content = policies[policy_file] if policy_file in policies else policy_file.read_bytes()
        first_line = content.decode().split("\n", 1)[0]
        members = json.loads(first_line.removeprefix(ROUTE_MEMBERS_COMMENT))
    except (OSError, ValueError) as error:
        raise RouteConflict(f"Invalid membership in {policy_file.name}") from error

    if not first_line.startswith(ROUTE_MEMBERS_COMMENT) or not isinstance(members, list) or not members or not all(
        isinstance(uuid, str) and UUID_PATTERN.fullmatch(uuid) for uuid in members
    ):
        raise RouteConflict(f"Invalid membership in {policy_file.name}")
    return set(members)


def route_members(route, uri, policies_directory, policies):
    route_id = route.get("id")
    opa_policy = route.get("plugins", {}).get("opa", {}).get("policy")
    digest = route_digest(uri)
    if route_id == "wot-route-" + digest and opa_policy == route_package(uri) + "/main":
        return read_shared_members(policies_directory / (route_package(uri) + ".rego"), policies)

    legacy = re.fullmatch(r"wot-(.+)-" + digest, str(route_id))
    if legacy:
        uuid = legacy[1]
        if UUID_PATTERN.fullmatch(uuid) and opa_policy == credential_package(uuid) + "/main":
            return {uuid}
    return None


def build_shared_policy(uri, members):
    members = sorted(members)
    rules = "\n".join(f"allow if data.{credential_package(uuid)}.main.allow == true" for uuid in members)
    return (
        f"{ROUTE_MEMBERS_COMMENT}{json.dumps(members)}\n"
        f"package {route_package(uri)}\n\n"
        'import rego.v1\n\n'
        'default allow := false\n\n'
        'main := {"allow": allow}\n\n'
        f"{rules}\n"
    ).encode()


def update_routes(configuration, settings, credentials, policies_directory, policies):
    routes = configuration.setdefault("routes", [])
    if not isinstance(routes, list) or not all(isinstance(route, dict) for route in routes):
        raise ValueError("Invalid routes in apisix.yaml")

    targets = {}
    for credential in credentials:
        for target in credential["routes"]:
            uri = target["uri"]
            destination = (target["scheme"], target["port"])
            existing_destination, members = targets.setdefault(uri, (destination, set()))
            if existing_destination != destination:
                raise RouteConflict(f"WoT route {uri} points to more than one upstream")
            members.add(credential["uuid"])

    for uri, ((scheme, port), members) in targets.items():
        new_route = build_route(settings, uri, scheme, port)
        policy_file = policies_directory / (route_package(uri) + ".rego")
        matches = [
            (index, route)
            for index, route in enumerate(routes)
            if route.get("id") == new_route["id"] or route.get("uri") == uri or uri in route.get("uris", [])
        ]

        if matches:
            index, route = matches[0]
            if len(matches) != 1 or route.get("uri") != uri or route.get("uris"):
                raise RouteConflict(f"APISIX route {uri} already exists")
            previous_members = route_members(route, uri, policies_directory, policies)
            if previous_members is None:
                raise RouteConflict(f"APISIX route {uri} already exists")
            old_upstream = route.get("upstream", {})
            new_upstream = new_route["upstream"]
            if previous_members - members and (
                old_upstream.get("nodes") != new_upstream["nodes"]
                or old_upstream.get("scheme", "http") != new_upstream["scheme"]
            ):
                raise RouteConflict(f"APISIX route {uri} points to a different upstream")
            members.update(previous_members)
            routes[index] = new_route
        else:
            if policy_file.exists():
                read_shared_members(policy_file, policies)
            routes.append(new_route)

        for uuid in members:
            credential_file = policies_directory / (uuid + ".rego")
            if credential_file not in policies and not credential_file.is_file():
                raise RouteConflict(f"Missing Rego policy for credential {uuid} on route {uri}")
        policies[policy_file] = build_shared_policy(uri, members)

    for uri, (_, members) in targets.items():
        for route in routes:
            existing_uri = route.get("uri", "")
            if existing_uri == uri or not existing_uri.endswith("/*"):
                continue
            if uri.startswith(existing_uri[:-1]) or existing_uri.startswith(uri[:-1]):
                existing_members = route_members(route, existing_uri, policies_directory, policies)
                if existing_members is not None and existing_members != members:
                    raise RouteConflict(f"APISIX route {uri} overlaps {existing_uri}")


def write_file(path, content):
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        temporary_path = Path(temporary.name)
        try:
            temporary.write(content)
            temporary.flush()
            os.chmod(temporary_path, mode)
            os.replace(temporary_path, path)
        finally:
            temporary_path.unlink(missing_ok=True)


def check_policies(compose, opa_binary, policies_directory, changes):
    bundle = io.BytesIO()
    with tarfile.open(fileobj=bundle, mode="w:gz") as archive:
        for path in sorted(policies_directory.rglob("*.rego")):
            if path not in changes:
                archive.add(path, arcname=path.relative_to(policies_directory))
        for path, content in changes.items():
            entry = tarfile.TarInfo(str(path.relative_to(policies_directory)))
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))

    subprocess.run(
        [*compose, "exec", "-T", "opa", opa_binary, "check", "--bundle", "/dev/stdin"],
        input=bundle.getvalue(),
        stdout=subprocess.DEVNULL,
        check=True,
        timeout=30,
    )


def deploy(settings, credentials):
    auth_directory = Path(settings["authDirectory"])
    config_path = auth_directory / settings["apisixConfigPath"]
    policies_directory = auth_directory / settings["policiesDirectory"]
    compose_path = auth_directory / settings["composePath"]
    compose = ["docker", "compose", "-f", str(compose_path)]
    restart = [*compose, "restart", "apisix"]

    with (auth_directory / ".deploy-wot-policies.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RouteConflict("Another WoT deployment is in progress") from error

        old_config = config_path.read_bytes()
        configuration = yaml.safe_load(old_config)
        if not isinstance(configuration, dict):
            raise ValueError("Invalid apisix.yaml")
        policies = {
            policies_directory / (credential["uuid"] + ".rego"): credential["policy"].encode()
            for credential in credentials
        }
        update_routes(configuration, settings, credentials, policies_directory, policies)
        new_config = (yaml.safe_dump(configuration, sort_keys=False, allow_unicode=True) + "#END\n").encode()

        check_policies(compose, settings["opaBinaryPath"], policies_directory, policies)
        changes = {**policies, config_path: new_config}
        originals = {path: path.read_bytes() if path.exists() else None for path in changes}
        written = []
        restart_attempted = False
        try:
            for path, content in changes.items():
                if originals[path] != content:
                    write_file(path, content)
                    written.append(path)
            restart_attempted = True
            subprocess.run(restart, stdout=subprocess.DEVNULL, check=True, timeout=30)
        except Exception:
            for path in reversed(written):
                if originals[path] is None:
                    path.unlink()
                else:
                    write_file(path, originals[path])
            if restart_attempted:
                subprocess.run(restart, stdout=subprocess.DEVNULL, check=True, timeout=30)
            raise


if __name__ == "__main__":
    try:
        payload = json.load(sys.stdin)
        deploy(payload["settings"], payload["policies"])
    except RouteConflict as error:
        print(str(error))
        sys.exit(3)
