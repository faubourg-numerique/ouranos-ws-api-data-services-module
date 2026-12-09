import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

import yaml


class RouteConflict(Exception):
    pass


def route_id(uuid, uri):
    digest = hashlib.sha256(uri.encode()).hexdigest()[:16]
    return f"wot-{uuid}-{digest}"


def build_route(settings, credential, target):
    return {
        "id": route_id(credential["uuid"], target["uri"]),
        "uri": target["uri"],
        "plugins": {
            "openid-connect": {
                "client_id": "ouranos-ws-wot",
                "discovery": settings["oidcDiscoveryUrl"],
                "bearer_only": True,
                "use_jwks": True,
                "set_userinfo_header": False,
                "claim_validator": {"audience": {"match_with_client_id": True}},
            },
            "opa": {"host": settings["opaUrl"], "policy": credential["package"] + "/main"},
        },
        "upstream": {
            "type": "roundrobin",
            "scheme": target["scheme"],
            "nodes": {f'{settings["upstreamHost"]}:{target["port"]}': 1},
        },
    }


def update_routes(configuration, settings, credentials):
    routes = configuration.setdefault("routes", [])
    if not isinstance(routes, list) or not all(isinstance(route, dict) for route in routes):
        raise ValueError("Invalid routes in apisix.yaml")

    for credential in credentials:
        targets = {}
        for target in credential["routes"]:
            uri = target["uri"]
            if uri in targets and targets[uri] != target:
                raise RouteConflict(f"WoT route {uri} points to more than one upstream")
            targets[uri] = target

        for target in targets.values():
            new_route = build_route(settings, credential, target)
            uri = new_route["uri"]
            index_to_update = None
            for index, existing in enumerate(routes):
                existing_policy = existing.get("plugins", {}).get("opa", {}).get("policy")
                if existing.get("id") == new_route["id"]:
                    if existing_policy != new_route["plugins"]["opa"]["policy"]:
                        raise RouteConflict(f"APISIX route ID already in use for {uri}")
                    index_to_update = index
                    continue

                existing_uris = existing.get("uris", [])
                if existing.get("uri"):
                    existing_uris = [existing["uri"], *existing_uris]
                for existing_uri in existing_uris:
                    if existing_uri == uri:
                        raise RouteConflict(f"APISIX route {uri} already exists")
                    if (
                        str(existing.get("id", "")).startswith("wot-")
                        and existing_policy != new_route["plugins"]["opa"]["policy"]
                        and existing_uri.endswith("/*")
                        and (uri.startswith(existing_uri[:-1]) or existing_uri.startswith(uri[:-1]))
                    ):
                        raise RouteConflict(f"APISIX route {uri} overlaps {existing_uri}")

            if index_to_update is None:
                routes.append(new_route)
            else:
                routes[index_to_update] = new_route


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
        update_routes(configuration, settings, credentials)
        new_config = (yaml.safe_dump(configuration, sort_keys=False, allow_unicode=True) + "#END\n").encode()

        policies = {
            policies_directory / (credential["uuid"] + ".rego"): credential["policy"].encode()
            for credential in credentials
        }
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
