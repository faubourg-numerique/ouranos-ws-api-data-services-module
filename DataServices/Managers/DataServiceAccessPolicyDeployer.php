<?php

namespace API\Modules\DataServices\Managers;

use API\Modules\DataServices\Models\DataServiceAccessCredential;
use DomainException;
use JsonException;
use Phar;
use PharData;
use RuntimeException;
use stdClass;
use Symfony\Component\Yaml\Yaml;
use Throwable;

class DataServiceAccessPolicyDeployer
{
    private const UUID_PATTERN = '/\A[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z/';

    private array $sshPipes = [];

    public function deploy(array $credentials): void
    {
        $policies = [];
        foreach ($credentials as $credential) {
            if ($credential->credentialType === "Rego" && $credential->serviceType === "WoT") {
                $policies[] = $this->preparePolicy($credential);
            }
        }
        if (!$policies) {
            throw new DomainException("Publish a Rego WoT policy before deploying this data service access");
        }

        $host = $_ENV["WOT_SERVER_HOST"] ?? "";
        $username = $_ENV["WOT_SERVER_USERNAME"] ?? "";
        if (!$host || !$username) {
            throw new RuntimeException("Configure the WoT server SSH host and username");
        }

        $settings = [];
        foreach ([
            "authDirectory" => "WOT_SERVER_AUTH_DIRECTORY",
            "apisixConfigPath" => "WOT_APISIX_CONFIG_PATH",
            "policiesDirectory" => "WOT_OPA_POLICIES_DIRECTORY",
            "composePath" => "WOT_DOCKER_COMPOSE_PATH",
            "oidcDiscoveryUrl" => "WOT_OIDC_DISCOVERY_URL",
            "opaUrl" => "WOT_OPA_URL",
            "opaBinaryPath" => "WOT_OPA_BINARY_PATH",
            "upstreamHost" => "WOT_UPSTREAM_HOST",
        ] as $setting => $variable) {
            $value = $_ENV[$variable] ?? "";
            if ($value === "") {
                throw new RuntimeException("Configure {$variable} for WoT policy deployment");
            }
            $settings[$setting] = $value;
        }

        $command = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no",
            "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=10",
            "-o", "ServerAliveCountMax=3",
            "-l", $username,
        ];
        if (!empty($_ENV["WOT_SERVER_PRIVATE_KEY_PATH"])) {
            array_push($command, "-o", "IdentitiesOnly=yes", "-i", $_ENV["WOT_SERVER_PRIVATE_KEY_PATH"]);
        }
        if (!empty($_ENV["WOT_SERVER_KNOWN_HOSTS_PATH"])) {
            array_push($command, "-o", "UserKnownHostsFile=" . $_ENV["WOT_SERVER_KNOWN_HOSTS_PATH"]);
        }

        // Keep one shell under the deployment lock until the last SSH command completes.
        $readyMarker = "ouranos-wot-ready-" . bin2hex(random_bytes(16));
        $shell = <<<'SHELL'
result=$(mktemp) || exit 1
trap 'rm -f -- "$result"' EXIT
printf '\n%s\n' "$1"
sh -s "$result"
SHELL;
        $lockPath = $this->resolvePath($settings["authDirectory"], ".deploy-wot-policies.lock");
        $lockCommand = ["flock", "-n", "-E", "3", "--", $lockPath, "sh", "-c", $shell, "sh", $readyMarker];
        array_push($command, "--", $host, $this->shellCommand($lockCommand));
        $this->runDeployment($command, $settings, $policies, $readyMarker);
    }

    private function preparePolicy(DataServiceAccessCredential $credential): array
    {
        if (!preg_match('/\Aurn:ngsi-ld:DataServiceAccessCredential:([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\z/i', $credential->id, $matches)) {
            throw new DomainException("The data service access credential must have a UUID");
        }
        $uuid = strtolower($matches[1]);
        $packageName = "wot_" . str_replace("-", "_", $uuid);
        $policy = $credential->serializedCredential;
        if (!is_string($policy)) {
            throw new DomainException("The Rego policy must be a string");
        }

        $prefix = DataServiceAccessPolicyGenerator::WOT_ROUTES_COMMENT;
        [$comment, $package, $rules] = array_pad(explode("\n", $policy, 3), 3, "");
        if (!str_starts_with($comment, $prefix) || rtrim($package, "\r") !== "package system" || !$rules) {
            throw new DomainException("Publish the Rego WoT policy again to add the deployment information");
        }

        try {
            $routes = json_decode(substr($comment, strlen($prefix)), false, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new DomainException("Invalid route metadata in the Rego WoT policy", 0, $exception);
        }
        if (!is_array($routes)) {
            throw new DomainException("Invalid route metadata in the Rego WoT policy");
        }
        foreach ($routes as $route) {
            $uri = $route->uri ?? null;
            $port = $route->port ?? null;
            if (!is_string($uri) || !$this->isObjectUri($uri) ||
                !is_int($port) || $port < 1 || $port > 65535 ||
                !in_array($route->scheme ?? null, ["http", "https"], true)) {
                throw new DomainException("Invalid object URI, port or scheme in the Rego WoT policy");
            }
        }

        return [
            "uuid" => $uuid,
            "policy" => "package " . $packageName . "\n" . $rules,
            "routes" => $routes,
        ];
    }

    private function isObjectUri(string $uri): bool
    {
        if (!str_starts_with($uri, "/") || !str_ends_with($uri, "/*")) {
            return false;
        }
        $path = substr($uri, 1, -2);
        return !array_intersect(explode("/", $path), ["", ".", ".."]) &&
            strpbrk($path, "*?#%\\") === false && preg_match('/[[:cntrl:]]/u', $path) === 0;
    }

    private function runDeployment(array $command, array $settings, array $policies, string $readyMarker): void
    {
        $errors = tmpfile();
        if ($errors === false) {
            throw new RuntimeException("Unable to prepare the WoT policy deployment");
        }
        $process = null;
        try {
            if (!function_exists("yaml_parse") || !class_exists(Yaml::class)) {
                throw new RuntimeException("Enable the YAML extension and install Symfony YAML in the Ouranos WS API runtime");
            }
            $process = proc_open($command, [["pipe", "r"], ["pipe", "w"], $errors], $this->sshPipes);
            if (!is_resource($process)) {
                throw new RuntimeException("Unable to start the WoT policy deployment");
            }
            if (!$this->waitForRemoteReady($readyMarker)) {
                if ($this->closeRemoteSession($process) === 3) {
                    throw new DomainException("Another WoT deployment is in progress", 409);
                }
                throw new RuntimeException("Unable to open the WoT deployment session");
            }
            $this->deployOnWoTServer($settings, $policies);
            if ($this->closeRemoteSession($process) !== 0) {
                throw new RuntimeException("The WoT deployment session ended unsuccessfully");
            }
        } catch (DomainException $exception) {
            throw $exception;
        } catch (Throwable $exception) {
            rewind($errors);
            error_log(trim($exception->getMessage() . "\n" . stream_get_contents($errors)));
            throw new RuntimeException("The WoT policy deployment failed", 0, $exception);
        } finally {
            $this->closeRemoteSession($process);
            fclose($errors);
        }
    }

    private function closeRemoteSession($process): int
    {
        foreach ($this->sshPipes as $pipe) {
            fclose($pipe);
        }
        $this->sshPipes = [];
        return is_resource($process) ? proc_close($process) : 0;
    }

    private function waitForRemoteReady(string $readyMarker): bool
    {
        while (($line = fgets($this->sshPipes[1], 4096)) !== false) {
            if (rtrim($line, "\r\n") === $readyMarker) {
                return true;
            }
        }
        return false;
    }

    private function readRemoteResponse(): ?array
    {
        $stream = $this->sshPipes[1];
        $header = fgets($stream);
        if ($header === false) {
            return null;
        }
        if (!preg_match('/\A([0-9]+) +([0-9]+)\n\z/', $header, $match)) {
            throw new RuntimeException("Invalid response from the WoT deployment session");
        }
        $output = "";
        $length = (int) $match[2];
        while (strlen($output) < $length) {
            $chunk = fread($stream, min(65536, $length - strlen($output)));
            if ($chunk === false || $chunk === "") {
                throw new RuntimeException("Incomplete response from the WoT deployment session");
            }
            $output .= $chunk;
        }
        return [(int) $match[1], $output];
    }

    private function shellCommand(array $arguments): string
    {
        return implode(" ", array_map(static fn(string $argument): string => "'" . str_replace("'", "'\\''", $argument) . "'", $arguments));
    }

    private function executeRemote(array|string $command, ?string $input = null): array
    {
        $command = is_array($command) ? $this->shellCommand($command) : $command;
        if ($input !== null) {
            $command = "printf '%s' '" . base64_encode($input) . "' | base64 -d | " . $command;
        }
        // Frame the exit status and byte count separately from stdout, including binary data.
        $request = "{\n{$command}\n} </dev/null >\"\$1\"\n" .
            'printf \'%s %s\n\' "$?" "$(wc -c < "$1")"' . "\n" .
            'cat -- "$1"' . "\n";

        for ($offset = 0, $length = strlen($request); $offset < $length; $offset += $written) {
            $written = @fwrite($this->sshPipes[0], substr($request, $offset, 65536));
            if ($written === false || $written === 0) {
                throw new RuntimeException("Unable to send a command to the WoT server");
            }
        }
        return $this->readRemoteResponse() ?? throw new RuntimeException("The WoT deployment session was disconnected");
    }

    private function deployOnWoTServer(array $settings, array $credentials): void
    {
        $authDirectory = $settings["authDirectory"];
        $configPath = $this->resolvePath($authDirectory, $settings["apisixConfigPath"]);
        $policiesDirectory = $this->resolvePath($authDirectory, $settings["policiesDirectory"]);
        $composePath = $this->resolvePath($authDirectory, $settings["composePath"]);
        $compose = ["docker", "compose", "-f", $composePath];
        $restart = ["timeout", "--signal=KILL", "30s", ...$compose, "restart", "apisix"];

        $configuration = $this->parseConfiguration($this->readFile($configPath));
        $policies = [];
        foreach ($credentials as $credential) {
            $policies[$this->policyPath($policiesDirectory, $credential["uuid"])] = $credential["policy"];
        }
        $this->updateRoutes($configuration, $settings, $credentials, $policiesDirectory, $policies);
        $newConfig = Yaml::dump($configuration, 12, 2,
            Yaml::DUMP_OBJECT_AS_MAP | Yaml::DUMP_EMPTY_ARRAY_AS_SEQUENCE | Yaml::DUMP_MULTI_LINE_LITERAL_BLOCK
        ) . "#END\n";

        $this->checkPolicies($compose, $settings["opaBinaryPath"], $policiesDirectory, $policies);
        $changes = [...$policies, $configPath => $newConfig];
        $originals = [];
        foreach (array_keys($changes) as $path) {
            $originals[$path] = $this->pathExists($path) ? $this->readFile($path) : null;
        }

        $written = [];
        $restartAttempted = false;
        try {
            foreach ($changes as $path => $content) {
                if ($originals[$path] !== $content) {
                    $this->writeFile($path, $content);
                    $written[] = $path;
                }
            }
            $restartAttempted = true;
            $this->runCommand($restart);
        } catch (Throwable $exception) {
            foreach (array_reverse($written) as $path) {
                if ($originals[$path] === null) {
                    $this->runCommand(["rm", "--", $path]);
                } else {
                    $this->writeFile($path, $originals[$path]);
                }
            }
            if ($restartAttempted) {
                $this->runCommand($restart);
            }
            throw $exception;
        }
    }

    private function parseConfiguration(string $content): stdClass
    {
        // LibYAML represents maps and sequences as arrays. Mark maps while keeping
        // them as arrays so that LibYAML can still resolve YAML merge keys.
        $mapMarker = "\0wot-map-" . bin2hex(random_bytes(8));
        $decodePhp = ini_set("yaml.decode_php", "0");
        if ($decodePhp === false) {
            throw new RuntimeException("Unable to disable PHP object decoding for apisix.yaml");
        }
        try {
            $configuration = yaml_parse($content, 0, $documents, [
                YAML_MAP_TAG => static fn(array $map): array => [$mapMarker => true] + $map,
                // Match the previous loader's boolean tokens. Single-letter values are strings.
                YAML_BOOL_TAG => static fn(string $value): bool|string => match (strtolower($value)) {
                    "y", "n" => $value,
                    "false", "no", "off", "", "0" => false,
                    default => true,
                },
            ]);
        } finally {
            ini_set("yaml.decode_php", $decodePhp);
        }
        if ($documents !== 1 || !is_array($configuration) || !isset($configuration[$mapMarker])) {
            throw new RuntimeException("Invalid apisix.yaml");
        }
        return $this->restoreYamlMaps($configuration, $mapMarker);
    }

    private function restoreYamlMaps(mixed $value, string $mapMarker, int $depth = 0): mixed
    {
        if (!is_array($value)) {
            return $value;
        }
        if ($depth >= 512) {
            throw new RuntimeException("Invalid nesting in apisix.yaml");
        }
        $isMap = isset($value[$mapMarker]);
        unset($value[$mapMarker]);
        $value = array_map(fn(mixed $child): mixed => $this->restoreYamlMaps($child, $mapMarker, $depth + 1), $value);
        return $isMap ? (object) $value : $value;
    }

    private function resolvePath(string $directory, string $path): string
    {
        return str_starts_with($path, "/") ? $path : rtrim($directory, "/") . "/" . $path;
    }

    private function policyPath(string $directory, string $name): string
    {
        return $this->resolvePath($directory, $name . ".rego");
    }

    private function routeDigest(string $uri): string
    {
        return substr(hash("sha256", $uri), 0, 16);
    }

    private function routePackage(string $uri): string
    {
        return "wot_route_" . $this->routeDigest($uri);
    }

    private function credentialPackage(string $uuid): string
    {
        return "wot_" . str_replace("-", "_", $uuid);
    }

    private function buildRoute(array $settings, string $uri, string $scheme, int $port): stdClass
    {
        return (object) [
            "id" => "wot-route-" . $this->routeDigest($uri),
            "uri" => $uri,
            "plugin_config_id" => "wot-contract-detail-headers",
            "plugins" => (object) [
                "openid-connect" => [
                    "client_id" => "ouranos-ws-wot",
                    "discovery" => $settings["oidcDiscoveryUrl"],
                    "bearer_only" => true,
                    "use_jwks" => true,
                    "set_userinfo_header" => false,
                    "claim_validator" => ["audience" => ["match_with_client_id" => true]],
                ],
                "opa" => (object) [
                    "host" => $settings["opaUrl"],
                    "policy" => $this->routePackage($uri) . "/main",
                    "send_headers_upstream" => ["X-Contract-Detail-Ids"],
                ],
            ],
            "upstream" => (object) [
                "type" => "roundrobin",
                "scheme" => $scheme,
                "nodes" => ["{$settings['upstreamHost']}:{$port}" => 1],
            ],
        ];
    }

    private function readSharedMembers(string $policyPath, array $policies): array
    {
        $message = "Invalid membership in " . basename($policyPath);
        try {
            $content = $policies[$policyPath] ?? $this->readFile($policyPath);
        } catch (RuntimeException $exception) {
            throw new DomainException($message, 409, $exception);
        }

        $members = [];
        foreach (explode("\n", $content) as $line) {
            if (!str_starts_with($line, "allow ")) {
                continue;
            }
            if (preg_match('/\Aallow if data\.wot_([a-f0-9]{8}(?:_[a-f0-9]{4}){3}_[a-f0-9]{12})\.main\.allow == true\r?\z/', $line, $match) !== 1) {
                throw new DomainException($message, 409);
            }
            $members[str_replace("_", "-", $match[1])] = true;
        }
        if (!$members) {
            throw new DomainException($message, 409);
        }
        return $members;
    }

    private function routeMembers(stdClass $route, string $uri, string $policiesDirectory, array $policies): ?array
    {
        $routeId = $route->id ?? null;
        $opaPolicy = $route->plugins->opa->policy ?? null;
        $digest = $this->routeDigest($uri);
        $routePackage = $this->routePackage($uri);
        if ($routeId === "wot-route-{$digest}" && $opaPolicy === "{$routePackage}/main") {
            return $this->readSharedMembers($this->policyPath($policiesDirectory, $routePackage), $policies);
        }
        if (is_string($routeId) && preg_match('/\Awot-(.+)-' . $digest . '\z/', $routeId, $legacy)) {
            $uuid = $legacy[1];
            if (preg_match(self::UUID_PATTERN, $uuid) === 1 && $opaPolicy === $this->credentialPackage($uuid) . "/main") {
                return [$uuid => true];
            }
        }
        return null;
    }

    private function buildSharedPolicy(string $uri, array $members): string
    {
        $members = array_keys($members);
        sort($members, SORT_STRING);
        $package = $this->routePackage($uri);
        $references = [];
        $rules = [];
        foreach ($members as $uuid) {
            $reference = "data.{$this->credentialPackage($uuid)}";
            $references[] = "        {$reference},";
            $rules[] = "allow if {$reference}.main.allow == true";
        }
        $references = implode("\n", $references);
        $rules = implode("\n", $rules);

        return <<<REGO
        package {$package}

        import rego.v1

        default allow := false

        main := {
            "allow": allow,
            "contract_detail_ids": contract_detail_ids,
            "headers": {"X-Contract-Detail-Ids": value |
                count(contract_detail_ids) > 0
                value := concat(",", contract_detail_ids)
            },
        }

        contract_detail_ids := [id |
            some policy in [
        {$references}
            ]
            policy.main.allow == true
            some id in policy.contract_detail_ids
        ]

        {$rules}

        REGO;
    }

    private function updateRoutes(stdClass $configuration, array $settings, array $credentials, string $policiesDirectory, array &$policies): void
    {
        $routes = property_exists($configuration, "routes") ? $configuration->routes : [];
        if (!is_array($routes) || !array_is_list($routes)) {
            throw new RuntimeException("Invalid routes in apisix.yaml");
        }
        foreach ($routes as $route) {
            if (!$route instanceof stdClass) {
                throw new RuntimeException("Invalid routes in apisix.yaml");
            }
        }

        $targets = [];
        foreach ($credentials as $credential) {
            foreach ($credential["routes"] as $target) {
                $uri = $target->uri;
                $destination = [$target->scheme, $target->port];
                $targets[$uri] ??= ["destination" => $destination, "members" => []];
                if ($targets[$uri]["destination"] !== $destination) {
                    throw new DomainException("WoT route {$uri} points to more than one upstream", 409);
                }
                $targets[$uri]["members"][$credential["uuid"]] = true;
            }
        }

        foreach ($targets as $uri => $target) {
            [$scheme, $port] = $target["destination"];
            $members = $target["members"];
            $newRoute = $this->buildRoute($settings, $uri, $scheme, $port);
            $policyPath = $this->policyPath($policiesDirectory, $this->routePackage($uri));
            $matches = array_filter($routes, static function (stdClass $route) use ($newRoute, $uri): bool {
                return ($route->id ?? null) === $newRoute->id ||
                    ($route->uri ?? null) === $uri || in_array($uri, $route->uris ?? [], true);
            });

            if ($matches) {
                $index = array_key_first($matches);
                $route = $matches[$index];
                if (count($matches) !== 1 || ($route->uri ?? null) !== $uri || !empty($route->uris)) {
                    throw new DomainException("APISIX route {$uri} already exists", 409);
                }
                $previousMembers = $this->routeMembers($route, $uri, $policiesDirectory, $policies);
                if ($previousMembers === null) {
                    throw new DomainException("APISIX route {$uri} already exists", 409);
                }
                $oldNodes = $route->upstream->nodes ?? null;
                $oldUpstream = (array) ($route->upstream ?? new stdClass());
                $oldScheme = array_key_exists("scheme", $oldUpstream) ? $oldUpstream["scheme"] : "http";
                if (array_diff_key($previousMembers, $members) &&
                    ((array) $oldNodes !== $newRoute->upstream->nodes || $oldScheme !== $newRoute->upstream->scheme)) {
                    throw new DomainException("APISIX route {$uri} points to a different upstream", 409);
                }
                $members += $previousMembers;
                $routes[$index] = $newRoute;
            } else {
                if ($this->pathExists($policyPath)) {
                    $this->readSharedMembers($policyPath, $policies);
                }
                $routes[] = $newRoute;
            }

            foreach (array_keys($members) as $uuid) {
                $credentialPath = $this->policyPath($policiesDirectory, $uuid);
                if (!isset($policies[$credentialPath]) && !$this->pathExists($credentialPath, "-f")) {
                    throw new DomainException("Missing Rego policy for credential {$uuid} on route {$uri}", 409);
                }
            }
            $policies[$policyPath] = $this->buildSharedPolicy($uri, $members);
        }

        foreach ($targets as $uri => $target) {
            foreach ($routes as $route) {
                $existingUri = $route->uri ?? "";
                if ($existingUri === $uri || !str_ends_with($existingUri, "/*")) {
                    continue;
                }
                if (str_starts_with($uri, substr($existingUri, 0, -1)) || str_starts_with($existingUri, substr($uri, 0, -1))) {
                    $existingMembers = $this->routeMembers($route, $existingUri, $policiesDirectory, $policies);
                    $members = $target["members"];
                    if ($existingMembers !== null && (array_diff_key($existingMembers, $members) || array_diff_key($members, $existingMembers))) {
                        throw new DomainException("APISIX route {$uri} overlaps {$existingUri}", 409);
                    }
                }
            }
        }
        $configuration->routes = $routes;
    }

    private function readFile(string $path): string
    {
        return $this->runCommand(["cat", "--", $path]);
    }

    private function pathExists(string $path, string $test = "-e"): bool
    {
        [$status] = $this->executeRemote(["test", $test, $path]);
        if ($status > 1) {
            throw new RuntimeException("Unable to check {$path} on the WoT server");
        }
        return $status === 0;
    }

    private function writeFile(string $path, string $content): void
    {
        $directory = dirname($path);
        $permissions = $this->pathExists($path) ? rtrim($this->runCommand(["stat", "-Lc", "%a", "--", $path]), "\n") : "0644";
        $temporaryPath = rtrim($this->runCommand(["mktemp", "--", $directory . "/.wot-policy-XXXXXX"]), "\n");
        try {
            $this->runCommand("cat > " . $this->shellCommand([$temporaryPath]) . " && " .
                $this->shellCommand(["chmod", "--", $permissions, $temporaryPath]) . " && " .
                $this->shellCommand(["mv", "-fT", "--", $temporaryPath, $path]), $content);
        } finally {
            $this->runCommand(["rm", "-f", "--", $temporaryPath]);
        }
    }

    private function checkPolicies(array $compose, string $opaBinary, string $policiesDirectory, array $changes): void
    {
        $directory = sys_get_temp_dir() . "/wot-opa-" . bin2hex(random_bytes(8));
        if (!mkdir($directory, 0700)) {
            throw new RuntimeException("Unable to prepare the WoT policy bundle");
        }
        $archivePath = $directory . "/policies.tar";
        $bundlePath = $archivePath . ".gz";
        try {
            $archive = new PharData($archivePath);
            $archive->startBuffering();
            $prefix = rtrim($policiesDirectory, "/") . "/";
            if ($this->pathExists($policiesDirectory, "-d")) {
                $paths = explode("\0", $this->runCommand(["find", $prefix, "-name", "*.rego", "-xtype", "f", "-print0"]));
                sort($paths, SORT_STRING);
                foreach ($paths as $path) {
                    if ($path !== "" && !isset($changes[$path])) {
                        $archive->addFromString(substr($path, strlen($prefix)), $this->readFile($path));
                    }
                }
            }
            foreach ($changes as $path => $content) {
                $archive->addFromString(substr($path, strlen($prefix)), $content);
            }
            $archive->stopBuffering();
            $archive->compress(Phar::GZ);
            $bundle = file_get_contents($bundlePath);
            if ($bundle === false) {
                throw new RuntimeException("Unable to read the WoT policy bundle");
            }
            $this->runCommand(["timeout", "--signal=KILL", "30s", ...$compose, "exec", "-T", "opa", $opaBinary, "check", "--bundle", "/dev/stdin"], $bundle);
        } finally {
            unset($archive);
            foreach ([$bundlePath, $archivePath] as $path) {
                if (is_file($path)) {
                    unlink($path);
                }
            }
            rmdir($directory);
        }
    }

    private function runCommand(array|string $command, ?string $input = null): string
    {
        [$status, $output] = $this->executeRemote($command, $input);
        if ($status !== 0) {
            $description = is_array($command) ? implode(" ", $command) : $command;
            throw new RuntimeException("WoT deployment command failed ({$status}): {$description}");
        }
        return $output;
    }
}
