<?php

namespace API\Modules\DataServices\Managers;

use API\Modules\DataServices\Models\DataServiceAccessCredential;
use DomainException;
use JsonException;
use RuntimeException;

class DataServiceAccessPolicyDeployer
{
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

        $script = file_get_contents(__DIR__ . "/../Scripts/deploy-wot-policies.py");
        if ($script === false) {
            throw new RuntimeException("Unable to read the WoT policy deployment script");
        }
        array_push($command, "--", $host, "python3 -c " . escapeshellarg($script));
        $this->runDeployment($command, json_encode([
            "settings" => $settings,
            "policies" => $policies,
        ], JSON_THROW_ON_ERROR));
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
            "package" => $packageName,
            "policy" => $comment . "\npackage " . $packageName . "\n" . $rules,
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

    private function runDeployment(array $command, string $payload): void
    {
        $input = tmpfile();
        $output = tmpfile();
        $errors = tmpfile();

        try {
            if (!$input || !$output || !$errors || fwrite($input, $payload) !== strlen($payload)) {
                throw new RuntimeException("Unable to prepare the WoT policy deployment");
            }
            rewind($input);
            $process = proc_open($command, [$input, $output, $errors], $pipes);
            if (!is_resource($process)) {
                throw new RuntimeException("Unable to start the WoT policy deployment");
            }
            $status = proc_close($process);
            if ($status === 3) {
                rewind($output);
                throw new DomainException(trim(stream_get_contents($output)), 409);
            }
            if ($status !== 0) {
                rewind($errors);
                error_log(trim(stream_get_contents($errors)));
                throw new RuntimeException("The WoT policy deployment failed");
            }
        } finally {
            foreach ([$input, $output, $errors] as $stream) {
                if (is_resource($stream)) {
                    fclose($stream);
                }
            }
        }
    }
}
