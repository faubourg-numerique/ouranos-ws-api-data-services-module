<?php

namespace API\Modules\DataServices\Managers;

use API\Enums\NgsiLdAttributeType;
use API\Managers\EntityManager;
use API\Models\Entity;
use API\Modules\DataServices\Exceptions\PolicyException;
use API\Modules\DataServices\Models\DataServiceAccess;
use API\Modules\DSC\Managers\ContractDetailManager;
use DomainException;

class DataServiceAccessPolicyGenerator
{
    const WOT_ROUTES_COMMENT = "# ouranos-ws-wot-routes: ";

    private PolicyReferenceManager $references;
    private ContractDetailManager $contractDetailManager;
    private DataServiceActionManager $dataServiceActionManager;
    private DataServicePropertyManager $dataServicePropertyManager;
    private DataActionManager $dataActionManager;

    public function __construct(EntityManager $entityManager)
    {
        $this->references = new PolicyReferenceManager($entityManager);
        $this->contractDetailManager = new ContractDetailManager($entityManager);
        $this->dataServiceActionManager = new DataServiceActionManager($entityManager);
        $this->dataServicePropertyManager = new DataServicePropertyManager($entityManager);
        $this->dataActionManager = new DataActionManager($entityManager);
    }

    public function generateRego(DataServiceAccess $dataServiceAccess, ?EntityManager $woTEntityManager, ?array $details = null): string
    {
        // An explicitly empty snapshot revokes the last grant without querying the WoT broker.
        if ($details === []) {
            return $this->buildRego($dataServiceAccess->id, "", [], []);
        }

        $role = $this->references->read($dataServiceAccess, "hasRole", "Role");
        if (!$role->name) {
            throw new PolicyException("ROLE_NAME_MISSING", ["roleId" => $role->id, "dataServiceAccessId" => $dataServiceAccess->id]);
        }

        [$type, $actions, $properties, $actionIds, $propertyIds] = $this->readDataService($dataServiceAccess);
        $resources = $this->readWoTResources($dataServiceAccess->hasDataService, $actions, $properties, $actionIds, $propertyIds);
        $entities = null;
        $objectsByScope = [];
        $permissions = [];
        $routes = [];
        foreach ($this->readContracts($dataServiceAccess, $details) as [$contract, $detail]) {
            if (!$detail->scopeEntity) {
                throw new PolicyException("CONTRACT_DETAIL_SCOPE_MISSING", ["contractDetailId" => $detail->id, "contractId" => $contract->id]);
            }
            if (!$resources) {
                continue;
            }

            $entities ??= PolicyException::attempt("WOT_ENTITIES_READ_FAILED", [
                "typeId" => $type->id, "typeName" => $type->name, "contextBrokerId" => $woTEntityManager->getContextBrokerId(),
                "dataServiceAccessId" => $dataServiceAccess->id, "contractDetailId" => $detail->id, "contractId" => $contract->id
            ], fn () => $woTEntityManager->readMultiple(type: $type->name));
            $objects = $objectsByScope[$detail->scopeEntity] ??= $this->readScopedWoTObjects($entities, $detail->scopeEntity);
            foreach ($objects as [$objectPath, $scheme, $port]) {
                $uri = $objectPath . "/*";
                $routes[$uri . "|" . $scheme . "|" . $port] = [
                    "uri" => $uri,
                    "port" => $port,
                    "scheme" => $scheme,
                ];
            }
            foreach ($resources as [$name, $resource, $methods]) {
                $paths = [];
                foreach ($objects as [$objectPath, , , $entity]) {
                    if ($entity->propertyExists($name)) {
                        $path = "{$objectPath}/{$resource}/{$name}";
                        $paths[$path] = $path;
                    }
                }
                if ($paths) {
                    $permissions[] = [
                        "contractDetailId" => $detail->id,
                        "paths" => array_values($paths),
                        "methods" => $methods,
                        "validFromTime" => $contract->validFromTime,
                        "validToTime" => $contract->validToTime,
                    ];
                }
            }
        }

        return $this->buildRego($dataServiceAccess->id, $role->name, $routes, $permissions);
    }

    private function buildRego(string $dataServiceAccessId, string $name, array $routes, array $permissions): string
    {
        try {
            $component = "routes";
            $routesComment = self::WOT_ROUTES_COMMENT . json_encode(array_values($routes), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            $component = "permissions";
            $regoPermissions = json_encode($permissions, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
            $component = "role name";
            $roleName = json_encode($name, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (\JsonException $exception) {
            throw new PolicyException("REGO_ENCODING_FAILED", compact("component", "dataServiceAccessId"), $exception);
        }
        return <<<REGO
        {$routesComment}
        package system

        import rego.v1

        default allow := false

        main := {"allow": allow}

        permissions := {$regoPermissions}

        allow if count(matching_permissions) > 0

        contract_detail_ids := [matching_permission.contractDetailId |
            some matching_permission in matching_permissions
        ]

        matching_permissions := [permission |
            access_token := input.request.headers["x-access-token"]
            [_, payload, _] := io.jwt.decode(access_token)
            roles := payload.resource_access["ouranos-ws-wot"].roles
            is_array(roles)
            {$roleName} in roles
            now := time.now_ns() / 1000000000
            some permission in permissions
            now >= permission.validFromTime
            now < permission.validToTime
            input.request.method in permission.methods
            input.request.path in permission.paths
        ]

        REGO;
    }

    private function readScopedWoTObjects(array $entities, string $scopeEntityId): array
    {
        $objects = [];
        foreach ($entities as $entity) {
            if (!$this->hasRelationshipTo($entity, $scopeEntityId)) {
                continue;
            }

            $wotUrl = $entity->getProperty("wotUrl");
            $url = is_string($wotUrl) ? parse_url($wotUrl) : false;
            $scheme = strtolower($url["scheme"] ?? "");
            if (empty($url["host"]) || !in_array($scheme, ["http", "https"], true)) {
                continue;
            }

            $path = rtrim($url["path"] ?? "", "/");
            $segments = array_map("rawurldecode", explode("/", substr($path, 1)));
            $objectPath = "/" . implode("/", $segments);
            if (!str_starts_with($path, "/") ||
                array_intersect($segments, ["", ".", ".."]) ||
                array_filter($segments, fn (string $segment) => str_contains($segment, "/")) ||
                strpbrk($objectPath, "*?#%\\") !== false || preg_match('/[[:cntrl:]]/u', $objectPath) !== 0) {
                continue;
            }

            $port = $url["port"] ?? ($scheme === "https" ? 443 : 80);
            if ($port >= 1 && $port <= 65535) {
                $objects[] = [$objectPath, $scheme, $port, $entity];
            }
        }
        return $objects;
    }

    private function hasRelationshipTo(Entity $entity, string $scopeEntityId): bool
    {
        foreach ($entity as $attribute) {
            if (!is_array($attribute)) {
                continue;
            }
            foreach (array_is_list($attribute) ? $attribute : [$attribute] as $instance) {
                if (($instance["type"] ?? null) === NgsiLdAttributeType::Relationship->value &&
                    in_array($scopeEntityId, (array) ($instance["object"] ?? null), true)) {
                    return true;
                }
            }
        }
        return false;
    }

    private function readWoTResources(string $dataServiceId, array $actions, array $properties, array $actionIds, array $propertyIds): array
    {
        $context = [
            "dataServiceId" => $dataServiceId,
            "dataActionIds" => array_values($actionIds),
            "dataServiceActionIds" => array_keys($actionIds),
            "actionNames" => $actions
        ];
        $hasCommandAction = in_array("COMMAND", $actions, true);
        if ($hasCommandAction && count($actions) > 1) {
            throw new PolicyException("COMMAND_ACTION_CONFLICT", $context + ["otherActionNames" => array_values(array_diff($actions, ["COMMAND"]))]);
        }

        $resources = [];
        foreach ($properties as $property) {
            if ($property->command && in_array($property->commandType, ["status", "result"], true)) {
                continue;
            }

            $isWoTAction = $property->command && $property->commandType === "request";
            if ($isWoTAction !== $hasCommandAction || ($property->command && !$isWoTAction)) {
                $code = $property->command && !$isWoTAction ? "COMMAND_TYPE_INVALID" :
                    ($hasCommandAction ? "COMMAND_REQUEST_REQUIRED" : "COMMAND_ACTION_REQUIRED");
                throw new PolicyException($code, $context + [
                    "propertyId" => $property->id, "propertyName" => $property->name,
                    "dataServicePropertyId" => $propertyIds[$property->id], "commandType" => $property->commandType
                ]);
            }

            $resources[] = [
                $property->name,
                $isWoTAction ? "actions" : "properties",
                $isWoTAction ? ["POST"] : $actions,
            ];
        }
        return $resources;
    }

    private function readDataService(DataServiceAccess $dataServiceAccess): array
    {
        $service = $this->references->read($dataServiceAccess, "hasDataService", "DataService");
        $type = $this->references->read($service, "hasEntityType", "Type");
        $context = ["dataServiceId" => $service->id, "typeId" => $type->id];
        $workspaceQuery = "hasWorkspace==" . json_encode($dataServiceAccess->hasWorkspace, JSON_THROW_ON_ERROR);
        $query = $workspaceQuery . ";hasDataService==" . json_encode($service->id, JSON_THROW_ON_ERROR);
        $dataActions = PolicyException::attempt("DATA_ACTIONS_READ_FAILED", $context, fn () => $this->dataActionManager->readMultiple(null, true));
        $links = PolicyException::attempt("DATA_SERVICE_ACTIONS_READ_FAILED", $context, fn () => $this->dataServiceActionManager->readMultiple($query));
        $actions = [];
        $actionIds = [];
        foreach ($links as $action) {
            if (isset($dataActions[$action->hasDataAction])) {
                $actionIds[$action->id] = $action->hasDataAction;
                $actions[$action->hasDataAction] = $dataActions[$action->hasDataAction]->name;
            }
        }

        $properties = [];
        $propertyIds = [];
        if ($actions) {
            $links = PolicyException::attempt("DATA_SERVICE_PROPERTIES_READ_FAILED", $context, fn () => $this->dataServicePropertyManager->readMultiple($query));
            foreach ($links as $property) {
                $properties[] = $this->references->read($property, "hasProperty", "Property");
                $propertyIds[$property->hasProperty] = $property->id;
            }
        }
        return [$type, array_values(array_unique($actions)), $properties, $actionIds, $propertyIds];
    }

    private function readContracts(DataServiceAccess $dataServiceAccess, ?array $details = null): iterable
    {
        $context = ["workspaceId" => $dataServiceAccess->hasWorkspace, "roleId" => $dataServiceAccess->hasRole];
        if ($details === null) {
            $workspaceQuery = "hasWorkspace==" . json_encode($dataServiceAccess->hasWorkspace, JSON_THROW_ON_ERROR);
            $query = $workspaceQuery . ";hasRole==" . json_encode($dataServiceAccess->hasRole, JSON_THROW_ON_ERROR);
            $details = PolicyException::attempt("ROLE_DETAILS_READ_FAILED", $context, fn () => $this->contractDetailManager->readMultiple($query));
            if (!$details) {
                throw new PolicyException("MANUAL_ROLE_WITHOUT_CONTRACT_DETAIL", $context);
            }
        }

        foreach ($details as $detail) {
            $contract = $this->references->read($detail, "hasContract", "Contract");
            if ($contract->validToTime <= $contract->validFromTime) {
                throw new PolicyException("CONTRACT_INTERVAL_INVALID", [
                    "contractId" => $contract->id, "contractDetailId" => $detail->id,
                    "validFromTime" => $contract->validFromTime, "validToTime" => $contract->validToTime
                ]);
            }

            yield [$contract, $detail];
        }
    }

    public function generateOdrl(DataServiceAccess $dataServiceAccess): object
    {
        [$type, $actions, $properties] = $this->readDataService($dataServiceAccess);
        $actionNames = ["GET" => "read", "POST" => "modify", "PUT" => "modify", "PATCH" => "modify", "DELETE" => "delete"];
        $methods = array_intersect(array_keys($actionNames), $actions);
        if (!$methods) {
            throw new DomainException("The data service access does not grant access to any resources for the selected API");
        }

        $rules = [];
        $attributes = array_column($properties, "name");
        foreach ($this->readContracts($dataServiceAccess) as [$contract, $detail]) {
            if (!$contract->stakeholderDid) {
                throw new DomainException("Contract {$contract->id} must have a stakeholder");
            }

            $refinements = [$this->odrlConstraint("ngsi-ld:entityType", "eq", $type->name)];
            $scopes = array_unique(array_filter([$contract->scopeEntity, $detail->scopeEntity]));
            foreach ($scopes as $scope) {
                $refinements[] = $this->odrlConstraint("ouranos:scopeEntity", "hasPart", $scope);
            }
            if ($attributes) {
                $refinements[] = $this->odrlConstraint("ouranos:attribute", "isPartOf", $attributes);
            }
            foreach ($methods as $method) {
                $rules[] = [
                    "odrl:assignee" => ["@id" => $contract->stakeholderDid],
                    "odrl:action" => ["@id" => "odrl:" . $actionNames[$method]],
                    "odrl:target" => [
                        "@type" => "odrl:AssetCollection",
                        "odrl:source" => "urn:asset",
                        "odrl:refinement" => $refinements,
                    ],
                    "odrl:constraint" => [
                        $this->odrlConstraint("http:methodName", "eq", $method),
                        $this->odrlConstraint("odrl:dateTime", "gteq", ["@value" => $contract->validFromTime * 1000, "@type" => "xsd:integer"]),
                        $this->odrlConstraint("odrl:dateTime", "lt", ["@value" => $contract->validToTime * 1000, "@type" => "xsd:integer"]),
                    ],
                ];
            }
        }

        return (object) [
            "@context" => [
                "odrl" => "http://www.w3.org/ns/odrl/2/",
                "http" => "http://www.w3.org/2011/http#",
                "ngsi-ld" => "https://uri.etsi.org/ngsi-ld/",
                "ouranos" => "https://ngsi-ld.ouranos-ws.com/",
                "xsd" => "http://www.w3.org/2001/XMLSchema#",
            ],
            "@id" => $dataServiceAccess->id . ":ngsi-ld:odrl",
            "@type" => "odrl:Policy",
            "odrl:permission" => $rules,
        ];
    }

    private function odrlConstraint(string $operand, string $operator, string|array $value): array
    {
        return ["odrl:leftOperand" => $operand, "odrl:operator" => "odrl:{$operator}", "odrl:rightOperand" => $value];
    }
}
