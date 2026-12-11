<?php

namespace API\Modules\DataServices\Managers;

use API\Exceptions\ManagerException;
use API\Managers\EntityManager;
use API\Managers\PropertyManager;
use API\Managers\TypeManager;
use API\Modules\DataServices\Exceptions\PolicyException;
use API\Modules\DSC\Managers\ContractManager;
use API\Modules\DSC\Managers\RoleManager;

class PolicyReferenceManager
{
    private array $records = [];

    public function __construct(private EntityManager $entityManager)
    {
    }

    public function read(object $source, string $relationship, string $referencedType): object
    {
        $referencedId = $source->$relationship ?? null;
        $context = [
            "entityType" => $source::TYPE,
            "entityId" => $source->id,
            "relationship" => $relationship,
            "referencedType" => $referencedType,
            "referencedId" => $referencedId,
            "workspaceId" => $source->hasWorkspace,
            lcfirst($referencedType) . "Id" => $referencedId,
            lcfirst($source::TYPE) . "Id" => $source->id
        ];
        if (!$referencedId) {
            throw new PolicyException("REFERENCE_ID_MISSING", $context);
        }
        if (!preg_match("/^urn:ngsi-ld:{$referencedType}:\\S+$/D", $referencedId)) {
            throw new PolicyException("REFERENCE_ID_INVALID", $context);
        }
        $manager = match ($referencedType) {
            "Role" => new RoleManager($this->entityManager),
            "Contract" => new ContractManager($this->entityManager),
            "DataService" => new DataServiceManager($this->entityManager),
            "Type" => new TypeManager($this->entityManager),
            "Property" => new PropertyManager($this->entityManager)
        };
        try {
            $record = $this->records[$referencedId] ??= $manager->readOne($referencedId);
        } catch (ManagerException $exception) {
            if ($exception->statusCode === 404 || ($exception->statusCode === 200 && $exception->details === [])) {
                throw new PolicyException("REFERENCED_RECORD_NOT_FOUND", $context, $exception);
            }
            throw new PolicyException("RECORD_READ_FAILED", ["entityId" => $referencedId, "entityType" => $referencedType] + $context, $exception);
        } catch (\TypeError $exception) {
            preg_match('/::\$(\w+)/', $exception->getMessage(), $matches);
            throw new PolicyException("RECORD_DECODE_FAILED", [
                "entityId" => $referencedId,
                "entityType" => $referencedType,
                "field" => $matches[1] ?? $relationship
            ] + $context, $exception);
        }
        if (!$record || $record->id !== $referencedId) {
            throw new PolicyException("REFERENCED_RECORD_NOT_FOUND", $context);
        }
        if ($record->hasWorkspace !== $source->hasWorkspace) {
            $code = match ($referencedType) {
                "Role" => $source::TYPE === "DataServiceAccess" ? "ROLE_WORKSPACE_MISMATCH" : "REFERENCE_OUTSIDE_WORKSPACE",
                "DataService" => "DATA_SERVICE_WORKSPACE_MISMATCH",
                "Type" => "TYPE_WORKSPACE_MISMATCH",
                "Contract" => "CONTRACT_WORKSPACE_MISMATCH",
                default => "REFERENCE_OUTSIDE_WORKSPACE"
            };
            throw new PolicyException($code, $context);
        }
        return $record;
    }
}
