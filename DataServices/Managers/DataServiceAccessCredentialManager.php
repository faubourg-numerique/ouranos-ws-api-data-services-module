<?php

namespace API\Modules\DataServices\Managers;

use API\Exceptions\ManagerException;
use API\Managers\EntityManager;
use API\Modules\DataServices\Exceptions\PolicyException;
use API\Modules\DataServices\Models\DataServiceAccessCredential;
use API\StaticClasses\Utils;
use DomainException;

class DataServiceAccessCredentialManager
{
    private EntityManager $entityManager;

    public function __construct(EntityManager $entityManager)
    {
        $this->entityManager = $entityManager;
    }

    public function create(DataServiceAccessCredential $credential): void
    {
        $this->checkPolicyPair($credential);
        $entity = $credential->toEntity();
        $this->entityManager->create($entity);
    }

    public function readOne(string $id): ?DataServiceAccessCredential
    {
        $entities = $this->entityManager->readMultiple($id, DataServiceAccessCredential::TYPE, limit: 1, offset: 0);
        if (!isset($entities[0]) || $entities[0]->getId() !== $id) {
            return null;
        }

        $credential = new DataServiceAccessCredential();
        $credential->fromEntity($entities[0]);
        return $credential;
    }

    public function readMultiple(string $query): array
    {
        $entities = $this->entityManager->readMultiple(null, DataServiceAccessCredential::TYPE, $query);

        $credentials = [];
        foreach ($entities as $entity) {
            $credential = new DataServiceAccessCredential();
            $credential->fromEntity($entity);
            $credentials[] = $credential;
        }

        return $credentials;
    }

    public function hasForDataServiceAccess(string $dataServiceAccessId): bool
    {
        $query = "hasDataServiceAccess==" . json_encode($dataServiceAccessId, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        return (bool) $this->entityManager->readMultiple(null, DataServiceAccessCredential::TYPE, $query, 1, 0);
    }

    public function readForDataServiceAccess(string $dataServiceAccessId): array
    {
        $query = "hasDataServiceAccess==" . json_encode($dataServiceAccessId, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        return array_values(array_filter(
            $this->readMultiple($query),
            fn (DataServiceAccessCredential $credential) => $credential->hasDataServiceAccess === $dataServiceAccessId
        ));
    }

    public function readPolicies(string $dataServiceAccessId, string $credentialType, string $serviceType): array
    {
        $query = "hasDataServiceAccess==" . json_encode($dataServiceAccessId, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $entities = PolicyException::attempt("CREDENTIAL_LIST_FAILED", compact("dataServiceAccessId"),
            fn () => $this->entityManager->readMultiple(null, DataServiceAccessCredential::TYPE, $query));

        $credentials = [];
        foreach ($entities as $entity) {
            if ($entity->getRelationship("hasDataServiceAccess") === $dataServiceAccessId &&
                $entity->getProperty("credentialType") === $credentialType && $entity->getProperty("serviceType") === $serviceType) {
                $credential = new DataServiceAccessCredential();
                PolicyException::attempt("CREDENTIAL_DECODE_FAILED", ["dataServiceAccessCredentialId" => $entity->getId()],
                    fn () => $credential->fromEntity($entity));
                $credentials[] = $credential;
            }
        }
        return $credentials;
    }

    public function storePolicy(string $dataServiceAccessId, string $credentialType, string $serviceType, string|object $policy): DataServiceAccessCredential
    {
        $policies = $this->readPolicies($dataServiceAccessId, $credentialType, $serviceType);
        $credential = $policies[0] ?? new DataServiceAccessCredential([
            "id" => PolicyException::attempt("CREDENTIAL_ID_GENERATION_FAILED", compact("dataServiceAccessId"),
                fn () => Utils::generateUniqueNgsiLdUrn(DataServiceAccessCredential::TYPE)),
            "hasDataServiceAccess" => $dataServiceAccessId,
            "credentialType" => $credentialType,
            "serviceType" => $serviceType
        ]);
        $credential->serializedCredential = $policy;
        $context = ["dataServiceAccessId" => $dataServiceAccessId, "dataServiceAccessCredentialId" => $credential->id];
        $entity = PolicyException::attempt("CREDENTIAL_ENCODING_FAILED", $context, fn () => $credential->toEntity());
        try {
            if ($policies) {
                $this->entityManager->update($entity);
            } else {
                $this->entityManager->create($entity);
            }
        } catch (ManagerException $exception) {
            $code = $policies ? "CREDENTIAL_UPDATE_FAILED" : "CREDENTIAL_CREATE_FAILED";
            if (!$exception->statusCode || $exception->statusCode < 400) {
                $code = "CREDENTIAL_WRITE_UNCONFIRMED";
            }
            throw new PolicyException($code, $context, $exception);
        }
        return $credential;
    }

    public function update(DataServiceAccessCredential $credential): void
    {
        $this->checkPolicyPair($credential);
        $entity = $credential->toEntity();
        $this->entityManager->update($entity);
    }

    public function delete(DataServiceAccessCredential $credential): void
    {
        $entity = $credential->toEntity();
        $this->entityManager->delete($entity);
    }

    private function checkPolicyPair(DataServiceAccessCredential $credential): void
    {
        foreach ($this->readForDataServiceAccess($credential->hasDataServiceAccess) as $existing) {
            if ($existing->id !== $credential->id &&
                $existing->credentialType === $credential->credentialType &&
                $existing->serviceType === $credential->serviceType) {
                throw new DomainException("A credential already exists for this policy language and API");
            }
        }
    }
}
