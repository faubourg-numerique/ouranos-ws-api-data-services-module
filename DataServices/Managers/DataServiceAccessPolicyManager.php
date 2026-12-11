<?php

namespace API\Modules\DataServices\Managers;

use API\Enums\NgsiLdAttributeType;
use API\Managers\ContextBrokerManager;
use API\Managers\EntityManager;
use API\Managers\IdentityManagerGrantManager;
use API\Managers\IdentityManagerManager;
use API\Managers\ServiceManager;
use API\Managers\WorkspaceManager;
use API\Models\Entity;
use API\Models\Workspace;
use API\Modules\DataServices\Exceptions\PolicyException;
use API\Modules\DataServices\Models\DataServiceAccess;
use API\Modules\DataServices\Models\DataServiceAccessCredential;
use API\Modules\DataServices\Models\PolicyOperation;
use API\Modules\DSC\Managers\ContractDetailManager;
use API\Modules\DSC\Models\ContractDetail;
use Throwable;

class DataServiceAccessPolicyManager
{
    private DataServiceAccessManager $accessManager;
    private DataServiceAccessCredentialManager $credentialManager;
    private DataServiceAccessPolicyGenerator $generator;
    private ContractDetailManager $detailManager;
    private ?EntityManager $woTEntityManager = null;

    public function __construct(private EntityManager $entityManager, private PolicyOperation $operation)
    {
        $this->accessManager = new DataServiceAccessManager($entityManager);
        $this->credentialManager = new DataServiceAccessCredentialManager($entityManager);
        $this->generator = new DataServiceAccessPolicyGenerator($entityManager);
        $this->detailManager = new ContractDetailManager($entityManager);
    }

    public function execute(callable $action): mixed
    {
        $workspaceId = $this->operation->context["workspaceId"];
        $path = sys_get_temp_dir() . "/ouranos-wot-" . hash("sha256", $workspaceId) . ".lock";
        $lock = @fopen($path, "c");
        try {
            if (!$lock) {
                throw new PolicyException("WORKSPACE_LOCK_OPEN_FAILED", compact("workspaceId"));
            }
            if (!flock($lock, LOCK_EX)) {
                throw new PolicyException("WORKSPACE_LOCK_FAILED", compact("workspaceId"));
            }
            $workspace = PolicyException::attempt("WORKSPACE_READ_FAILED", compact("workspaceId"),
                fn () => (new WorkspaceManager($this->entityManager))->readOne($workspaceId));

            return $action($workspace, $this);
        } catch (Throwable $exception) {
            $this->operation->addError($exception);
            return null;
        } finally {
            if ($lock) {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }
    }

    private function woTEntityManager(Workspace $workspace): EntityManager
    {
        if ($this->woTEntityManager) {
            return $this->woTEntityManager;
        }

        $context = ["workspaceId" => $workspace->id, "serviceId" => $workspace->hasService];
        $service = PolicyException::attempt("WORKSPACE_SERVICE_READ_FAILED", $context,
            fn () => (new ServiceManager($this->entityManager))->readOne($workspace->hasService));
        $context["contextBrokerId"] = $service->hasContextBroker;
        $broker = PolicyException::attempt("WORKSPACE_BROKER_READ_FAILED", $context,
            fn () => (new ContextBrokerManager($this->entityManager))->readOne($service->hasContextBroker));
        $identityManager = null;
        $grant = null;
        if ($service->authorizationRequired && (!$service->authorizationMode || $service->authorizationMode === "oauth2")) {
            $context["identityManagerId"] = $service->hasIdentityManager;
            $context["identityManagerGrantId"] = $service->hasIdentityManagerGrant;
            $identityManager = PolicyException::attempt("IDENTITY_MANAGER_READ_FAILED", $context,
                fn () => (new IdentityManagerManager($this->entityManager))->readOne($service->hasIdentityManager));
            $grant = PolicyException::attempt("IDENTITY_GRANT_READ_FAILED", $context,
                fn () => (new IdentityManagerGrantManager($this->entityManager))->readOne($service->hasIdentityManagerGrant));
        }
        return $this->woTEntityManager = PolicyException::attempt("BROKER_AUTHENTICATION_FAILED", $context,
            fn () => new EntityManager($workspace, $service, $broker, $identityManager, $grant));
    }

    private function publish(Workspace $workspace, DataServiceAccess $access, array $details): DataServiceAccessCredential
    {
        $context = ["dataServiceAccessId" => $access->id, "roleId" => $access->hasRole, "dataServiceId" => $access->hasDataService];
        $this->operation->step = "generate";
        $policy = PolicyException::attempt("REGO_GENERATION_FAILED", $context, fn () =>
            $this->generator->generateRego($access, $details === [] ? null : $this->woTEntityManager($workspace), $details));

        $this->operation->step = "publish";
        return PolicyException::attempt("PUBLICATION_FAILED", $context, fn () =>
            $this->credentialManager->storePolicy($access->id, "Rego", "WoT", $policy));
    }

    private function deploy(array $credentials, array $detailIds): bool
    {
        if (!$credentials) {
            return false;
        }
        $this->operation->step = "deploy";
        try {
            (new DataServiceAccessPolicyDeployer())->deploy(array_values($credentials));
            return true;
        } catch (Throwable $exception) {
            $this->operation->addError($exception instanceof PolicyException ? $exception :
                new PolicyException("WOT_DEPLOYMENT_FAILED", [], $exception), [
                "affectedDataServiceAccessIds" => array_values(array_unique(array_column($credentials, "hasDataServiceAccess"))),
                "affectedDataServiceAccessCredentialIds" => array_column($credentials, "id"),
                "affectedContractDetailIds" => array_values(array_unique($detailIds))
            ]);
            return false;
        }
    }

    private function setStatus(DataServiceAccess|ContractDetail $record, bool $value): bool
    {
        $record->synchronized = $value;
        try {
            // Only update the flag. Never upsert a deleted record or replace unrelated attributes.
            $this->entityManager->updateLegacy(new Entity([
                "id" => $record->id,
                "synchronized" => ["type" => NgsiLdAttributeType::Property->value, "value" => $value]
            ]));
            return true;
        } catch (Throwable $exception) {
            $code = $record instanceof ContractDetail ? "CONTRACT_DETAIL_STATUS_FAILED" : "DATA_SERVICE_ACCESS_STATUS_FAILED";
            $this->operation->addError(new PolicyException($code, [
                lcfirst($record::TYPE) . "Id" => $record->id, "roleId" => $record->hasRole, "value" => $value
            ], $exception));
            return false;
        }
    }

    private function readRole(Workspace $workspace, string $roleId): array
    {
        $context = ["roleId" => $roleId, "workspaceId" => $workspace->id];
        $query = "hasWorkspace==" . json_encode($workspace->id, JSON_THROW_ON_ERROR) .
            ";hasRole==" . json_encode($roleId, JSON_THROW_ON_ERROR);
        $details = $accesses = null;
        $matches = fn ($record) => $record->hasWorkspace === $workspace->id && $record->hasRole === $roleId;
        try {
            $details = PolicyException::attempt("ROLE_DETAILS_READ_FAILED", $context, fn () => $this->detailManager->readMultiple($query, true));
            if (count(array_filter($details, $matches)) !== count($details)) {
                $details = null;
                throw new PolicyException("ROLE_DETAILS_READ_FAILED", $context);
            }
        } catch (PolicyException $error) {
            $this->operation->addError($error);
        }
        try {
            $accesses = PolicyException::attempt("ROLE_ACCESSES_READ_FAILED", $context, fn () => $this->accessManager->readMultiple($query, true));
            if (count(array_filter($accesses, $matches)) !== count($accesses)) {
                $accesses = null;
                throw new PolicyException("ROLE_ACCESSES_READ_FAILED", $context);
            }
        } catch (PolicyException $error) {
            $this->operation->addError($error);
        }
        return [$details, $accesses];
    }

    public function synchronize(
        Workspace $workspace,
        array $roleIds,
        ?ContractDetail $target = null,
        array $updatedContractDetails = []
    ): void
    {
        $roles = $credentials = $accesses = $affectedDetails = [];
        $this->operation->step = "resolve";
        // A ContractDetail is saved with synchronized=false. A Contract update affects its own details.
        foreach ($updatedContractDetails as $detail) {
            $this->setStatus($detail, false);
        }

        foreach (array_unique($roleIds) as $roleId) {
            [$details, $linked] = $this->readRole($workspace, $roleId);
            $roles[$roleId] = [$details, $linked];
            foreach ($linked ?? [] as $access) {
                $this->setStatus($access, false);
                if ($details !== null) {
                    $accesses[$access->id] = $access;
                }
            }
        }

        foreach ($accesses as $access) {
            $details = $roles[$access->hasRole][0];
            try {
                $credentials[$access->id] = $this->publish($workspace, $access, $details);
                $affectedDetails += $details;
            } catch (Throwable $exception) {
                $this->operation->addError($exception, ["affectedContractDetailIds" => array_keys($details)]);
            }
        }

        $deployed = $this->deploy($credentials, array_keys($affectedDetails));
        $this->operation->step = "status";
        $success = [];
        foreach ($roles as $roleId => [$details, $linked]) {
            $success[$roleId] = $details !== null && $linked !== null;
            foreach ($linked ?? [] as $access) {
                $synchronized = $deployed && isset($credentials[$access->id]);
                if ($synchronized) {
                    $synchronized = $this->setStatus($access, true);
                }
                $success[$roleId] = $success[$roleId] && $synchronized;
            }
        }

        foreach ($roles as $roleId => [$details, $linked]) {
            foreach ($details ?? [] as $detail) {
                $synchronized = $success[$roleId];
                if ($detail->id === $target?->id) {
                    // Moving a detail also requires revoking the grant on its previous role.
                    $synchronized = !in_array(false, $success, true);
                    $target->synchronized = $synchronized;
                }
                if ($synchronized && !$detail->synchronized) {
                    $this->setStatus($detail, true);
                } elseif ($linked === null) {
                    $this->operation->addError(new PolicyException("CONTRACT_DETAIL_STATUS_UNKNOWN", [
                        "contractDetailId" => $detail->id, "roleId" => $roleId
                    ]));
                }
            }
        }
    }

    public function manual(Workspace $workspace, string $id, bool $publish): ?DataServiceAccessCredential
    {
        $access = PolicyException::attempt("TARGET_READ_FAILED", $this->operation->context, fn () => $this->accessManager->readOne($id));
        if ($access->hasWorkspace !== $workspace->id || $access->id !== $id) {
            throw new PolicyException("TARGET_WORKSPACE_MISMATCH", $this->operation->context);
        }
        $this->operation->context += ["dataServiceAccessId" => $id, "roleId" => $access->hasRole, "dataServiceId" => $access->hasDataService];
        [$details, $linked] = $this->readRole($workspace, $access->hasRole);
        $this->setStatus($access, false);
        foreach ($details ?? [] as $detail) {
            $this->setStatus($detail, false);
        }
        if ($details === null || $linked === null) {
            return null;
        }
        if ($publish) {
            if (!$details) {
                throw new PolicyException("MANUAL_ROLE_WITHOUT_CONTRACT_DETAIL", $this->operation->context);
            }
            $credential = $this->publish($workspace, $access, $details);
            $this->operation->state = "applied";
            return $credential;
        }

        $credentials = $this->credentialManager->readPolicies($id, "Rego", "WoT");
        if (!$credentials) {
            throw new PolicyException("MANUAL_REGO_POLICY_MISSING", ["dataServiceAccessId" => $id]);
        }
        if (!$this->deploy($credentials, array_keys($details))) {
            return null;
        }
        $this->operation->state = "applied";
        $linked[$id] = $access;
        if ($this->setStatus($access, true) && !in_array(false, array_column($linked, "synchronized"), true)) {
            foreach ($details as $detail) {
                $this->setStatus($detail, true);
            }
        }
        return null;
    }
}
