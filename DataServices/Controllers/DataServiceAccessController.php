<?php

namespace API\Modules\DataServices\Controllers;

use API\Controllers\EntityController;
use API\Enums\MimeType;
use API\Managers\WorkspaceManager;
use API\Models\ErrorInfo;
use API\Modules\DataServices\Managers\DataServiceAccessCredentialManager;
use API\Modules\DataServices\Managers\DataServiceAccessManager;
use API\Modules\DataServices\Managers\DataServiceAccessPolicyDeployer;
use API\Modules\DataServices\Managers\DataServiceAccessPolicyGenerator;
use API\Modules\DataServices\Models\DataServiceAccess;
use API\StaticClasses\Utils;
use Core\API;
use Core\Controller;
use Core\HttpResponseStatusCodes;
use DomainException;
use RuntimeException;

class DataServiceAccessController extends Controller
{
    private WorkspaceManager $workspaceManager;
    private DataServiceAccessManager $dataServiceAccessManager;
    private DataServiceAccessCredentialManager $dataServiceAccessCredentialManager;
    private DataServiceAccessPolicyGenerator $policyGenerator;

    public function __construct()
    {
        global $systemEntityManager;
        $this->workspaceManager = new WorkspaceManager($systemEntityManager);
        $this->dataServiceAccessManager = new DataServiceAccessManager($systemEntityManager);
        $this->dataServiceAccessCredentialManager = new DataServiceAccessCredentialManager($systemEntityManager);
        $this->policyGenerator = new DataServiceAccessPolicyGenerator($systemEntityManager);
    }

    public function index(string $workspaceId): void
    {
        $workspace = $this->workspaceManager->readOne($workspaceId);

        $query = "hasWorkspace==\"{$workspace->id}\"";
        $dataServiceAccesses = $this->dataServiceAccessManager->readMultiple($query);

        API::response()->setStatusCode(HttpResponseStatusCodes::HTTP_OK);
        API::response()->setHeader("Content-Type", MimeType::Json->value);
        API::response()->setJsonBody($dataServiceAccesses, JSON_UNESCAPED_SLASHES);
        API::response()->send();
    }

    public function store(string $workspaceId): void
    {
        $workspace = $this->workspaceManager->readOne($workspaceId);

        $data = API::request()->getDecodedJsonBody();

        $dataServiceAccess = new DataServiceAccess($data);
        $dataServiceAccess->id = Utils::generateUniqueNgsiLdUrn(DataServiceAccess::TYPE);

        $this->dataServiceAccessManager->create($dataServiceAccess);

        API::response()->setStatusCode(HttpResponseStatusCodes::HTTP_CREATED);
        API::response()->setHeader("Content-Type", MimeType::Json->value);
        API::response()->setJsonBody($dataServiceAccess, JSON_UNESCAPED_SLASHES);
        API::response()->send();
    }

    public function show(string $workspaceId, string $id): void
    {
        $workspace = $this->workspaceManager->readOne($workspaceId);

        $dataServiceAccess = $this->dataServiceAccessManager->readOne($id);

        API::response()->setStatusCode(HttpResponseStatusCodes::HTTP_OK);
        API::response()->setHeader("Content-Type", MimeType::Json->value);
        API::response()->setJsonBody($dataServiceAccess, JSON_UNESCAPED_SLASHES);
        API::response()->send();
    }

    public function update(string $workspaceId, string $id): void
    {
        $workspace = $this->workspaceManager->readOne($workspaceId);

        $dataServiceAccess = $this->dataServiceAccessManager->readOne($id);

        $data = API::request()->getDecodedJsonBody();

        $dataServiceAccess->update($data);

        $this->dataServiceAccessManager->update($dataServiceAccess);

        API::response()->setStatusCode(HttpResponseStatusCodes::HTTP_OK);
        API::response()->setHeader("Content-Type", MimeType::Json->value);
        API::response()->setJsonBody($dataServiceAccess, JSON_UNESCAPED_SLASHES);
        API::response()->send();
    }

    public function destroy(string $workspaceId, string $id): void
    {
        $workspace = $this->workspaceManager->readOne($workspaceId);
        if (!$this->dataServiceAccessManager->belongsToWorkspace($id, $workspace->id)) {
            $this->policyError(HttpResponseStatusCodes::HTTP_NOT_FOUND, "Data service access not found in this workspace");
        }

        $dataServiceAccess = $this->dataServiceAccessManager->readOne($id);
        if ($this->dataServiceAccessCredentialManager->hasForDataServiceAccess($dataServiceAccess->id)) {
            $this->policyError(HttpResponseStatusCodes::HTTP_BAD_REQUEST, "At least one credential depends on this data service access");
        }

        $this->dataServiceAccessManager->delete($dataServiceAccess);

        API::response()->setStatusCode(HttpResponseStatusCodes::HTTP_NO_CONTENT);
        API::response()->send();
    }

    public function publish(string $workspaceId, string $id): void
    {
        $data = API::request()->getDecodedJsonBody();
        $credentialType = $data["credentialType"] ?? null;
        $serviceType = $data["serviceType"] ?? null;
        if (!in_array($credentialType, ["Rego", "ODRL"], true) || !in_array($serviceType, ["WoT", "NGSI-LD"], true)) {
            $this->policyError(HttpResponseStatusCodes::HTTP_BAD_REQUEST, "Choose Rego or ODRL and WoT or NGSI-LD");
        }
        if ($credentialType === "Rego" && $serviceType !== "WoT") {
            $this->policyError(HttpResponseStatusCodes::HTTP_BAD_REQUEST, "Rego policy generation is available for WoT only");
        }
        if ($credentialType === "ODRL" && $serviceType !== "NGSI-LD") {
            $this->policyError(HttpResponseStatusCodes::HTTP_BAD_REQUEST, "ODRL policy generation is available for NGSI-LD only");
        }

        $workspace = $this->workspaceManager->readOne($workspaceId);
        if (!$this->dataServiceAccessManager->belongsToWorkspace($id, $workspace->id)) {
            $this->policyError(HttpResponseStatusCodes::HTTP_NOT_FOUND, "Data service access not found in this workspace");
        }
        $dataServiceAccess = $this->dataServiceAccessManager->readOne($id);

        try {
            if ($credentialType === "Rego") {
                $entityManager = (new EntityController())->buildEntityManager($workspace);
                $policy = $this->policyGenerator->generateRego($dataServiceAccess, $entityManager);
            } else {
                $policy = $this->policyGenerator->generateOdrl($dataServiceAccess);
            }
            $credential = $this->dataServiceAccessCredentialManager->storePolicy($dataServiceAccess->id, $credentialType, $serviceType, $policy);
        } catch (DomainException $exception) {
            $this->policyError(HttpResponseStatusCodes::HTTP_BAD_REQUEST, $exception->getMessage());
        }

        API::response()->setStatusCode(HttpResponseStatusCodes::HTTP_OK);
        API::response()->setHeader("Content-Type", MimeType::Json->value);
        API::response()->setJsonBody($credential, JSON_UNESCAPED_SLASHES);
        API::response()->send();
    }

    public function deploy(string $workspaceId, string $id): void
    {
        $workspace = $this->workspaceManager->readOne($workspaceId);
        if (!$this->dataServiceAccessManager->belongsToWorkspace($id, $workspace->id)) {
            $this->policyError(HttpResponseStatusCodes::HTTP_NOT_FOUND, "Data service access not found in this workspace");
        }

        $credentials = $this->dataServiceAccessCredentialManager->readForDataServiceAccess($id);
        try {
            (new DataServiceAccessPolicyDeployer())->deploy($credentials);
        } catch (DomainException $exception) {
            $status = $exception->getCode() === HttpResponseStatusCodes::HTTP_CONFLICT
                ? HttpResponseStatusCodes::HTTP_CONFLICT
                : HttpResponseStatusCodes::HTTP_BAD_REQUEST;
            $this->policyError($status, $exception->getMessage());
        } catch (RuntimeException $exception) {
            $this->policyError(HttpResponseStatusCodes::HTTP_BAD_GATEWAY, $exception->getMessage());
        }

        API::response()->setStatusCode(HttpResponseStatusCodes::HTTP_NO_CONTENT);
        API::response()->send();
    }

    private function policyError(int $statusCode, string $title): never
    {
        $errorInfo = new ErrorInfo();
        $errorInfo->title = $title;

        API::response()->setStatusCode($statusCode);
        API::response()->setHeader("Content-Type", MimeType::Json->value);
        API::response()->setJsonBody($errorInfo, JSON_UNESCAPED_SLASHES);
        API::response()->send();
    }
}
