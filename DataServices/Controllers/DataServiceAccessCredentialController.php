<?php

namespace API\Modules\DataServices\Controllers;

use API\Enums\MimeType;
use API\Managers\WorkspaceManager;
use API\Models\ErrorInfo;
use API\Modules\DataServices\Managers\DataServiceAccessCredentialManager;
use API\Modules\DataServices\Managers\DataServiceAccessManager;
use API\Modules\DataServices\Models\DataServiceAccess;
use API\Modules\DataServices\Models\DataServiceAccessCredential;
use API\StaticClasses\Utils;
use Core\API;
use Core\Controller;
use Core\HttpResponseStatusCodes;
use DomainException;
use stdClass;

class DataServiceAccessCredentialController extends Controller
{
    private WorkspaceManager $workspaceManager;
    private DataServiceAccessManager $dataServiceAccessManager;
    private DataServiceAccessCredentialManager $credentialManager;

    public function __construct()
    {
        global $systemEntityManager;
        $this->workspaceManager = new WorkspaceManager($systemEntityManager);
        $this->dataServiceAccessManager = new DataServiceAccessManager($systemEntityManager);
        $this->credentialManager = new DataServiceAccessCredentialManager($systemEntityManager);
    }

    public function index(string $workspaceId): void
    {
        $workspace = $this->workspaceManager->readOne($workspaceId);
        $dataServiceAccessId = API::request()->getUrlQueryParameter("hasDataServiceAccess");
        if ($dataServiceAccessId !== null) {
            if (!is_string($dataServiceAccessId) || !$this->dataServiceAccessManager->belongsToWorkspace($dataServiceAccessId, $workspace->id)) {
                $this->error(HttpResponseStatusCodes::HTTP_NOT_FOUND, "Data service access not found in this workspace");
            }
            $this->respond(HttpResponseStatusCodes::HTTP_OK, $this->credentialManager->readForDataServiceAccess($dataServiceAccessId));
        }

        $query = "hasWorkspace==" . json_encode($workspace->id, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $dataServiceAccesses = $this->dataServiceAccessManager->readMultiple($query, true);

        $credentials = [];
        foreach (array_chunk(array_keys($dataServiceAccesses), 25) as $dataServiceAccessIds) {
            $conditions = [];
            foreach ($dataServiceAccessIds as $dataServiceAccessId) {
                $conditions[] = "hasDataServiceAccess==" . json_encode($dataServiceAccessId, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            }
            foreach ($this->credentialManager->readMultiple(implode("|", $conditions)) as $credential) {
                if (isset($dataServiceAccesses[$credential->hasDataServiceAccess])) {
                    $credentials[$credential->id] = $credential;
                }
            }
        }

        $this->respond(HttpResponseStatusCodes::HTTP_OK, array_values($credentials));
    }

    public function store(string $workspaceId): void
    {
        $workspace = $this->workspaceManager->readOne($workspaceId);
        $data = $this->readCredentialData($workspace->id);
        $credential = new DataServiceAccessCredential($data);
        $credential->id = Utils::generateUniqueNgsiLdUrn(DataServiceAccessCredential::TYPE);
        try {
            $this->credentialManager->create($credential);
        } catch (DomainException $exception) {
            $this->error(HttpResponseStatusCodes::HTTP_CONFLICT, $exception->getMessage());
        }

        $this->respond(HttpResponseStatusCodes::HTTP_CREATED, $credential);
    }

    public function show(string $workspaceId, string $id): void
    {
        $credential = $this->readCredential($workspaceId, $id);
        $this->respond(HttpResponseStatusCodes::HTTP_OK, $credential);
    }

    public function update(string $workspaceId, string $id): void
    {
        $credential = $this->readCredential($workspaceId, $id);
        $data = $this->readCredentialData($workspaceId);
        $credential->update($data);
        try {
            $this->credentialManager->update($credential);
        } catch (DomainException $exception) {
            $this->error(HttpResponseStatusCodes::HTTP_CONFLICT, $exception->getMessage());
        }

        $this->respond(HttpResponseStatusCodes::HTTP_OK, $credential);
    }

    public function destroy(string $workspaceId, string $id): void
    {
        $credential = $this->readCredential($workspaceId, $id);
        $this->credentialManager->delete($credential);

        $this->respond(HttpResponseStatusCodes::HTTP_NO_CONTENT);
    }

    private function readCredential(string $workspaceId, string $id): DataServiceAccessCredential
    {
        $workspace = $this->workspaceManager->readOne($workspaceId);
        $credential = $this->credentialManager->readOne($id);
        if (!$credential || !$this->dataServiceAccessManager->belongsToWorkspace($credential->hasDataServiceAccess, $workspace->id)) {
            $this->error(HttpResponseStatusCodes::HTTP_NOT_FOUND, "Data service access credential not found in this workspace");
        }

        return $credential;
    }

    private function readCredentialData(string $workspaceId): array
    {
        $body = json_decode(API::request()->getBody());
        $data = $body instanceof stdClass ? (array) $body : [];
        $serializedCredential = $data["serializedCredential"] ?? null;
        $dataServiceAccessId = $data["hasDataServiceAccess"] ?? null;
        if (
            !is_string($data["credentialType"] ?? null) ||
            !is_string($data["serviceType"] ?? null) ||
            !(is_string($serializedCredential) || $serializedCredential instanceof stdClass) ||
            !is_string($dataServiceAccessId) ||
            !str_starts_with($dataServiceAccessId, "urn:ngsi-ld:" . DataServiceAccess::TYPE . ":")
        ) {
            $this->error(HttpResponseStatusCodes::HTTP_BAD_REQUEST, "Expected credentialType, serviceType, serializedCredential and a valid hasDataServiceAccess");
        }

        if (!$this->dataServiceAccessManager->belongsToWorkspace($dataServiceAccessId, $workspaceId)) {
            $this->error(HttpResponseStatusCodes::HTTP_BAD_REQUEST, "The data service access does not belong to this workspace");
        }

        return [
            "credentialType" => $data["credentialType"],
            "serviceType" => $data["serviceType"],
            "serializedCredential" => $serializedCredential,
            "hasDataServiceAccess" => $dataServiceAccessId,
        ];
    }

    private function error(int $statusCode, string $title): never
    {
        $errorInfo = new ErrorInfo();
        $errorInfo->title = $title;
        $this->respond($statusCode, $errorInfo);
    }

    private function respond(int $statusCode, mixed $data = null): never
    {
        API::response()->setStatusCode($statusCode);
        if ($data !== null) {
            API::response()->setHeader("Content-Type", MimeType::Json->value);
            API::response()->setJsonBody($data, JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION);
        }
        API::response()->send();
    }
}
