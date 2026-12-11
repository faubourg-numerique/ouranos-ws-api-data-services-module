<?php

namespace API\Modules\DataServices\Controllers;

use API\Enums\MimeType;
use API\Modules\DataServices\Managers\DataServiceAccessPolicyManager;
use API\Modules\DataServices\Models\PolicyOperation;
use Core\API;
use Core\Controller;
use Core\HttpResponseStatusCodes;

abstract class PolicyController extends Controller
{
    protected function runPolicyOperation(PolicyOperation $operation, callable $action): never
    {
        global $systemEntityManager;
        $manager = new DataServiceAccessPolicyManager($systemEntityManager, $operation);
        $result = $manager->execute($action);
        if ($operation->errors) {
            $status = $operation->statusCode();
            $result = $operation->errorInfo();
        } else {
            $status = match ($operation->context["operation"]) {
                "create" => HttpResponseStatusCodes::HTTP_CREATED,
                "delete", "deploy" => HttpResponseStatusCodes::HTTP_NO_CONTENT,
                default => HttpResponseStatusCodes::HTTP_OK
            };
        }

        API::response()->setStatusCode($status);
        if ($result !== null) {
            API::response()->setHeader("Content-Type", MimeType::Json->value);
            API::response()->setJsonBody($result, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        }
        API::response()->send();
    }
}
