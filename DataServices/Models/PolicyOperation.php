<?php

namespace API\Modules\DataServices\Models;

use API\Models\ErrorInfo;
use API\Modules\DataServices\Exceptions\PolicyException;
use Throwable;

class PolicyOperation
{
    public array $context;
    public array $errors = [];
    public string $state = "not_applied";
    public string $step = "prepare";

    public function __construct(string $workspaceId, string $operation, string $targetType, string $targetId)
    {
        $this->context = compact("workspaceId", "operation", "targetType", "targetId");
    }

    public function addError(Throwable $error, array $context = []): void
    {
        if (!$error instanceof PolicyException) {
            $error = new PolicyException("SYNCHRONIZATION_UNEXPECTED", [
                "step" => $this->step,
                "workspaceId" => $this->context["workspaceId"]
            ], $error);
        }
        $detail = [
            "code" => $error->errorCode,
            "status" => $error->getCode(),
            "message" => $error->getMessage()
        ] + $error->context + $context + $this->context;
        $this->errors[] = $detail;

        foreach ($error->additionalErrors as $additionalError) {
            $this->addError($additionalError, $context);
        }
    }

    public function statusCode(): int
    {
        $statuses = array_column($this->errors, "status");
        foreach ([500, 502, 409, 400] as $status) {
            if (in_array($status, $statuses, true)) {
                return $status;
            }
        }
        return $statuses[0];
    }

    public function errorInfo(): ErrorInfo
    {
        $info = new ErrorInfo();
        $type = $this->context["targetType"];
        $id = $this->context["targetId"];
        $operation = $this->context["operation"];
        $info->details = array_map(fn ($error) => $error + ["operationState" => $this->state], $this->errors);
        foreach ($info->details as $detail) {
            error_log(json_encode($detail, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE));
        }
        if (!in_array($operation, ["create", "update", "delete"], true)) {
            $info->title = $this->errors[0]["message"];
        } elseif ($this->state === "applied" && array_unique(array_column($this->errors, "step")) === ["status"]) {
            $info->title = "The change to {$type} {$id} was applied and the policies were deployed, but the synchronization status could not be saved.";
        } else {
            $info->title = match ($this->state) {
                "applied" => "{$type} {$id} was {$operation}d, but Rego/WoT policy synchronization failed.",
                "partial" => "Contract {$id} was not deleted. At least one linked ContractDetail was deleted.",
                "unknown" => "The result of the requested change to {$type} could not be confirmed. Check the current records before trying again.",
                default => "The requested change to {$type} was not applied."
            };
        }
        return $info;
    }
}
