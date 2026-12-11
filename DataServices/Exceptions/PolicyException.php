<?php

namespace API\Modules\DataServices\Exceptions;

use DomainException;
use Throwable;

class PolicyException extends DomainException
{
    private const ERRORS = [
        "WORKSPACE_READ_FAILED" => [500, "prepare", "Could not load Workspace {workspaceId} from the Context Broker."],
        "WORKSPACE_LOCK_OPEN_FAILED" => [500, "prepare", "Could not open the synchronization lock for Workspace {workspaceId}."],
        "WORKSPACE_LOCK_FAILED" => [500, "prepare", "Could not acquire the synchronization lock for Workspace {workspaceId}."],
        "TARGET_WORKSPACE_MISMATCH" => [400, "prepare", "The requested {targetType} does not belong to Workspace {workspaceId}."],
        "REFERENCE_ID_MISSING" => [400, "prepare", "{entityType} {entityId} has no value for the required relationship {relationship}."],
        "REFERENCE_ID_INVALID" => [400, "prepare", "The value of {relationship} on {entityType} {entityId} is not a valid {referencedType} ID."],
        "REFERENCE_OUTSIDE_WORKSPACE" => [400, "prepare", "The {referencedType} referenced by {entityType} {entityId} through {relationship} does not belong to Workspace {workspaceId}."],
        "TARGET_READ_FAILED" => [500, "save", "Could not load {targetType} {targetId} before the requested change."],
        "TARGET_CREATE_FAILED" => [500, "save", "Could not create {targetType} {targetId} in the Context Broker."],
        "TARGET_UPDATE_FAILED" => [500, "save", "Could not update {targetType} {targetId} in the Context Broker."],
        "TARGET_DELETE_FAILED" => [500, "save", "Could not delete {targetType} {targetId} from the Context Broker."],
        "TARGET_WRITE_UNCONFIRMED" => [500, "save", "The Context Broker did not confirm the requested change to {targetType} {targetId}. Check its current state before trying again."],
        "CASCADE_LIST_FAILED" => [500, "save", "Could not list the ContractDetail records for Contract {contractId}. Deletion did not start."],
        "CASCADE_DETAIL_DELETE_FAILED" => [500, "save", "Could not delete ContractDetail {contractDetailId}. Contract {contractId} was not deleted."],
        "CASCADE_CONTRACT_DELETE_FAILED" => [500, "save", "All linked ContractDetail records were deleted, but Contract {contractId} could not be deleted."],
        "CASCADE_DELETE_UNCONFIRMED" => [500, "save", "The Context Broker did not confirm deletion of {entityType} {entityId} while deleting Contract {contractId}. Check the remaining records before trying again."],
        "CONTRACT_DETAILS_READ_FAILED" => [500, "resolve", "Could not list the ContractDetail records for Contract {contractId} in Workspace {workspaceId}."],
        "ROLE_DETAILS_READ_FAILED" => [500, "resolve", "Could not list the ContractDetail records for Role {roleId} in Workspace {workspaceId}."],
        "ROLE_ACCESSES_READ_FAILED" => [500, "resolve", "Could not list the DataServiceAccess records for Role {roleId} in Workspace {workspaceId}."],
        "RECORD_READ_FAILED" => [500, "resolve", "Could not read {entityType} {entityId} from the Context Broker."],
        "REFERENCED_RECORD_NOT_FOUND" => [400, "resolve", "{entityType} {entityId} references {referencedType} {referencedId} through {relationship}, but that record could not be found in Workspace {workspaceId}."],
        "RECORD_DECODE_FAILED" => [500, "resolve", "Could not read field {field} on {entityType} {entityId}. The stored value is missing or has an invalid format."],
        "WORKSPACE_SERVICE_READ_FAILED" => [500, "resolve", "Could not load Service {serviceId} for Workspace {workspaceId}."],
        "WORKSPACE_BROKER_READ_FAILED" => [500, "resolve", "Could not load ContextBroker {contextBrokerId} for Service {serviceId}."],
        "IDENTITY_MANAGER_READ_FAILED" => [500, "resolve", "Could not load IdentityManager {identityManagerId} for Service {serviceId}."],
        "IDENTITY_GRANT_READ_FAILED" => [500, "resolve", "Could not load IdentityManagerGrant {identityManagerGrantId} for Service {serviceId}."],
        "BROKER_AUTHENTICATION_FAILED" => [502, "resolve", "Could not authenticate with ContextBroker {contextBrokerId} for Workspace {workspaceId}."],
        "WOT_ENTITIES_READ_FAILED" => [502, "resolve", "Could not retrieve entities of Type {typeId} ({typeName}) from ContextBroker {contextBrokerId} for DataServiceAccess {dataServiceAccessId}."],
        "ROLE_WORKSPACE_MISMATCH" => [400, "generate", "Role {roleId} referenced by DataServiceAccess {dataServiceAccessId} does not belong to Workspace {workspaceId}."],
        "ROLE_NAME_MISSING" => [400, "generate", "Role {roleId} has no name. Set its name to generate the Rego policy for DataServiceAccess {dataServiceAccessId}."],
        "DATA_SERVICE_WORKSPACE_MISMATCH" => [400, "generate", "DataService {dataServiceId} referenced by DataServiceAccess {dataServiceAccessId} does not belong to Workspace {workspaceId}."],
        "TYPE_WORKSPACE_MISMATCH" => [400, "generate", "Type {typeId} referenced by DataService {dataServiceId} does not belong to Workspace {workspaceId}."],
        "DATA_ACTIONS_READ_FAILED" => [500, "generate", "Could not load the DataAction list for DataService {dataServiceId}."],
        "DATA_SERVICE_ACTIONS_READ_FAILED" => [500, "generate", "Could not load the DataServiceAction records for DataService {dataServiceId}."],
        "DATA_SERVICE_PROPERTIES_READ_FAILED" => [500, "generate", "Could not load the DataServiceProperty records for DataService {dataServiceId}."],
        "COMMAND_ACTION_CONFLICT" => [400, "generate", "DataService {dataServiceId} combines COMMAND with {otherActionNames}. Use COMMAND on its own."],
        "COMMAND_REQUEST_REQUIRED" => [400, "generate", "DataService {dataServiceId} uses COMMAND, but Property {propertyId} ({propertyName}) is not a command request. Select a Property with command=true and commandType=request."],
        "COMMAND_ACTION_REQUIRED" => [400, "generate", "Property {propertyId} ({propertyName}) is a command request, but DataService {dataServiceId} uses {actionNames}. Select COMMAND."],
        "COMMAND_TYPE_INVALID" => [400, "generate", "Property {propertyId} ({propertyName}) has command=true and an invalid commandType. Set commandType to request, status or result."],
        "CONTRACT_WORKSPACE_MISMATCH" => [400, "generate", "Contract {contractId} referenced by ContractDetail {contractDetailId} does not belong to Workspace {workspaceId}."],
        "CONTRACT_INTERVAL_INVALID" => [400, "generate", "Contract {contractId} has an invalid validity period. validToTime ({validToTime}) must be later than validFromTime ({validFromTime})."],
        "CONTRACT_DETAIL_SCOPE_MISSING" => [400, "generate", "ContractDetail {contractDetailId} of Contract {contractId} has no scopeEntity. Select a scope entity to generate the WoT policy."],
        "REGO_ENCODING_FAILED" => [500, "generate", "Could not encode {component} for the Rego policy of DataServiceAccess {dataServiceAccessId}."],
        "REGO_GENERATION_FAILED" => [500, "generate", "Could not generate the Rego policy for DataServiceAccess {dataServiceAccessId}."],
        "CREDENTIAL_LIST_FAILED" => [500, "publish", "Could not load the DataServiceAccessCredential records for DataServiceAccess {dataServiceAccessId}."],
        "CREDENTIAL_DECODE_FAILED" => [500, "publish", "Could not decode serializedCredential on DataServiceAccessCredential {dataServiceAccessCredentialId}."],
        "CREDENTIAL_ID_GENERATION_FAILED" => [500, "publish", "Could not generate a UUID for the new Rego/WoT DataServiceAccessCredential of DataServiceAccess {dataServiceAccessId}."],
        "CREDENTIAL_ENCODING_FAILED" => [500, "publish", "Could not encode the Rego policy for DataServiceAccessCredential {dataServiceAccessCredentialId}."],
        "CREDENTIAL_CREATE_FAILED" => [500, "publish", "Could not create DataServiceAccessCredential {dataServiceAccessCredentialId} for DataServiceAccess {dataServiceAccessId}."],
        "CREDENTIAL_UPDATE_FAILED" => [500, "publish", "Could not update DataServiceAccessCredential {dataServiceAccessCredentialId} for DataServiceAccess {dataServiceAccessId}."],
        "CREDENTIAL_WRITE_UNCONFIRMED" => [500, "publish", "The Context Broker did not confirm publication of DataServiceAccessCredential {dataServiceAccessCredentialId}. This policy was excluded from deployment."],
        "PUBLICATION_FAILED" => [500, "publish", "Could not publish the Rego/WoT policy for DataServiceAccess {dataServiceAccessId}."],
        "CREDENTIAL_ID_INVALID" => [400, "deploy", "DataServiceAccessCredential {dataServiceAccessCredentialId} must have an ID in the form urn:ngsi-ld:DataServiceAccessCredential:<uuid>."],
        "REGO_CONTENT_INVALID" => [400, "deploy", "serializedCredential on DataServiceAccessCredential {dataServiceAccessCredentialId} must contain a Rego string."],
        "REGO_HEADER_MISSING" => [400, "deploy", "DataServiceAccessCredential {dataServiceAccessCredentialId} is missing the WoT route metadata, the expected package declaration or the Rego rules. Publish the policy again."],
        "ROUTE_METADATA_JSON_INVALID" => [400, "deploy", "The WoT route metadata in DataServiceAccessCredential {dataServiceAccessCredentialId} is not valid JSON."],
        "ROUTE_METADATA_LIST_INVALID" => [400, "deploy", "The WoT route metadata in DataServiceAccessCredential {dataServiceAccessCredentialId} must be a JSON array."],
        "ROUTE_URI_INVALID" => [400, "deploy", "Route entry {routeIndex} in DataServiceAccessCredential {dataServiceAccessCredentialId} must contain a valid object URI such as /thermostat-1/*."],
        "ROUTE_PORT_INVALID" => [400, "deploy", "Route entry {routeIndex} in DataServiceAccessCredential {dataServiceAccessCredentialId} must specify an integer port from 1 to 65535."],
        "ROUTE_SCHEME_INVALID" => [400, "deploy", "Route entry {routeIndex} in DataServiceAccessCredential {dataServiceAccessCredentialId} must use http or https."],
        "DEPLOYMENT_SETTING_MISSING" => [500, "deploy", "Required WoT deployment setting {settingName} is missing from the ouranos-ws API configuration."],
        "DEPLOYMENT_TEMP_FILE_FAILED" => [500, "deploy", "Could not create the temporary file for WoT deployment diagnostics on the API server."],
        "YAML_RUNTIME_MISSING" => [500, "deploy", "The ouranos-ws API requires the PHP YAML extension and Symfony YAML to update the APISIX configuration."],
        "YAML_DECODING_UNSAFE" => [500, "deploy", "The API could not disable PHP object decoding before reading apisix.yaml."],
        "SSH_PROCESS_START_FAILED" => [500, "deploy", "Could not start the SSH client on the API server."],
        "WOT_DEPLOYMENT_BUSY" => [409, "deploy", "Another deployment holds the lock on the WoT server. Retry policy synchronization when it finishes."],
        "SSH_HOST_KEY_FAILED" => [502, "deploy", "SSH could not verify the WoT server host key."],
        "SSH_AUTHENTICATION_FAILED" => [502, "deploy", "The WoT server rejected SSH authentication from the API server."],
        "SSH_CONNECTION_TIMEOUT" => [502, "deploy", "The SSH connection to the WoT server timed out."],
        "SSH_SESSION_OPEN_FAILED" => [502, "deploy", "Could not open the deployment session on the WoT server."],
        "SSH_SEND_FAILED" => [502, "deploy", "Could not send the deployment command to the WoT server."],
        "SSH_RESPONSE_INVALID" => [502, "deploy", "The WoT server returned an invalid response during deployment."],
        "SSH_RESPONSE_INCOMPLETE" => [502, "deploy", "The WoT server returned an incomplete response during deployment."],
        "SSH_DISCONNECTED" => [502, "deploy", "The SSH connection to the WoT server closed unexpectedly. The deployment state is unconfirmed."],
        "SSH_SESSION_END_FAILED" => [502, "deploy", "The SSH session ended with an error. The final deployment state is unconfirmed."],
        "APISIX_CONFIG_READ_FAILED" => [502, "deploy", "Could not read apisix.yaml on the WoT server."],
        "APISIX_CONFIG_INVALID" => [502, "deploy", "apisix.yaml must contain a single valid YAML document with a mapping at its root."],
        "APISIX_CONFIG_NESTING_INVALID" => [502, "deploy", "The nesting depth in apisix.yaml exceeds the supported limit."],
        "APISIX_ROUTES_INVALID" => [502, "deploy", "The routes field in apisix.yaml must be a list of route objects."],
        "APISIX_ROUTE_INVALID" => [502, "deploy", "Entry {routeIndex} in the APISIX routes list is not a valid route object."],
        "APISIX_CONFIG_ENCODING_FAILED" => [500, "deploy", "Could not serialize the updated APISIX configuration on the API server."],
        "ROUTE_MULTIPLE_UPSTREAMS" => [409, "deploy", "The policies for route {routeUri} specify conflicting upstreams ({destinations}). Use one scheme and port for this route."],
        "ROUTE_MATCH_AMBIGUOUS" => [409, "deploy", "More than one APISIX route matches {routeUri} or route ID {routeId}. The deployment cannot select a single route to update."],
        "ROUTE_ID_OR_URI_CONFLICT" => [409, "deploy", "An existing APISIX route uses ID {routeId} or includes {routeUri} in a different route definition."],
        "ROUTE_NOT_MANAGED" => [409, "deploy", "APISIX route {routeUri} already exists and is not managed by the ouranos-ws WoT deployer."],
        "ROUTE_UPSTREAM_CONFLICT" => [409, "deploy", "APISIX route {routeUri} still serves other policies on {existingDestination}. It cannot be switched to {requestedDestination} in this deployment."],
        "ROUTE_OVERLAP" => [409, "deploy", "APISIX routes {routeUri} and {conflictingRouteUri} overlap and refer to different sets of policies."],
        "SHARED_POLICY_UNREADABLE" => [409, "deploy", "Could not read shared Rego file {sharedPolicyFile} for APISIX route {routeUri}."],
        "SHARED_POLICY_RULE_INVALID" => [409, "deploy", "Shared Rego file {sharedPolicyFile} contains an unrecognized allow rule at line {lineNumber} for route {routeUri}."],
        "SHARED_POLICY_EMPTY" => [409, "deploy", "Shared Rego file {sharedPolicyFile} does not reference any DataServiceAccessCredential for route {routeUri}."],
        "REFERENCED_POLICY_MISSING" => [409, "deploy", "The Rego file for DataServiceAccessCredential {missingDataServiceAccessCredentialId} is missing on the WoT server. APISIX route {routeUri} still references it."],
        "REMOTE_PATH_CHECK_FAILED" => [502, "deploy", "Could not check whether {fileName} exists on the WoT server."],
        "REMOTE_POLICY_LIST_FAILED" => [502, "deploy", "Could not list the deployed Rego files on the WoT server."],
        "REMOTE_FILE_READ_FAILED" => [502, "deploy", "Could not read {fileName} on the WoT server."],
        "REMOTE_FILE_MODE_FAILED" => [502, "deploy", "Could not read the file permissions for {fileName} on the WoT server."],
        "REMOTE_TEMP_FILE_FAILED" => [502, "deploy", "Could not create a temporary file for {fileName} on the WoT server."],
        "REMOTE_FILE_WRITE_FAILED" => [502, "deploy", "Could not write or replace {fileName} on the WoT server."],
        "REMOTE_TEMP_CLEANUP_FAILED" => [502, "deploy", "Could not remove the temporary file for {fileName} on the WoT server."],
        "OPA_BUNDLE_BUILD_FAILED" => [500, "deploy", "Could not build the Rego policy bundle on the API server."],
        "OPA_BUNDLE_READ_FAILED" => [500, "deploy", "Could not read the Rego policy bundle on the API server."],
        "OPA_POLICY_INVALID" => [502, "deploy", "OPA rejected {fileName} at line {lineNumber}. Check the Rego rule at that location."],
        "OPA_BUNDLE_REJECTED" => [502, "deploy", "OPA rejected the Rego policy bundle. No deployment files were changed."],
        "OPA_VALIDATION_UNAVAILABLE" => [502, "deploy", "Could not run OPA validation on the WoT server. No deployment files were changed."],
        "OPA_VALIDATION_TIMEOUT" => [502, "deploy", "OPA validation did not finish within {timeoutSeconds} seconds. No deployment files were changed."],
        "APISIX_RESTART_FAILED" => [502, "deploy", "APISIX failed to restart after the policy update."],
        "APISIX_RESTART_TIMEOUT" => [502, "deploy", "APISIX did not finish restarting within {timeoutSeconds} seconds."],
        "REMOTE_COMMAND_FAILED" => [502, "deploy", "The WoT server could not complete the deployment operation {remoteOperation}."],
        "WOT_DEPLOYMENT_FAILED" => [502, "deploy", "The WoT policy deployment failed. Check the API logs for the affected DataServiceAccess records."],
        "RESTORE_FILE_FAILED" => [502, "rollback", "Could not restore the previous version of {fileName} on the WoT server. The deployed state is unconfirmed."],
        "RESTORE_NEW_FILE_FAILED" => [502, "rollback", "Could not remove the newly created file {fileName} during rollback. The deployed state is unconfirmed."],
        "RESTORE_APISIX_FAILED" => [502, "rollback", "Could not restart APISIX after restoring the previous files. The active configuration is unconfirmed."],
        "RESTORE_UNCONFIRMED" => [502, "rollback", "Could not confirm that the previous WoT configuration was restored. Check the deployed policies and APISIX routes."],
        "DATA_SERVICE_ACCESS_STATUS_FAILED" => [500, "status", "Could not set synchronized to {value} on DataServiceAccess {dataServiceAccessId}. Its stored status may be out of date."],
        "CONTRACT_DETAIL_STATUS_FAILED" => [500, "status", "Could not set synchronized to {value} on ContractDetail {contractDetailId}. Its stored status may be out of date."],
        "CONTRACT_DETAIL_STATUS_UNKNOWN" => [500, "status", "Could not determine the synchronization status of ContractDetail {contractDetailId} because the results for Role {roleId} are incomplete."],
        "SYNCHRONIZATION_UNEXPECTED" => [500, "status", "An unexpected error occurred during {step} for Workspace {workspaceId}. Check the API logs for the affected records."],
        "MANUAL_ROLE_WITHOUT_CONTRACT_DETAIL" => [400, "generate", "Role {roleId} has no ContractDetail in Workspace {workspaceId}. Link a ContractDetail before manually publishing this policy."],
        "MANUAL_REGO_POLICY_MISSING" => [400, "deploy", "No Rego/WoT DataServiceAccessCredential was found for DataServiceAccess {dataServiceAccessId}. Publish a Rego/WoT policy before deploying it."],
    ];

    public array $additionalErrors = [];

    public function __construct(public string $errorCode, public array $context = [], ?Throwable $previous = null)
    {
        [$status, $step, $template] = self::ERRORS[$errorCode];
        $this->context["step"] ??= $step;
        $message = preg_replace_callback('/\{(\w+)\}/', function ($match) {
            $value = $this->context[$match[1]] ?? "unknown";
            if (is_array($value)) {
                return implode(", ", $value);
            }
            return is_bool($value) ? ($value ? "true" : "false") : (string) $value;
        }, $template);
        parent::__construct($message, $status, $previous);
    }

    public static function attempt(string $code, array $context, callable $action): mixed
    {
        try {
            return $action();
        } catch (PolicyException $exception) {
            $exception->context += $context;
            throw $exception;
        } catch (Throwable $exception) {
            throw new self($code, $context, $exception);
        }
    }
}
