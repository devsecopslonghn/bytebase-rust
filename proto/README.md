# Pinned metadata descriptors

`metadata-descriptors.bin` is a deterministic FileDescriptorSet exported from the
pinned source's generated Go descriptors. Roots include UserProfile,
IdentityProviderConfig, MFAConfig, IamPolicy, GroupPayload, WorkloadIdentityConfig,
SubscriptionPayload, AuditLog, v1.AuditData, v1.Setting, ServerConfigPayload, WorkspacePayload, SelfHostSampleInstanceSetupPayload,
Project, ProjectWebhook, RolePermissions, Task, TaskRunResult and TaskRunLog. The adjacent manifest lists every
included file, including transitive imports. Runtime loads the committed
artifact directly. Neither protoc nor Go is required to run the Rust application.

Source SHA: 746a8d401e9ecce10deec8e0069efe67660cef11.
SHA256: dc3a397a3fac4d30153f106628724445813790bcd97a12e4994826cd595c5270.

```bash
python3 benchmarks/export_metadata_descriptors.py --source ../bytebase-source --go /path/to/go --check
```

Bytebase store schema provenance/license exceptions: `third-party/bytebase`.
Google protobuf descriptors were exported from google.golang.org/protobuf v1.36.12
(license in `third-party/protobuf`). Google API/type descriptors come from
`google.golang.org/genproto/googleapis/api v0.0.0-20261208174415-ec42e8b014cb`
`google.golang.org/genproto/googleapis/rpc v0.0.0-20261208174415-ec42e8b014cb`,
and `google.golang.org/genproto v0.0.0-20261201194521-28d205f37f71`
(Apache license retained in `third-party/googleapis`). Go-module versions are pinned
by the source revision, not dynamically fetched at Rust runtime.

The transitive buf/validate descriptor comes from
`buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go v1.36.12-20261204210525-474a40234d2e.2`
with its Apache license in `third-party/protovalidate`.

The protobuf JSON decoder uses DiscardUnknown matching backend/common/util.go.
A descriptor-aware guard additionally rejects duplicate field names/aliases which
prost-reflect otherwise accepts. Current behavior coverage is scoped to the metadata
types used by principal resolution; full API/Connect and all WKT/oneof corner cases
still require interoperability tests before claiming general protobuf JSON parity.

## Public service messages

`auth-descriptors.bin` contains the pinned v1 GetAuthenticationInfo request and
response messages, IdentityProviderType, the complete WorkspaceProfileSetting with
its nested PasswordRestriction and the imported protobuf Duration. The export groups
the selected descriptors in auth.proto for code generation. It does not
redeclare field numbers. `crates/bytebase-wire/build.rs` generates Rust using buffa-build without
invoking Go or protoc. The connect-web oracle independently reads the full
source service descriptors.

Regenerate with `python3 benchmarks/export_auth_descriptors.py --source ../bytebase-source`.
Add `--check` for byte comparison. See benchmarks/results/m2-auth-wire-descriptors.log
for the digest at this milestone.

The Login transport extends this set with LoginRequest, LoginResponse, User,
State, provider contexts, Timestamp and the transitive buf.validate descriptors.
The Rust validator reads the original field options. The validator implements selected string length and byte rules. The generated enums preserve their proto names.
See benchmarks/results/m2-login-wire-descriptors.log for the extended digest.

The REST session gateway also exports LogoutRequest and RefreshRequest.
Their empty field sets drive strict REST parsing and unknown-field errors.
The session milestone digest is in benchmarks/results/m2-auth-rest-descriptors.log.

The current export also covers the remaining AuthService messages,
GetActuatorInfo, the fifteen project methods, eight workspace methods,
five role methods, sixteen user methods, six service account methods, six workload identity methods,
six group methods, six identity provider methods, three sheet methods, three query history methods, two audit log methods, eleven saved query methods, two CEL methods, five review configuration methods, five organization policy methods, five database group methods, two database catalog methods, one instance role method, two changelog methods, four revision methods, seven release methods, five access grant methods, three subscription methods and four setting methods
listed in the root README.
It includes PermissionDeniedDetail, WebhookType, Activity, Label and the
imported CEL syntax, Expr, Status, Any, Color, FieldMask and protobuf wrapper definitions. See
benchmarks/results/m2-setting-write-auth-descriptors.log for the digest.

The AI chat slice adds the pinned Chat messages and role enum. The
ErrorInfo and RetryInfo descriptors support typed upstream error details.
See benchmarks/results/m2-ai-chat-descriptors.log for the descriptor hash.

Database reads add GetDatabase and BatchGetDatabases with their nested
Instance and DataSource messages. The storage descriptors now include
Instance and DatabaseMetadata. See the m2-database-read auth and metadata
descriptor logs for both hashes.

The database list slice adds request and response messages for
ListDatabases and SearchDatabases. The pinned descriptor digest is in
benchmarks/results/m2-database-list-descriptors.log.

The database write slice adds UpdateDatabaseRequest and both batch
messages together with GetDatabaseSchemaRequest and DatabaseSchema.
The reproducible digest is in m2-database-write-descriptors.log.

GetDatabaseMetadata uses the DatabaseSchemaMetadata storage descriptor
from github.com/bytebase/omni v0.0.0-20261211192002-39506855859e,
pinned by the Go reference module. The corresponding MIT license is
retained in third-party/omni/LICENSE. The transport messages come from
the pinned v1 database service.

Instance reads add Instance, SyncDatabases, Vendor, GetInstanceRequest,
ListInstancesRequest and ListInstancesResponse. InstanceRole is shared
with the role service. Both hashes are in the m2-database-metadata logs.

Instance lifecycle adds DeleteInstanceRequest and UndeleteInstanceRequest
from the pinned InstanceService. Restore returns Instance and deletion
returns google.protobuf.Empty. See m2-instance-lifecycle-descriptors.log.

Instance writes add CreateInstanceRequest, UpdateInstanceRequest,
BatchUpdateInstancesRequest and BatchUpdateInstancesResponse. The
transport shares Instance and DataSource with reads. The descriptor
hash is recorded in m2-instance-update-descriptors.log.

AddDataSourceRequest, RemoveDataSourceRequest and UpdateDataSourceRequest
reuse the existing Instance and DataSource transport definitions. The pinned
descriptor hash is recorded in m2-instance-sources-descriptors.log.

ListInstanceDatabaseRequest and ListInstanceDatabaseResponse are included
in the pinned InstanceService transport export. The descriptor digest
is in m2-pg-preview-descriptors.log.

GetIssueComment and ListIssueComments include the public IssueComment,
StatementAnchor and Position types. The export retains the nested Plan
specification types referenced by plan changes. See the pinned digest
in m2-issue-comments-descriptors.log.

GetReviewRunRequest and ReviewRun include the public run state and
google.rpc.Status. See m2-review-run-descriptors.log for the digest.

CreateIssueCommentRequest uses the pinned IssueComment message. See
m2-issue-comment-create-descriptors.log for the digest.

UpdateIssueCommentRequest uses the pinned IssueComment message. See
m2-issue-comment-update-descriptors.log for the digest.

GetIssue use the pinned Issue resource and approval enums.
See m2-issue-read-descriptors.log for the digest.

ListIssues and SearchIssues use the pinned Issue resource and approval enums.
See m2-issue-list-descriptors.log for the digest.

UpdateIssue use the pinned Issue resource and approval enums.
See m2-issue-edit-descriptors.log for the digest.

CreateIssue use the pinned Issue resource and approval enums.
See m2-issue-draft-descriptors.log for the digest.

GetPlan adds the full Plan resource and the nested Task.Status enum.
The remaining Task fields are outside this descriptor subset.
See m2-plan-read-descriptors.log for the digest.

ListPlans adds its request and response sharing the Plan descriptor.
See m2-plan-list-descriptors.log for the digest.

GetPlanCheckRun includes PlanCheckRun, StatementType and Advice.Level.
See m2-plan-check-read-descriptors.log for the digest.

CancelPlanCheckRun includes the request and empty response.
See m2-plan-check-cancel-descriptors.log for the digest.

CreatePlanRequest and UpdatePlanRequest share the Plan descriptor.
UpdatePlan uses the protobuf field mask and the allowMissing flag.
See m2-plan-write-descriptors.log for the digest.

Rollout reads include complete Task, Stage, Rollout, TaskRun and TaskRunLog
messages in the API descriptor set. The metadata manifest includes store
task, task run and log descriptors for PostgreSQL JSON decoding.

BatchCancelTaskRuns and BatchSkipTasks use the pinned RolloutService
request and response messages. The skip reason uses the validation limit
in the descriptor. See m2-task-skip-descriptors.log for the digest.

RunPlanChecksRequest and RunPlanChecksResponse include the optional spec
selector in the request. See m2-plan-queue-descriptors.log for the digest.

CreateRolloutRequest preserves presence of the optional target in Connect
and REST. The storage descriptors include PlanConfig and Issue to check
stored approval versions and normalized field names. See
m2-rollout-create-descriptors.log and m2-rollout-create-metadata.log.

BatchRunTasksRequest and BatchRunTasksResponse preserve the repeated
task names, optional run_time and skip_prior_backup. The descriptor
checks are in m2-task-run-batch-descriptors.log and
m2-task-run-batch-metadata.log.

RetryIssueApprovalRequest supports creator-initiated approval retries.
RunReviewRequest is included for manual issue reviews. See
m2-review-start-descriptors.log for the descriptor checksum.

GetTaskRunSessionRequest and TaskRunSession retain the nested Postgres
session, optional fields and repeated dependencies. The export checksum
is recorded in m2-task-session-descriptors.log.

PreviewTaskRunRollbackRequest and PreviewTaskRunRollbackResponse expose
the task run name and the generated statement. See the descriptor hash in
m2-task-rollback-descriptors.log.

The metadata descriptor set includes bytebase.store.Signal. PostgreSQL
notifications use proto JSON with a symbolic or numeric type and int64
fields. See m2-vote-cancel-metadata.log for the pinned artifact digest.

ApproveIssue, RejectIssue, RequestIssue and BatchUpdateIssuesStatus
use the pinned IssueService message descriptors. See m2-vote-cancel-descriptors.log.

The grant approval path decodes bytebase.store.AccessGrantPayload with the
pinned metadata descriptors before refreshing a requested duration.

The database sync slice includes both request and response messages for
SyncDatabase and BatchSyncDatabases from the pinned database service.
The export digest is recorded in m2-sync-scheduling-descriptors.log.

Release checks use the pinned CheckReleaseRequest, CheckReleaseResponse,
VCSUser and full Advice messages. Advice includes its status, code,
text, positions and rule type for both binary and JSON clients.

The SQL editor uses QueryRequest, QueryOption, QueryResponse,
QueryResult, QueryRow, RowValue and MaskingReason from the pinned SQL
service. The direct dependency on google/protobuf/struct.proto resolves
the NULL and structured value branches of RowValue.

GetSchemaString and GetDatabaseSDLSchema use the pinned database
service request and response messages, including the object and SDL
format enums. The wire schema for an SDL download carries raw bytes
and a content type. Proto JSON transports the bytes as base64.

SQLService.Export uses ExportRequest, ExportResponse, ExportDestination
and the existing ExportFormat enum. Download content carries ZIP bytes
on binary Connect and a base64 string on JSON transports.

CreateAccessGrantRequest carries a project parent and an AccessGrant.
The REST binding takes the nested grant as its body. The existing
expiration oneof preserves the distinction between TTL and expire time.

DiffMetadataRequest embeds the complete target DatabaseMetadata. DiffSchemaRequest
uses a oneof for SDL text and changelog names, including an explicitly empty
schema string. The REST bindings take the source name from the URL.

Sample project instance admission includes PrepareSampleProjectInstanceRequest
for the retained Connect-Web client and the project-scoped REST binding.
DiscoverNeonBranches uses the pinned request, response, branch, database
and project failure messages. Register the existing Google RPC detail
descriptors for JSON serialization of partial failures inside Status.

ImportInstances includes the credential, source and outcome oneofs.
A missing password requests provider resolution. An explicitly empty password
fails admission. Each accepted entry returns an imported instance or a
failure with a creation outcome and Google RPC Status.
