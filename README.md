# Bytebase Rust migration

Work in progress: full backend replacement of
[devsecopslonghn/bytebase](https://github.com/devsecopslonghn/bytebase), retaining
React/TypeScript as the compatibility client.

The nonembedded server exposes health and security headers. With initialized
PostgreSQL metadata it serves these Connect and REST methods.

- All ten AuthService methods, including Login, Signup, Refresh and Logout.
- ActuatorService.GetActuatorInfo for authenticated workspace bootstrap.
- WorkspaceService GetWorkspace, ListWorkspaces, UpdateWorkspace, GetIamPolicy, SetIamPolicy, LeaveWorkspace, DeleteWorkspace and RotateDirectorySyncToken.
- RoleService ListRoles, GetRole, CreateRole, UpdateRole and DeleteRole.
- UserService GetCurrentUser, GetUser, BatchGetUsers, ListUsers, CreateUser, UpdateUser, UpdateEmail, DeleteUser, UndeleteUser, RequestReauthCode, ChangePassword, StartMFAEnrollment, EnableMFA, DisableMFA, RegenerateRecoveryCodes and ConfirmRecoveryCodes.
- GroupService GetGroup, BatchGetGroups, ListGroups, CreateGroup, UpdateGroup and DeleteGroup.
- IdentityProviderService GetIdentityProvider, ListIdentityProviders, CreateIdentityProvider, UpdateIdentityProvider, DeleteIdentityProvider and TestIdentityProvider.
- ServiceAccountService CreateServiceAccount, GetServiceAccount, ListServiceAccounts, UpdateServiceAccount, DeleteServiceAccount and UndeleteServiceAccount.
- WorkloadIdentityService CreateWorkloadIdentity, GetWorkloadIdentity, ListWorkloadIdentities, UpdateWorkloadIdentity, DeleteWorkloadIdentity and UndeleteWorkloadIdentity.
- CelService BatchParse and BatchDeparse.
- OrgPolicyService GetPolicy, ListPolicies, CreatePolicy, UpdatePolicy and DeletePolicy.
- DatabaseGroupService ListDatabaseGroups, GetDatabaseGroup, CreateDatabaseGroup, UpdateDatabaseGroup and DeleteDatabaseGroup.
- InstanceService GetInstance, ListInstances, DeleteInstance and UndeleteInstance. CreateInstance, UpdateInstance, BatchUpdateInstances, AddDataSource, UpdateDataSource and RemoveDataSource support stored metadata and basic password data sources for PostgreSQL and MySQL. ListInstanceDatabase and CreateInstance validation support PostgreSQL password connections with verified TLS and plaintext on literal loopback IPs. Inline certificates support full configuration and masked rotation. SyncInstance, BatchSyncInstances and initial discovery on registration support these PostgreSQL connections.
- PlanService GetPlan with database specs, issue status, check counts and rollout stages.
- PlanService ListPlans with project permissions, CEL filters, pagination and batched rollout summaries.
- PlanService GetPlanCheckRun with report details, advice levels, positions and affected row counts.
- PlanService CancelPlanCheckRun with version checks and PostgreSQL replica notifications. Matching signals interrupt blocked plan check reads on the local worker and on replicas.
- PlanService CreatePlan and UpdatePlan for metadata and specs, including draft synchronization and SQL Review V2 replacement on targeted spec edits. Spec edits invalidate approval on submitted database changes, including edits that remove the last target.
- PlanService RunPlanChecks and SQL queue writes from plan creation and edits for direct targets and nonempty database groups. Local writes wake the worker after enqueue. The Rust worker handles stale versions, empty targets, missing groups and missing sheets. It reports missing targets, oversized sheets and unsupported checks on selected engines. SQL Review V2 reports missing schema or data sources for simple PostgreSQL and MySQL constant projections. PostgreSQL supports empty change summaries for those projections on plain loopback targets. General SQL analysis remains queued.
- Submitted database issues enter approval evaluation after a completed check. Workspaces without the approval workflow feature can record a skipped approval. Licensed rules cover creation and direct changes without SQL classification. After a successful check, an approved change plan can create a rollout when its review is current and no threads are open. The worker can finish reviews without a SQL evaluator on ClickHouse and Redis when AI is unconfigured.
- Replica heartbeats and stale run detection for plan checks, tasks and reviews, with a replica limit check on periodic scans.
- Startup and hourly cleanup of expired authentication records, idle OAuth clients, old login attempts and inactive VCS provider users.
- PlanService validates gh-ost flags on change sheets. The worker reports unsupported engines. Live MySQL and MariaDB migration checks remain pending.
- RolloutService GetRollout, ListRollouts, GetTaskRun, ListTaskRuns and GetTaskRunLog.
- GetTaskRunSession reads PostgreSQL activity, including sessions blocked by a task and sessions blocking it. The connection uses the same transport restrictions as database preview.
- PreviewTaskRunRollback generates PostgreSQL restore SQL for supported UPDATE and DELETE statements in the logged backup range, including multiple assignments, quoted names and ordinary text. The API only returns a preview.
- RolloutService CreateRollout for change sheets with direct targets and database groups. An omitted or empty target selects all stages in the pinned implementation. Database creation specs generate project sheets and tasks for the 14 engines enabled by the reference server. Versioned releases retain per-database snapshots of pending files, applied counts and deleted revisions.
- RolloutService BatchRunTasks queues manual and scheduled attempts, including retries. The pending scheduler promotes due attempts to AVAILABLE under rollout and database limits.
- The task scheduler tracks the ten-minute HA grace period and checks migration target drift before execution. Failure notification delivery remains pending.
- The Rust PostgreSQL worker runs up to two admitted non-release attempts per replica. One reconnecting listener routes cancellation to the matching project and task run.
- The first PostgreSQL migration can capture an empty public schema or simple integer and text tables, including integer or UUID primary keys in index order. More complex schemas still require existing history.
- Simple PostgreSQL public tables support CREATE TABLE, DROP TABLE, ADD COLUMN, DROP COLUMN, table and constraint renames, RENAME COLUMN and changes to NOT NULL. Mixed DDL and DML sheets record the resulting schema, including after rollback and partial autocommits. Table-level primary keys support up to 16 columns on integer and UUID tables. On new tables within a transaction, ADD PRIMARY KEY accepts integer and UUID columns and an optional constraint name. DDL with prior backup remains open.
- PostgreSQL versioned releases support up to 16 project-owned SQL files on the same simple schemas as first-time synchronization. Retry skips live versions. Declarative releases and arbitrary DDL remain open.
- Committed task promotions wake the PostgreSQL executor. It supports one level of AND/OR grouping, comparisons, BETWEEN, literal IN lists, boolean and null tests, and IS DISTINCT FROM. UPDATE assignments can use a literal or a column with one arithmetic operation on an unsigned decimal. For prior backup, INSERT-only sheets check synchronized metadata. Supported UPDATE and DELETE sheets can archive affected rows by table in an existing bbdataarchive schema before migration. Schema refreshes include supported backup tables in metadata and exclude them from restore SQL. The PostgreSQL migration worker records baseline sync failures for instances without data sources and missing sheets or releases after a baseline. It can execute schema-qualified INSERT, UPDATE and DELETE statements with integer, decimal, ordinary text, boolean and NULL literals and quoted identifiers with an existing changelog, including scoped autocommit, transactional isolation directives, rollback, project lock timeout retries and cancellation via replica signals. Deferred PostgreSQL constraints can fail at commit. The worker reports the failed commit and retries confirmed lock timeouts within the project limit.
- RolloutService BatchCancelTaskRuns and BatchSkipTasks with PostgreSQL signals and completion tracking. Supported PostgreSQL tasks accept cancellation signals. Webhook delivery remains pending.
- IssueService GetIssue with approval status, role grants and plan references.
- IssueService CreateIssue and UpdateIssue allowMissing for draft database plans. New drafts with SQL targets request a review after commit.
- IssueService UpdateIssue for title, description, labels and submission of database drafts in projects without webhooks. Changing labels before rollout resets approval on submitted change plans.
- IssueService ListIssues and SearchIssues with project grants, draft exclusion, approval filters and ordered paging. Complex query segmentation can differ from Go.
- IssueService RetryIssueApproval supports creator retries on submitted database changes. Grant activation and approval notifications remain open.
- IssueService ApproveIssue, RejectIssue and RequestIssue for database changes, with role, creator, editor and generation checks. BatchUpdateIssuesStatus covers submitted issues. Final votes on existing grant requests can refresh an access duration or update project IAM. Grant creation and retry are pending.
- IssueService RunReview replaces queued or running attempts. The worker handles empty reviews on supported targets and when standard rules are disabled. It reports missing or incorrectly scoped direct targets and missing schema metadata on supported PostgreSQL and MySQL targets. General engine analysis and AI execution remain open.
- PostgreSQL and MySQL reviews support explicit SQL-only rules for missing WHERE, comparisons with NULL, DROP, TRUNCATE and RENAME on bounded sheets. Matching findings retain their threads across reruns.
- SQL Review V2 can review a mix of clean and flagged one-line PostgreSQL or MySQL writes under explicit missing WHERE and NULL comparison rules. A corrected review can clear the last open finding and trigger an approved rollout.
- SQL Review V2 checks CREATE TABLE statements and subsequent ADD PRIMARY KEY on the same new tables for missing primary keys under explicit PostgreSQL and MySQL policies. Supported forms include inline and composite integer keys, plus named PostgreSQL keys added later in the sheet.
- Independent empty reviews can complete concurrently. The pinned default rules and explicit syntax-only policies support constant projections on synchronized PostgreSQL and MySQL targets for a single sheet up to 64 KiB. An abandoned review fails after heartbeat expiry and can be retried through RunReview.
- Review completion requests another rollout check after resolving old findings, including plans without a current check.
- IssueService GetReviewRun, GetIssueComment and ListIssueComments, with scoped replies, review events and pagination.
- IssueService CreateIssueComment for plain comments, threads, replies and SQL statement anchors.
- IssueService UpdateIssueComment supports text edits, reopening, resolution and allowMissing. Resolving a thread on a linked issue requests an automatic rollout check.
- DatabaseService GetDatabase, BatchGetDatabases, ListDatabases, SearchDatabases, UpdateDatabase, BatchUpdateDatabases, GetDatabaseSchema and GetDatabaseMetadata for stored schemas. SyncDatabase, BatchSyncDatabases and cache misses refresh supported PostgreSQL schemas. Every 15 minutes, eligible PostgreSQL instances are checked for discovery and overdue schema refreshes.
- DatabaseService GetSchemaString and GetDatabaseSDLSchema for a subset of stored PostgreSQL metadata, including single-file SQL and multi-file ZIP downloads.
- DatabaseCatalogService GetDatabaseCatalog and UpdateDatabaseCatalog.
- InstanceRoleService ListInstanceRoles and ChangelogService GetChangelog and ListChangelogs.
- RevisionService ListRevisions, GetRevision, BatchCreateRevisions and DeleteRevision.
- ReleaseService GetRelease, ListReleases, ListReleaseCategories, CreateRelease, DeleteRelease, UndeleteRelease and the Go UpdateRelease rejection. CheckRelease compares versioned file hashes and checks bounded constant SELECT statements on supported targets. Declarative analysis and AI linting remain open.
- AccessGrantService GetAccessGrant, ListAccessGrants, SearchMyAccessGrants, ActivateAccessGrant and RevokeAccessGrant.
- SubscriptionService GetSubscription, ExportVCSProviderUsers and self-hosted UploadLicense.
- AIService Chat with OpenAI Chat Completions and Responses, Azure OpenAI, Claude and Gemini. Provider checks use loopback fixtures.
- SettingService ListSettings, GetSetting, TestEmailSetting and UpdateSetting for MCP, AI, email, SharePoint export, environments, data classification, workspace profiles, semantic types, workspace approval rules and messaging providers.
- ReviewConfigService GetReviewConfig, ListReviewConfigs, CreateReviewConfig, UpdateReviewConfig and DeleteReviewConfig.
- AuditLogService SearchAuditLogs and ExportAuditLogs (CSV, JSON and XLSX).
- SQLService Query for bounded constant SELECT statements and their EXPLAIN plans in text, JSON, XML or YAML against a PostgreSQL database with automatic or explicit data source selection. Applies licensed workspace and project row limits to reads, including integer UNION ALL chains and existing numeric LIMIT clauses. The workspace policy controls admin selection when readers exist. Includes shared and project-scoped names, audit records and query history.
- SQLService Export for the same bounded PostgreSQL reads. Download a ZIP with the SQL and one CSV or JSON file per result. Admin mode, encrypted downloads and remote delivery remain open.
- QueryHistoryService GetQueryHistory, SearchQueryHistories and ListQueryHistories, including the three deprecated SQLService RPCs used during upgrades.
- SavedQueryService GetSavedQuery, GetSavedQueryPolicy, SetSavedQueryPolicy, UpdateSavedQueryStar, MoveMySavedQueries, DeleteSavedQuery, ListSavedQueries, SearchSavedQueries, SearchSavedQueryFolders, CreateSavedQuery and UpdateSavedQuery.
- SheetService CreateSheet, BatchCreateSheets and GetSheet.
- ProjectService ListProjects, SearchProjects, GetProject, BatchGetProjects,
  CreateProject, UpdateProject, DeleteProject, BatchDeleteProjects,
  UndeleteProject, GetIamPolicy, SetIamPolicy, AddWebhook, UpdateWebhook,
  RemoveWebhook and TestWebhook. Managed sample cleanup and full CEL
  conversion remain open. Custom roles are scoped to their
  owning workspace. See [reviewed differences](docs/rust-migration/decisions.md).

The backend is under development. Remaining work includes general webhook delivery,
query execution, engines, jobs, metadata migration, full frontend
workflows and [other services](docs/rust-migration/feature-matrix.yaml).
Use disposable environments for testing.

```bash
cargo build --locked
BYTEBASE_LISTEN=127.0.0.1:8080 BYTEBASE_SAAS=false cargo run --locked
curl -i http://127.0.0.1:8080/healthz
```

Defaults: loopback port 8080, self-hosted headers. BYTEBASE_SAAS accepts true/false.
SIGINT/SIGTERM drains for up to 10 seconds. Optional BYTEBASE_METADATA_URL enables
these routes against dedicated PostgreSQL. For verified TLS use a single TCP host in a
PostgreSQL URL with `sslmode=verify-full&sslrootcert=/path/ca.pem`. For mutual TLS
add both `sslcert` and `sslkey` PEM paths. For live credential rotation, set
BYTEBASE_METADATA_URL to the absolute path of a file containing the URL.
Keep the same host, port, database, user and TLS mode. The server probes a changed
URL before switching pools. Restart for certificate changes at unchanged paths.
For local disposable metadata explicitly set
`sslmode=disable`. Startup creates an empty metadata schema or automatically
applies the [pinned metadata migrations](resources/migrations/README.md)
from 3.5.14 through 3.25.3. Use a snapshot for recovery before an upgrade.
Other versions, cross-database metadata switching, source CLI/config compatibility, development CORS,
embedded frontend assets and remaining protocol/config behavior are unfinished.
BYTEBASE_RELEASE_MODE selects pinned license verification keys (`dev`, the default,
or `prod`); it is a startup setting, never a request parameter.

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
npm --prefix benchmarks/connect-web-client ci --ignore-scripts --no-audit --no-fund
python3 benchmarks/verify_http.py --source ../bytebase-source --go /path/to/go --binary target/release/bytebase-rust
python3 benchmarks/verify_tokens.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/token_probe
python3 benchmarks/verify_cel.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/cel_probe
python3 benchmarks/export_cel_patch.py --check
python3 benchmarks/verify_cel.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/iam_condition_probe --variant partial --fixtures benchmarks/fixtures/cel-partial-expressions.json
python3 benchmarks/verify_cel_limits.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/iam_condition_probe
python3 benchmarks/verify_workspaces.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/workspace_probe
python3 benchmarks/verify_sessions.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/session_probe
python3 benchmarks/verify_principals.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/principal_probe
python3 benchmarks/verify_credentials.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/credential_probe
python3 benchmarks/verify_mfa.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/mfa_probe
python3 benchmarks/verify_login_workspace.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/login_workspace_probe
python3 benchmarks/export_metadata_descriptors.py --source ../bytebase-source --go /path/to/go --check
python3 benchmarks/export_license_config.py --source ../bytebase-source --go /path/to/go --check
python3 benchmarks/verify_session_policy.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/session_policy_probe
python3 benchmarks/verify_connect.py --source ../bytebase-source --go /path/to/go --node /path/to/node --binary target/release/examples/connect_probe
python3 benchmarks/verify_logout.py --source ../bytebase-source --go /path/to/go --node /path/to/node --binary target/release/bytebase-rust
python3 benchmarks/verify_refresh.py --source ../bytebase-source --go /path/to/go --node /path/to/node --binary target/release/bytebase-rust
```

Go 1.27.5 and the pinned separate source checkout are development-oracle prerequisites;
neither Go nor protoc is needed to run the Rust binary. PostgreSQL gates require
`initdb`, `pg_ctl`, `createdb`, `psql`, and the full-app gate also `pg_dump` (`pg_config`
can locate binaries). They create and remove isolated Unix-socket clusters/databases.
No production metadata is used by these harnesses. Connect-web uses source lockfile
package versions and Node 22; browser CORS/cookies and UI workflows remain unverified.

The synthetic Connect runtime gate preserves documented discrepancies; it does not
certify full Connect parity. See [evaluation](docs/rust-migration/connect-runtime-evaluation.md)
and [actual Logout scope](docs/rust-migration/logout-slice.md). Cold principal reads
are tested; cache TTL/invalidation, request cancellation and other listed gaps still
count as incomplete for the full migration. No memory improvement claim is made.
Signed license/effective entitlement, workspace session durations and cookie issuance
are implemented dependencies, with 74 Go/Rust differential cases, and are now wired
into Refresh. See [session policy scope](docs/rust-migration/session-policy.md).
The development CEL candidate matches 101/134 outcomes; 33 known differences prevent
auth adoption. See [CEL evaluation](docs/rust-migration/cel-runtime-evaluation.md).
The local checked partial CEL fork matches all 2,488 expanded outcomes, and conditional
workspace discovery passes 47 real-Store comparisons. See [scope and remaining gaps](docs/rust-migration/partial-cel-workspace.md);
Refresh uses this workspace read. Fork provenance, licenses and reviewable source
patch are in crates/bytebase-cel. See [Refresh scope and known diagnostic gaps](docs/rust-migration/refresh-slice.md)
for full-app session rotation and cancellation evidence.
Login integrates [password checks](docs/rust-migration/password-credentials.md),
[MFA](docs/rust-migration/mfa-credentials.md), [workspace selection](docs/rust-migration/login-workspace.md),
workspace provisioning and session issuance. The milestone reports above
describe their original test boundaries. Current full-app evidence and
unresolved differences are tracked in the migration results.

Additional local comparisons with the pinned server use the release
build and Node dependencies installed above.

```bash
python3 benchmarks/export_roles.py --source ../bytebase-source --check
python3 benchmarks/verify_login.py --source ../bytebase-source
python3 benchmarks/verify_actuator.py --source ../bytebase-source
python3 benchmarks/verify_project_list.py --source ../bytebase-source
python3 benchmarks/verify_project_create.py --source ../bytebase-source
python3 benchmarks/verify_project_update.py --source ../bytebase-source
python3 benchmarks/verify_project_delete.py --source ../bytebase-source
python3 benchmarks/verify_project_iam.py --source ../bytebase-source
python3 benchmarks/verify_project_policy.py --source ../bytebase-source
python3 benchmarks/verify_project_webhook.py --source ../bytebase-source
python3 benchmarks/verify_project_delivery.py --source ../bytebase-source
python3 benchmarks/verify_workspace_read.py --source ../bytebase-source
python3 benchmarks/verify_workspace_rotate.py --source ../bytebase-source
python3 benchmarks/verify_workspace_iam.py --source ../bytebase-source
python3 benchmarks/verify_workspace_leave.py --source ../bytebase-source
python3 benchmarks/verify_workspace_delete.py --source ../bytebase-source
python3 benchmarks/verify_roles.py --source ../bytebase-source
python3 benchmarks/verify_user_read.py --source ../bytebase-source
python3 benchmarks/verify_sharepoint_url.py --source ../bytebase-source
python3 benchmarks/verify_sharepoint_graph.py --source ../bytebase-source
```

See [progress](docs/rust-migration/progress.md),
[feature matrix](docs/rust-migration/feature-matrix.yaml),
[results](docs/rust-migration/results.md) and
[descriptor provenance](proto/README.md). Translated Bytebase portions retain source
license exceptions/notices in third-party/bytebase; descriptor/Go notices are retained
under third-party. There is no blanket MIT relicensing claim for the rewrite.
