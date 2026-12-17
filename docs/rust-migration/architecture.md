# Architecture

Observed: Go startup backend/bin/server/main.go and cmd/root.go builds a server
backed by PostgreSQL metadata (backend/migrator/migration/LATEST.sql). Managed target
databases are separate from metadata. backend/server/grpc_routes.go registers
Connect handlers; echo_routes.go supplies HTTP, directory sync, OAuth2, MCP, LSP,
metrics and frontend fallback. frontend/package.json uses React/TypeScript and
@connectrpc/connect-web. Runners live under backend/runner.

Proposed: retain the frontend; port the backend into Rust in vertical slices.
M1 uses Axum/Tokio only for HTTP and process lifecycle. This does not select a
Connect/protobuf implementation. Plain serde defaults or tonic alone are not
assumed compatible. Metadata access, CEL evaluation and engine parser replacements
remain undecided pending executable probes. Do not create empty domain layers.
No Go subprocess/FFI will be used by the Rust application in M1; the Go reference
probe is a development-only oracle. No scheduler or database is touched in M1.

### Observed M2 runtime

Axum mounts Signup, Login, Logout, Refresh and GetAuthenticationInfo via connectrpc when
the metadata pool is configured. GetAuthenticationInfo also serves its two
REST GET bindings. The session methods also expose REST POST endpoints. Signup shares the
Login session and audit paths and always issues web cookies.
The v1 message types are generated at build time from
pinned descriptors. Connect Login handles password, MFA and email-code flows with
optional caller identity and database audit. OAuth2 and OIDC exchange
authorization codes and map claims before shared account provisioning.
OIDC Login performs fresh discovery and JWKS verification and can update
local group memberships. LDAP uses ldap3 with Rustls for TLS connections,
shares the password attempt store and supplies mapped user data to the same
provider account flow. Audit streaming remains open.
GetAuthenticationInfo selects public fields explicitly and uses reqwest for
OIDC discovery. Go runs only in development comparisons and fixture generation.
See logout-slice.md, connect-runtime-evaluation.md and results.md for limits.

## Protected workspace switching

Connect and POST /v1/auth:switchWorkspace share a handler. Descriptor checks
run before admission. AuthService verifies general API token use and resolves
the active source principal. WorkspaceStore checks the target, including
self-hosted allUsers access. LoginPolicy enforces target email and MFA rules.
The shared MFA claim and verification steps preserve the attempt budget.
SessionPolicy loads groups from the source workspace and returns the target
workspace in the user response. Refresh and SwitchWorkspace share atomic
session consumption and apply separate expiration rules.

## Workload identity policy

auth::wif evaluates subject patterns and audience lists independently of key
retrieval. These functions assume previously verified claims. The offline
wif_probe example only evaluates policy and cannot issue credentials.

WorkloadToken separates compact JWS parsing from key selection and verified
claim checks so malformed tokens can fail before network access. The issuer
and key set come from trusted configuration. Only a verified Actor reaches
the future token issuer. The signature code is shared with OIDC Login.

KeyCache keeps distinct issuer and direct JWKS entries sharing immutable
key sets and their original fetch timestamp. Discovery checks the returned
endpoint separately. The downloader pins DNS answers for one HTTPS request
and limits each decoded response to one MiB.

## ExchangeToken

Connect and POST /v1/auth:exchangeToken share validation, workload lookup
and credential issuance. AuthService clones share a KeyCache. The lookup
decodes the stored protobuf configuration and releases the database
connection before issuer discovery. A successful exchange returns a one-hour
access token with a federated actor. It creates no browser session.

## ResetPassword

Connect and POST /v1/auth:resetPassword share the email-code verifier with
Login. Each lookup and conditional delete includes the purpose. Both use
the EMAIL_CODE attempt budget. Only the workspace resolved from the verified
user determines policy and audit. Bcrypt uses the bounded worker pool.
PrincipalResolver updates the password hash and profile in one transaction.

## Verification mail

RequestPasswordReset and SendEmailLoginCode resolve EMAIL from the specified
workspace or EMAIL_CONFIG when unscoped. Only an active end user with
membership in the named workspace establishes an audit parent. The server
stores HMAC-SHA256 of a six-digit code. A conditional upsert arbitrates
concurrent sends. The database connection is released before SMTP.
ResetPassword and Login verify codes using the same digest and separate
purposes. SMTP supports plain text verification messages, implicit TLS,
STARTTLS and unauthenticated, PLAIN, LOGIN and CRAM-MD5 configurations.

## Authenticated workspace bootstrap

GetActuatorInfo reuses general access-token admission. The verified workspace
is the only workspace selector. Connect and GET /v1/actuator/info share
ActuatorInfo. Metadata reads cover active project and instance state, IAM
seats, current AI and MCP settings, sample setup, and configuration features
outside the effective license. VCS counts use a 90-day window and 1,024
workspace entries cached for a minute. Replica count uses a shared 30-second
snapshot with a floor of one. The local Rust server uses external PostgreSQL.

### Project reads

ProjectQuery binds the workspace and filter values as PostgreSQL parameters.
Only allowlisted identifiers and ordering clauses enter SQL. One extra row
determines continuation. Webhooks are fetched in a second batched read and
projected without the delivery URL. Page uses the pinned store PageToken
descriptor and carries the optional timestamp through the next token.
The example calls this layer on a fixture workspace. Public access requires
a separate authorization check before executing the query.

### Workspace permissions

ListProjects authenticates the access token and evaluates bb.projects.list
before parsing the request's page token or filter. Direct, group and
self-hosted allUsers matches are conditional on a valid binding and a
permission granted by the role. Group lookup and custom role failures grant
nothing. The public response is encoded with generated v1 wire types.
Connect and GET /v1/projects share the method and typed PermissionDeniedDetail.
Project filters run with a separate 16 MiB stack and no CEL macro expansion.

SearchProjects shares the workspace query with ListProjects. It checks
bb.projects.get after pagination, first at workspace scope. Without that
grant, one workspace-scoped policy read covers the page. The response
retains the original row order and token. Project-level allUsers includes
authenticated workspace members in both deployment modes.

GetProject and BatchGetProjects resolve project IDs in the caller's
workspace with deleted rows included. Authorization checks all distinct
IDs before projecting any results. The response restores input order
and duplicates. An empty batch requires a workspace-level grant.

### Project creation

CreateProject validates the pinned title constraint, resolves the caller
and requires bb.projects.create at workspace scope. The handler validates
the resource ID, labels and opaque colors. It selects writable settings
explicitly and applies the first workspace classification when available.
The project and initial projectOwner binding commit together. The common
audit writer receives a redacted request and the handler result separately.

### Project restoration

UndeleteProject reuses the workspace-scoped resolution path with the
bb.projects.undelete permission. Active projects skip the update. Archived
projects update only the deleted flag and then reload settings and webhooks.
The REST path takes precedence over the body's project name. Project audit
entries use the resolved project as parent for restoration, while creation
uses the workspace.

### SharePoint destination inputs

The Rust normalizer processes a pasted library, browser view or copied
folder path offline. It inspects the original authority and decoded segments
before constructing the canonical URL. It neither connects to the supplied
host nor establishes that a folder is readable. The Graph resolver and
export client remain separate work.

### Microsoft Graph folder lookup

The SharePoint client uses the existing reqwest transport with fixed commercial
cloud origins. It exchanges application credentials for a Graph token and
sends the decoded destination as a base64url share identifier. Only a folder
or drive root with both item and drive IDs is usable. Each application has
its own token and one-minute resolution cache. A configuration change replaces
the cached client. An explicit refresh failure removes the corresponding entry.

### Project updates

UpdateProject resolves the project in the authenticated workspace before
authorization. With allow_missing set, the same caller must also hold the
create permission. REST PATCH infers sorted protobuf paths from the request
body when a mask is absent. Explicit masks take precedence. The handler
validates only selected settings, preserves other fields, applies one
workspace-scoped update, reloads the project and records a redacted audit.
Nonempty SharePoint destinations require the export entitlement, workspace
application settings and successful Graph resolution before storage.

### Project archival and purge

DeleteProject and BatchDeleteProjects share authorization and preflight.
Archive updates active project flags in one statement. Purge runs on one
connection in a transaction. It deletes dependent rows before their parents,
moves surviving saved queries and databases on shared instances to the
workspace default, and retains shared sheet content. The final DELETE must
return every requested ID under the workspace and archived predicates.
A missing ID rolls back all preceding changes. Each distinct resolved
project receives an audit entry, including on handler errors.

### Reading project IAM policies

GetIamPolicy authorizes the requested project, including archived projects,
and reads the IAM payload and update timestamp from the same row. It
converts stored principal names to API members, skips bindings left with no
members and preserves condition metadata. The CEL parser produces the
expression tree for the response independently of permission evaluation.
The encoder assigns comparison IDs before the right operand and logical
operator IDs after both operands to match the Go parser.

### Project IAM replacements

SetIamPolicy acquires PostgreSQL advisory transaction lock 1008 with
hashtext of the workspace, PROJECT and resource joined by slashes. This
serializes writes even before a policy row exists. Under SELECT FOR UPDATE
it checks the expected etag and validates bindings gaining members against
the policy being replaced. Rust prepares the response before the upsert.
The audit log carries a v1.AuditData value with added and removed members
and conditions. The metadata descriptor set includes that type for Any
decoding.

### Project webhook mutations

Connect and REST share one mutation handler. It checks project update
permission, rejects archived parents, and requires an external URL on
create and update. A missing webhook with allow_missing uses creation
semantics. PostgreSQL assigns webhook IDs. Lookup, update and deletion
use both the project and webhook ID. Reads reload the parent through the
existing projection that omits destination URLs. The audit request removes
the URL independently of the returned project.

### Project webhook test delivery

TestWebhook validates the caller's project update permission before resolving
a saved URL. The stored webhook must belong to the same project. The handler
checks the destination against the requested provider and uses the principal
row for the actor. The renderer builds the provider's test event, sharing
Teams workflow detection with the read projection. Provider failures are
returned in TestWebhookResponse.error. For a saved destination, only the
HTTP status or a generic failure is returned.

The differential harness compiles a temporary Go entry point with a local
HTTP transport and runs the Rust router in a unit test executable. Both
send to a Python loopback receiver that compares content type and decoded
request JSON. The endpoint override is compiled out of Rust release builds.

### Workspace branding and policy reads

GetWorkspace resolves workspaces/- from the verified session. Anonymous
self-hosted callers get the first active workspace. SaaS returns an empty
message for an anonymous default read and verifies membership for named
reads. ListWorkspaces delegates to the existing membership store and its
condition evaluation. Only name, title and logo are exposed.

Workspace IAM reads use the same policy projection as project reads after
workspace authorization. UpdateWorkspace merges the selected fields into
the active row, preserves other settings and reloads it before auditing.
The custom logo field requires the enterprise feature.

Workspace token rotation authorizes the named workspace, parses the exact
resource again and checks FEATURE_DIRECTORY_SYNC before creating a UUIDv4.
Only its SHA-256 digest enters the store. PostgreSQL locks WORKSPACE_PROFILE
through decode, replacement and commit. The RPC constructs its response
after the audit writer serializes the redacted outcome.

Workspace and project IAM writers share the validator, change calculation
and advisory lock protocol. The workspace path also checks active admins
and seats. The previous policy and seat lookup use the writer's transaction
so competing replacements cannot race the limit check. SMTP invites expand
groups and exclude existing members after a successful commit.

LeaveWorkspace validates membership in the requested workspace independently
of current session membership. It excludes the caller when resolving active
admins through users, groups and allUsers. Removing group membership precedes
the advisory-locked IAM patch. Leaving the current workspace reuses the
SwitchWorkspace session issuer, including refresh ownership checks and
absolute expiry. Audit serialization uses the Login response allowlist.

DeleteWorkspace authorizes the current workspace and checks SaaS mode before
comparing the requested name. It reads SubscriptionPayload and attempts
immediate cancellation with proration before soft deletion. A failed billing
attempt leaves deletion eligible, as in the pinned handler. The next workspace
and cookie logic is shared with LeaveWorkspace. The production billing client
uses the Stripe API version from the pinned Go SDK and requires both Stripe
environment secrets. Only the unit-test binary uses the loopback fixture.

RoleService uses the pinned built-in catalog for display order and names,
the same permission sets as authorization for grants and the pinned
permission manifest for input validation. PostgreSQL supplies custom roles.
Each read scopes custom roles to the authenticated workspace. The metadata
primary key for role IDs still spans workspaces. Changes affect the next
permission check because custom grants are read from PostgreSQL.

GetCurrentUser uses the authenticated principal. GetUser and BatchGetUsers
validate end-user addresses before a set-based principal lookup. A single
workspace group query supplies the requested users. The response follows
the original request order and preserves repeated names. The shared Login
projection omits the last-workspace hint and emits only the MFA enabled flag.

ListUsers checks workspace list permission before parsing pagination and CEL.
Project filters require a second permission check against workspace and
project grants. The SQL membership predicate uses direct users and allUsers
from the selected project's policy and workspace policy, excluding workspace
roles in both. A single EXISTS check avoids duplicates before pagination.
List and batch reads share the public user projection and group lookup.

DeleteUser and UndeleteUser authenticate before their custom handlers.
Both return unimplemented in SaaS mode. Self-hosted calls check the
specific workspace permission, then the target account and applicable
admin or seat guard. The principal update and returned metadata decode
share a transaction. Policy checks precede that transaction as in Go.
Concurrent account changes can therefore observe the same preflight state.
Audits retain public identity and MFA status and omit phone, groups,
profile and secrets.

CreateUser authenticates and checks bb.users.create, then applies the
self-hosted account rules. It shares domain and password restrictions
with login and signup. Administrative creation inserts a principal
without issuing a login session or granting a role. Creation and
restoration use the same allowlist for user audit fields.

UpdateUser separates self-edits from administrative changes. A missing
target with allowMissing enters account creation after a create permission
check. REST PATCH can infer the field mask from the body. SQL assignments
come from selected, supported fields so unrelated column triggers stay
idle. Profile and password metadata are decoded before commit.

UpdateEmail changes the principal and its metadata references in one
PostgreSQL transaction. The store distinguishes raw email columns from
users/ resource names. It orders task locks by project and ID before
rewriting skipper and deleted-revision references. It preserves array
order and rewrites the actor on existing audit records. The new audit
entry uses the request's original resource name.

RequestReauthCode authenticates the caller, checks the target email and
requires SaaS with no live OTP secret. The verification sender uses the
REAUTH purpose with its own atomic resend cooldown and the same SMTP
and digest storage as login and reset. The deployment login send budget
does not apply to this authenticated self-only route.

ChangePassword validates the self target and password policy. Credential
proofs share the corresponding sign-in attempt limit. Conditional SQL
spends a recovery code or unexpired REAUTH digest at most once. The
password write updates the profile without writing a stale MFA snapshot.
Only a successful write triggers revocation of web refresh tokens. Audit
records contain the proof type with a blank value and omit new passwords.

### Two-factor enrollment

Follow backend/api/v1/user_service.go and backend/store/principal.go for
the flow used by frontend/src/routes/workspace/two-factor/TwoFactorSetupPage.tsx.
StartMFAEnrollment issues a pending secret with a five-minute lifetime.
EnableMFA verifies the pending OTP and stages ten ten-character recovery
codes. ConfirmRecoveryCodes promotes pending data. Regeneration uses the
same confirmation step. Disablement checks workspace policy and proof.

### Service accounts

The six operations in backend/api/v1/service_account_service.go use the
same IAM resolution as project requests. List and create resolve the parent.
Named operations authorize at workspace scope and look up the email within
the authenticated workspace. As in backend/store/service_account.go, a
workspace list selects rows with a null project. A direct lookup includes
deleted rows. The React store in frontend/src/stores/app/serviceAccount.ts
continues to use the existing Connect messages.

### Workload identities

The six Connect and REST methods follow backend/api/v1/workload_identity_service.go,
backend/store/workload_identity.go and frontend/src/stores/app/workloadIdentity.ts.
Machine account lists share parent parsing, CEL filters and stable
created_at/email pagination. Only workload identity creation checks for
an active project after IAM. Field masks replace the complete provider
binding, and reads decode the stored config against the metadata schema.

### Reading groups

The React group store requests groups by email or ID. The Rust handler
loads batch candidates in one workspace-scoped query and resolves them
in request order. It checks membership first, then workspace permission
when needed. ListGroups uses the account CEL parser with group-specific
fields and an EXISTS clause for policy membership, including allUsers.

### Group changes

CreateGroup checks workspace IAM. UpdateGroup and DeleteGroup use the
stored group owner or workspace permissions. The allowMissing path checks
creation permission separately. Create and update use the subscription
policy. Group creation checks the configured email domains even when the
workspace does not enforce domains during login. Only the members field
is written to the membership payload for local groups.

### Identity provider administration reads

The React identityProvider store uses GetIdentityProvider and
ListIdentityProviders. Both query only the authenticated workspace.
Select public fields separately for OAuth2, OIDC and LDAP. OIDC discovery
can populate the authorization endpoint. A failed discovery leaves that
field empty and still returns the saved provider.

### Provider configuration writes

Create checks the external URL and the feature associated with the
protocol and domain. Update checks both create and update permissions
when allowMissing is requested. The stored protocol determines which
config variant can replace it. Delete and update scope their final SQL
by workspace and resource ID. Public projections remain shared with reads.

### Identity provider connection tests

TestIdentityProvider checks update permission before using the configured
external URL. OAuth2 and OIDC share the login adapters through the point
where claims are mapped. The login code discards raw claims. The test
handler returns display strings and the mapped fields. LDAP supports
service connection checks and a separate sign-in check that requests
directory attributes. No path provisions users or issues sessions.

### Sheet storage

SheetService resolves all named resources before writing. The transaction
rechecks the active project in the authenticated workspace and takes a
shared row lock until both the content and project references commit.
A single read joins the requested project reference with its blob. PostgreSQL
limits previews to 2,097,152 characters and counts the full length in bytes.
Audit projections retain names and sizes and exclude content in both directions.

### Query history

GetQueryHistory and SearchQueryHistories include the authenticated creator
in the SQL predicate. ListQueryHistories requires bb.queryHistories.list,
with a workspace grant for projects/-. Every query joins the project to
scope results to the active workspace. Search compiles a bounded CEL subset
to parameterized predicates. List accepts only creator equality. Both use
the shared page token and order by creation time then resource ID descending.

### Audit log search

SearchAuditLogs uses project IAM or workspace IAM, then resolves the plan.
PostgreSQL supplies the first page timestamp. Tokens carry this upper bound
across pages so the audit entries produced by a traversal cannot move the
result set forward. The TEAM query also applies a seven-day cutoff.
The search audit records the next token but omits the returned rows.
Projection uses the pinned store descriptor and the generated API types.
The generated registry expands typed AuditData in protobuf JSON.

### Audit export

ExportAuditLogs checks its own IAM permission and requires a filter after
license validation. It uses the same bounded query as search and emits a
single export audit record. The blocking worker renders at most one page
after releasing the database connection. The workbook uses string cells,
including for input beginning with an equals sign.

### Saved query reads and stars

Look up saved queries through active projects in the authenticated workspace.
Creator access, explicit reader or editor grants and project-wide IAM are
separate paths. Group grants use workspace membership and the canonical
group token. Only end users participate. The policy etag hashes the ordered
stored bindings before member names are converted for the API.
Star updates use the principal and saved query as a composite key. Get
returns full content while star responses use the preview length.

### Saved query policy replacement

Only the creator or a caller with project-wide setIamPolicy access may
replace grants. Validate levels and unique members, then compare the
submitted etag against the current grants under FOR UPDATE. Constrain
both the lock and the update by project and saved query ID. A moved row
therefore cannot be updated through its former parent.

### Personal folders and saved query deletion

Folder moves lock the caller's matching rows in resource ID order. The
update rewrites the prefix and preserves each descendant suffix in one
statement. Deletion loads the query in its active project and checks
creator or project-wide delete permission. A transaction removes stars
in principal order and then deletes the query. Hidden denials use the
same warning audit detail as policy replacement.

### Saved query governance reads

ListSavedQueries checks project IAM and then verifies an unrestricted
list grant for the project or workspace. The query joins active projects
in the selected workspace and returns the caller's own star flag. Creator
filters bind email values. The final resource ID key follows the last
sort direction to disambiguate tied names or timestamps across pages.

### Saved query discovery

Both search methods require a project-wide search grant. Without a
project-wide get grant, SQL restricts results to the creator and rows
shared with the principal or their groups. The shared filter always
checks bindings and excludes the creator. The visibility predicate
precedes pagination or distinct folder selection. Folder discovery
expands the remaining paths into sorted unique ancestor prefixes.

### Saved query writes

Creation rechecks project-wide IAM and inserts from the active project
in the caller's workspace. PostgreSQL assigns IDs and timestamps and
decodes statement bytes as UTF-8. Updates authorize the existing row,
apply the mask in one statement, then reload full content with the
caller's star. Audit metadata uses an explicit projection excluding
SQL content from both the request and the response.

### CEL expression conversion

Both CelService methods authenticate the caller before converting the
batch. BatchParse uses the local CEL lexer and parser and the IAM wire
encoder. The service records grouping at logical operator offsets and
allocates expression IDs in parser order. BatchDeparse formats protobuf
expressions recursively, preserving precedence and grouping of right
operands. Neither method evaluates the submitted expression.

### SQL review configuration reads

GetReviewConfig and ListReviewConfigs authorize workspace permissions
before reading review_config. The API and store use matching symbolic
names for the tested rule types and payloads. A second query resolves
enforced TAG policies against projects and the ENVIRONMENT setting
within the same workspace. It skips references to missing resources.

### Managing SQL review configurations

The write handlers check workspace IAM and record the requested resource
in the audit trail. An update with allow_missing also checks creation
permission. Rule validation covers severity, engine, type, payload kind,
required values, naming patterns and template tokens. A masked update
validates only replacement rules and leaves unselected fields unchanged.

### Organization policy reads

GetPolicy resolves the token once and uses separate permission names for
masking rules and exemptions. When permission is denied the service checks
existence without fetching policy contents, preserving the missing-row
response. ListPolicies checks list permission, reads the selected workspace,
filters by resource and policy type, and skips unsupported combinations.
The API and store use distinct names for rollout and query data policies.

### Organization policy deletion

DeletePolicy reuses the authenticated principal for project resolution and
workspace or project authorization. It selects the delete permission by
policy type, including separate masking rule and exemption permissions.
Only persisted policies count, including disabled rows. The key comprises
workspace, resource type, resource name and policy type. Environment audit
records belong to the workspace. Project records belong to the project.

PermissionDeniedDetail uses a bare protobuf Any type name in Go audit JSON.
Audit persistence and search validate these details with the generated API
type and process the enclosing record with the store descriptor. This keeps
the original type name without mixing API types into the store descriptor set.

### Organization policy writes

The Connect and REST handlers share a policy writer for workspace, project
and environment paths. Create checks the allowed resource type, converts
the payload and upserts by workspace, resource type, resource and policy
type. It forces enforcement on each create. Update looks up stored rows,
including disabled policies, and applies only the fields selected in the
mask. Missing rows with allowMissing go through create permission checks.
Policy feature checks use the effective workspace subscription.

Masking expressions use the Rust CEL checker with the source resource
attributes and string extension. Validation runs on the same enlarged
stack as IAM expressions. A rule with the same ID and unchanged algorithm
can retain a legacy algorithm. Audit requests and responses omit masking
salts. The ordinary API response retains the original mask configuration.

### Database groups

DatabaseGroupService authorizes the project before selecting db_group by
project and resource ID. Basic responses carry the stored google.type.Expr.
Full responses also select active databases on active instances in the
workspace. Database environment overrides instance environment. Each CEL
activation contains the effective environment, instance ID, database name
and label map. A group compiles once per render when candidates exist.
Matches follow instance and database name order. Project-owned instances
add the owning project to each matched resource name.

### Database catalogs

DatabaseCatalogService resolves the instance in the session workspace and
requires the resource path to match the owning project or workspace.
The database project controls catalog IAM. Reads can return a deleted
database's catalog and synthesize an empty catalog when the schema is
absent. Updates require a live database and existing schema metadata.
The API columns wrapper maps to the repeated column field in store JSON.
Nested array and struct semantic types are checked recursively against
the workspace setting and built-in IDs. The database configuration is
replaced independently of the schema projection, raw dump and sync stamp.

### Instance roles and changelogs

InstanceRoleService projects cached role names and optional attributes
from instance metadata. It preserves the difference between absent and
empty attributes. The grant display masks the quoted credential portion
of IDENTIFIED BY and IDENTIFIED VIA on each line. The projection selects
neither role passwords nor datasource configuration.

Catalog and changelog methods share database path and ownership resolution.
Changelog reads recheck the database scope in their SQL query and sort by
creation time and resource ID descending. Only the full view selects the
raw snapshot text. Its size counts UTF-8 bytes. The plan title comes from
the task reference in the changelog payload. CEL comparisons produce bound
values for status, snapshot presence and creation time.

Revision RPCs share DatabaseTarget with changelogs. Reads order by version
text and resource ID descending. A historical revision retains its original
project for sheet links and escapes the file path as a single URL segment.
The name lookup includes soft-deleted rows.

ReleaseService reads project-scoped rows in creation time, train and
iteration order, with a separate distinct query for active categories.
The CEL category comparison binds its value as a PostgreSQL parameter.
CreateRelease validates all references against sheet_blob_ref through
the same helper as revision batches. It renders the train in the requested
timezone before calling the shared sheet writer, then locks existing
iterations and inserts a release in a separate transaction.

Access grant list and get use project IAM. SearchMyAccessGrants resolves
the project within the authenticated workspace, then restricts the SQL
query to the authenticated creator. It does not require project-wide list
permission. Filtering distinguishes approval rejection, cancellation and
expiry without rewriting the stored status. Manual activation and
revocation require the JIT feature and project permissions.

Subscription reads reuse the session policy verifier. Only a paid plan
gets a subscription update timestamp as its millisecond etag. Self-hosted
license writes require workspace management permission and update only
the SYSTEM license field. The VCS export orders workspace rows by last
activity within 90 days and escapes spreadsheet formula prefixes before
CSV quoting. Audits omit both license input and CSV bytes.

Setting reads normalize stored protobuf JSON before mapping ten public
setting types. ListSettings skips SYSTEM and unrecognized rows. GetSetting
uses dedicated permissions for environment and workspace profile. The
projection strips API keys, chat credentials, SMTP passwords and directory
sync hashes. TestEmailSetting shares the SMTP transport with login codes
and can reuse a saved password without modifying the stored setting.

UpdateSetting applies masks to the current workspace row. Creating a
missing row first uses INSERT ON CONFLICT DO NOTHING inside the transaction.
The subsequent SELECT FOR UPDATE sees any competing insert. Invalid
updates roll back the provisional row. The audit records a projection of
the same locked value that the update merged. Including v1.Setting in the
metadata descriptors lets AuditLog decode this typed serviceData field.

Environment updates validate IDs, titles, color channels and protected
tiers before detaching removed IDs from instances and databases. Database
scope follows instance ownership. Classification updates validate the
level sequence and references before updating the configuration ID on
active projects. Both operations reuse the setting row lock and perform
assignment changes in the same PostgreSQL transaction as the setting.

Workspace profile updates map the 23 Go merge paths to protobuf JSON,
including the requireMfa to require2fa conversion. Plan resolution occurs
before acquiring the setting row lock. The transaction checks workspace
email and identity provider availability and validates the merged domain
policy. The directory sync token hash remains private to the store and
the rotation RPC. Audit service data reflects the locked row before each
write. Typed audit serialization uses the JSON writer to retain shortest
decimal representations of float32 color channels.

Semantic type writes and organization masking rules share mask validation.
The setting path compares the previous algorithm under the row lock by
semantic type ID. Existing legacy masks can survive unrelated edits.
The audit path strips MD5 salt from request, response and prior state.
Workspace approval conditions use the local CEL checker. Fallback rules
expose only the project ID. Other rules expose typed source factors and
check resolved references to restrict issue labels to database changes.

APP_IM resolves the caller and permission, reads the initial setting for
audit on failure and validates selected credentials before the row lock.
The final merge uses the locked state and preserves unselected providers.
Removing a provider needs no network call. Preview returns the redacted
merged state. The production client uses fixed HTTPS provider hosts,
a 15-second timeout per call, no redirects and a 1 MiB response limit.
The Rust test binary uses a loopback port. The Go fixture overlays only
provider endpoints and routing for the shared local HTTP server.

AIService.Chat authenticates the session and reads the AI setting for
the claimed workspace. Provider adapters map tool definitions, tool
history and provider-specific metadata to the configured endpoint.
OpenAI and Azure use Responses for paths ending in /responses and Chat
Completions otherwise. The transport returns retry metadata through
google.rpc.ErrorInfo and RetryInfo. The server never executes tools.

Database reads join the workspace instance, its owning project when
present, and the named database. The request checks access to each
database project before converting its row. Batch reads reuse permission
decisions within one request and preserve input order and duplicates.
Conversion projects public data source fields from storage messages
before serialization. It resolves the effective environment from the
database override and then the instance.

ListDatabases checks bb.databases.list on a workspace or project and
bb.instances.get on an instance parent. SearchDatabases selects active
projects with bb.databases.get before applying pagination. The SQL
filter binds CEL values and label keys as parameters. Table predicates
join db_schema on both instance and database name. PostgreSQL orders
ties by instance and name and fetches an extra row for the next token.

Database changes resolve source and destination project access before
processing a batch. Each SQL update checks workspace, instance owner,
database project and deletion state again. The same transaction reads
the updated row. The audit writer records one entry for each distinct
authorized project and removes sensitive data source fields. A stored
schema read checks bb.databases.getSchema and scopes the raw_dump
lookup to the authorized workspace, instance and project.

GetDatabaseMetadata uses the same ownership check and stored schema
lookup as the DDL endpoint. The metadata path decodes the Omni storage
message and projects fields through the v1 descriptor. It translates
generated column kinds, defaults and renamed fields. Equality compares
stored names to lowercased literals and contains folds both operands.
The table limit applies separately in each schema.

Instance reads share the public data source projection with database
reads and the grant text renderer with InstanceRoleService. Workspace
listings exclude project-owned instances. Project listings validate the
parent and reject conflicting project predicates. Ordering always ends
with the unique instance resource ID.

### Instance lifecycle

Archive, restore and purge take the workspace advisory lock in namespace
1009, then reload the instance under a row lock with its authorized owner.
Force archive transfers databases to the default project where required.
Restore evaluates quota usage inside the lock. Purge removes dependents
and the archived row in one transaction. The expired self-hosted sample
guard uses stored setup state. Sample process control and SaaS provisioning
remain pending.

### Instance writes

Direct creation and implicit creation via allowMissing share a PostgreSQL
insert path. The transaction holds the same workspace advisory lock as
restore, rechecks the owning project and counts active instances. Batch
updates authorize all targets and check scope and deletion before the
first write. Each patch rechecks the row owner under lock and commits
independently. A later invalid mask leaves earlier writes committed.

The password data source converter accepts an explicit set of fields,
stores the Go-compatible obfuscated password and omits credentials from
responses and audit records. Stored password obfuscation is reversible.
Connection validation, background sync, external secret providers,
inline TLS materials, SSH and IAM configurations are still pending.

### Data source changes

The instance and data source write paths share a row lock, owner and
deletion checks, metadata update and public response conversion. A mask
updates only selected fields. The password is obfuscated when supplied
and cleared on an explicit empty update. A direct data source request
passes through the same audit redactor as a nested batch request.
Read-only additions and edits check the plan and effective activation.
Removing a read-only source remains possible on the Free plan.

### PostgreSQL database preview

An inline candidate requires bb.instances.create for the destination.
A stored instance requires bb.instances.get after owner resolution.
ListInstanceDatabase reads the PostgreSQL catalog with a fixed, ordered
query. It omits templates and managed service databases in accordance
with the pinned Omni pg/analysis/system_objects.go and pg/driver/sync.go.
The list is transient. The handler never populates metadata tables.
CreateInstance validation releases the workspace transaction before
connecting to the target. A request-scoped future drives the connection
so cancellation also drops the socket.

### Verified PostgreSQL TLS

PostgreSQL previews and connection checks accept TLS with certificate
verification. The connector requires TLS and validates the server name.
Custom CA material replaces native roots. The driver loads native roots
away from the async executor. The metadata converter stores the inline
CA using the pinned Bytebase obfuscation format. Plaintext remains
limited to loopback IP literals. The Go helper in benchmarks/fixtures
generates short-lived certificates solely for the disposable test server.

### PostgreSQL client identity

For a full source configuration the connector validates the client chain
and private key as a pair before saving it. It stores each in the
corresponding obfuscated metadata field. When connecting, Rust verifies
the server certificate and supplies the stored client identity during
the handshake. The public response exposes presence flags only.

### Masked TLS changes

UpdateDataSource combines incoming TLS fields with the unmasked
stored values. The converter validates the final certificate and key
together and writes obfuscated fields only after successful validation.
Turning TLS off removes all three inline fields. Server filesystem
paths and connectors with unsupported credentials remain out of scope.

### Issue threads

Both transports use the project IAM check for bb.issueComments.list.
Reads restrict the issue and comment rows to the authenticated workspace,
project and numeric issue ID. Listing orders by creation time then ID.
Top-level rows include review events. A root filter selects replies.
Statement anchors and plan sheet names are converted to public resources.
Review metadata excludes the internal fingerprint.

### Current issue review

GetReviewRun reads the slot and its optional plan in one workspace-scoped
query after project authorization. Compare approval input versions as
64-bit integers. Without a plan, the run is never marked outdated.

### Issue comment creation

Both REST and Connect validate the protobuf string limit and check
bb.issueComments.create. A new anchored thread requires a statement
spec in the issue plan. Replies may refer to a removed spec within the
root range. The sheet must be readable by the project. The insert
checks workspace, project, issue and reply target in one statement.

### Issue comment updates

UpdateIssueComment checks the parent and comment scope, evaluates all
mask paths and changes eligible fields together. An allowMissing insert
requires workspace creation permission and keeps the update audit method.
Content changes update the edit time. Status changes alone preserve it.

### Issue resources

GetIssue checks bb.issues.get and reads the issue by workspace, project
and per-project ID. Public issue resources include labels, draft state,
role grant details, access grant and plan names, approval flow and
decisions. Internal approval input versions remain private.

### Issue lists and search

ListIssues checks bb.issues.list for its parent. SearchIssues computes
the caller's projects with bb.issues.get. The database query always
binds the project set, even if empty. Both exclude drafts and filter
before pagination. A current approver filter matches the next flow
role against the requested account's workspace and project bindings.
Rank takes precedence over requested sorting for full-text searches.
Issue ID and project ID break ties across project counters.

### Issue metadata writes

UpdateIssue checks the mask and original draft state, then locks the
workspace-scoped issue and verifies the state again. Compare changes
against that locked row. Canonicalize labels, skip no-op writes and
update the search vector when title or description changes. Activity
events for title, description and labels are inserted as a single batch
after commit, offset by microseconds to preserve their order.

Draft creation serializes requests for a project and plan using the
same advisory lock namespace as Go. A project row lock protects issue
number allocation across different plans. Recheck existing issues
under the plan lock before allocating a number.

GetPlan joins a workspace-scoped plan to its issue and check run.
The response counts the run status and individual advice levels.
For rollouts, the latest task attempt supplies the status unless the
task was skipped. Environment settings determine stage order and
exclude removed environments.

ListPlans binds filter values after workspace, project and paging
parameters. Visibility and filters run before the page limit. The
response fetches task summaries in a single query for rollout IDs on
the returned page, excluding the extra row used to detect another page.

GetPlanCheckRun resolves the project and plan from the singleton
planCheckRun suffix. The workspace join scopes the lookup. The response
converts storage check type names to public enum values and projects
review positions or SQL summary reports according to the report type.

CancelPlanCheckRun reads the run ID and approval input version, then
conditionally updates the same active version. Only a successful update
triggers a best-effort bytebase_signal notification. Use protobuf JSON
int64 strings and omit a zero version, matching the Go subscriber.

CreatePlan validates unique spec IDs, configuration types, project
ownership and references before acquiring the active project row lock.
The next statement allocates a project-local ID from 101 upward.
UpdatePlan checks the creator exception or project update permission,
then takes the plan advisory lock and locks the linked issue before
writing the plan. Draft title, description, status and search vector
change together with the plan. Spec changes recheck rollout state
under lock and increment approvalInputVersion. Compare specs by ID
before appending an ordered before/after snapshot after commit.

### Rollout and task history

The rollout query loads tasks for the requested plan page in one batch.
The latest attempt by ID supplies each task's status and times. Tasks
outside the configured environments still contribute to the rollout clock.
The list filter considers all attempts and falls back to plan creation
time. The response takes the later of the plan update and the latest
attempt per task. Task run queries join on project and ID, since IDs are
allocated separately in each project.

### Rollout task actions

The task action panel groups requests by stage. The server checks the
task creation permission and falls back to matching project and workspace
roles against the environment rollout policy. Cancellation validates all
attempts against the stored project, plan and environment before issuing
any signals. Running attempts keep their state until a worker acknowledges
the signal. The conditional queued update preserves concurrent completion.

Skip authorization uses each task's stored environment. After locking
task IDs in ascending order, a separate statement checks every attempt
under Read Committed. The transaction writes the actor, reason and time
together. A failed transaction leaves the notification ledger intact.

### Plan check queue

RunPlanChecks and direct SQL plan writes use the plan review advisory lock,
then lock the existing check run, plan and active project in that order.
A version mismatch discards stale work. A project lock protects allocation
of new IDs. A retry updates the single row for the plan, preserving its ID.
After an edit the response reloads the persisted status and advice counts.
Queue insertion follows the plan commit and precedes draft history.

Database group reads and plan checks share the same loader. It binds
the workspace and project before evaluating CEL on the dedicated stack.
Creation and spec edits retain the membership decision from validation
through commit. Explicit reruns reload the current group and apply the
same active database, instance and workspace filters.

### Plan check polling

The server polls every five seconds when metadata is configured. Each
page covers up to 64 available checks in active projects, ordered by
project and ID. A cursor advances past unsupported work. The scheduler
checks replica heartbeats and the effective subscription for non-SaaS
deployments with multiple heartbeats. It expands database groups and
applies the project sampling cap separately to each spec.

For supported results the transaction rechecks the plan configuration,
active project, status and approval version. It skips locked check rows
and records RUNNING followed by the guarded terminal update. A missing
sheet produces error advice on a completed check. The V2 engine list
and enforced review rules determine whether V1 advice also runs.

### Report preconditions

The plan worker batches instance and database resolution per spec.
It resolves each requested target in order, checks instance ownership
and distinguishes missing databases from deleted instances. Sheets
larger than 2 MiB receive a report warning before target resolution
errors are projected. Advice and report checks have independent rules.

### Change sheet directives

The enqueue path and worker share a sheet reader. PostgreSQL returns
the byte count and supplies the content for possible gh-ost directives.
The parser accepts a leading BOM and a trailing block comment.
Invalid flags prevent enqueue and fail an already queued check.
For a supported report path on an incompatible engine, the worker
appends the ghost sync error after the statement reports.

### Local worker wakeup

CreatePlan, UpdatePlan and RunPlanChecks notify the local worker after
a successful queue transaction. The worker serializes scans and skips
missed timer ticks. Replicas without a local signal continue to poll
every five seconds. Wakeup does not guarantee immediate completion,
especially for large queues or unsupported checks.

### Replica heartbeats and abandoned runs

When metadata is configured, the server obtains a UUID from PostgreSQL,
writes a heartbeat immediately and refreshes it every ten seconds.
Graceful shutdown signals the same task to remove its own row after
HTTP draining. Forced termination leaves a timestamp for expiry.

The cleaner scans at startup and every 30 seconds. It checks the
replica limit on periodic passes. It purges heartbeats older than an
hour at startup and on an hourly schedule. Running task and review
rows require an assigned owner to be eligible for abandonment. A
heartbeat within the last minute protects them. A running plan check
instead expires ten minutes after its last update. The cleaner neither
executes tasks nor sends approval notifications.

### Metadata retention

The cleaner runs retention before stale detection at startup. Separate
hourly and 30-second timers share a serial loop. Periodic work checks
the replica limit. Retention removes expired OAuth authorization codes
and refresh tokens, then clients inactive for 30 days. PostgreSQL cascades
deletion to the remaining codes and tokens for removed clients. The next
steps remove expired web refresh tokens and email verification codes,
login attempts and heartbeats older than one hour, then VCS provider
users inactive for 90 days.

### Approval evaluation after plan checks

A committed DONE transition sends the project, plan, input version and
PostgreSQL row generation to a bounded in-process queue for submitted
database issues. The consumer observes the issue, takes the shared plan
advisory lock and rechecks the issue, plan and check under row locks.
This separates the approval transaction from the check commit.
A missing approval setting leaves the issue unchanged. Without workflow
entitlement the evaluator records a completed finding with low risk and
no template.

### Licensed approval rules

The consumer uses the same CEL declarations as workspace approval
validation. It evaluates source rules in order across all targets, then
evaluates fallback rules with only the project ID. Creation targets
supply the configured environment and database. Direct changes resolve
the database and effective environment and add canonical issue labels
and low risk when no SQL classification is needed. Missing inputs,
unsupported groups and sheets that require a parser defer the finding.
No approval decision is inferred for these deferred cases.

Plan checks, approval evaluation and periodic cleanup use the shared
Actuator replica count with a 30-second cache. SaaS and subscriptions
with HA enabled can bypass the count check.

### Explicit rollout creation

CreateRollout resolves change targets and checks project sheet access
before opening a transaction. For a database group it evaluates live
membership. The transaction uses the plan advisory lock, then locks
the linked issue and plan and verifies the approval version again.
A project row lock protects task ID allocation. Existing tasks are
identified by instance, database and sheet digest. A failed insert
rolls back the plan marker and the newly inserted tasks together.

After commit the handler completes a linked issue and records a status
comment. Environments with automatic rollout enabled receive pending
attempts for newly created tasks. The response uses the same projection
as GetRollout. Task scheduling and live execution are separate work.

### Manual task runs

BatchRunTasks takes the project and plan from the parent. Task names
select a single environment and a set of numeric IDs within that plan.
Stage access and the project approval policy precede the best-effort
delivery reset. The reset commits independently so a retry can deliver a
fresh notification even if the previous attempt claimed the ledger.

Manual requests and automatic rollout creation share an insert path.
It reads instance IDs, locks tasks in ID order, rejects unexpected
instance moves and archived instances, then locks the project to allocate
run IDs. A separate statement sees committed skips and blocking attempts
after the lock wait. Failed and canceled attempts remain available for
retry. The automatic path leaves creator null.

### Database creation and task admission

The database creator resolves the instance within its workspace or project,
checks engine support and finds its ADMIN data source. It generates a sheet
from the creation spec using the rules in the pinned Omni DatabaseCreator.
The sheet uses the same active-project check, SHA-256 blob and reference
transaction as SheetService. The rollout transaction stores DATABASE_CREATE,
the effective environment, final database name, spec ID and sheet digest.

A successful CreateRollout or BatchRunTasks wakes the pending task scheduler.
A five-second poll also handles external writes and due schedules. After the
replica check, one connection holds advisory transaction lock 1001.
Independent updates on a second pooled connection expose each promotion
as it commits. The worker counts AVAILABLE and RUNNING attempts first,
then processes due attempts by project and run ID. A release migration
reserves its instance and database across plans. Other tasks only consume
rollout capacity. Parallel limit waits include a fresh report time.
Status promotion is conditional on the attempt still being PENDING.

### Versioned release snapshots

The rollout builder groups filtered tasks by release, then groups target
databases by instance. For each instance it fetches versioned revisions
for the requested database names and file versions in one query. A live
row takes precedence. Where only deleted rows exist, the newest deletion
wins with descending resource ID as the tie breaker. A pass in release
file order produces half-open pending ranges and counts applied files.
All tasks for one release receive the same computation timestamp.

### Automatic rollout after a check

A committed DONE check sends its project, plan, approval input version and
PostgreSQL row generation to the approval worker. A second bounded queue
passes work to the rollout builder after the approval transaction ends.
This also handles a recheck whose approval is already current. Neither
queue holds a database connection while waiting for capacity.

The builder resolves change targets before taking advisory lock 1005.
Under that lock the writer checks the check generation, review status
and version, linked issue, current approval, plan specs and open threads.
It reuses the explicit rollout writer for task allocation, issue events
and the handoff to the pending scheduler. Development and SaaS use SQL
Review V2. Each service clone shares the process heartbeat identifier.

### Manual review and queued completion

RunReview checks the issue and resolves review targets under the caller's
project permission. A single upsert captures the plan approval version,
increments an existing attempt and clears its prior owner. The API returns
RUNNING even if the worker has already completed the new attempt. The
response timestamp comes from the upsert, and the actor is in the audit.

The worker wakes on notification and polls every five seconds. A claim
uses FOR UPDATE SKIP LOCKED, then commits RUNNING with the heartbeat ID.
Completion locks earlier findings by resource ID and updates the slot only
if project, issue, owner, attempt and state still match. Losing ownership
rolls back finding edits. A successful completion can resume the rollout
when the current check has finished.

### Task target drift and replica limits

The pending scheduler checks the license before admission. A periodic
denial starts a monotonic ten-minute timer. Notifications during denial
skip scheduling, and any positive decision clears the timer. After expiry
the worker conditionally fails waiting attempts and claims PIPELINE_FAILED
per affected project and plan. A competing cancellation or claim wins
when the status no longer matches.

A separate worker wakes on promotion and every five seconds. It locks up
to 64 AVAILABLE migration attempts with SKIP LOCKED and records its
heartbeat owner. It currently claims only targets missing from active
metadata or inconsistent with the plan project or task environment.
Database environment overrides instance environment. Project drift takes
priority. These failures precede started_at and driver work.

### PostgreSQL task activity

GetTaskRunSession uses the rollout task's instance after checking
bb.taskRuns.list and resolving the requested project and plan inside
the workspace. No metadata transaction spans the target connection.
The server uses the PostgreSQL preview connector and polls the connection
within the request deadline, capped at ten seconds. A single catalog
query reads the matching backend and immediate lock neighbors. The
response retains PID strings, nullable fields and UTC timestamps.

### PostgreSQL rollback preview

The Connect method and POST action share the same project authorization
and handler. One metadata query reads the requested plan, run, first
prior backup completion, task, instance and project sheet. It keeps the
plan and project in the join predicates when numeric IDs repeat. The
generator reads the cached database schema, quotes identifiers and emits
one restore per backup item in log order. The handler opens no connection
to a managed PostgreSQL server. Only the differential harness executes
the output, on two disposable targets populated with synthetic rows.

For a sheet up to 8 KiB the preview parser reads the complete supported
UPDATE and DELETE sequence, then selects the statements inside each
backup range. Columns use character positions, with CRLF counting as a
single newline. Execution log offsets remain byte based. The original
SQL comment includes all selected writes. Only writes to the backed-up
table contribute to the ordered list of fields to restore. Unqualified
names use the stored search path, including relation shadowing. An
empty effective path defaults to public. The preview skips generated
columns and checks every updated column against candidate conflict keys.

### Migration executor prerequisites

The available task loop checks freshness first. Its next claim selects
up to 64 active PostgreSQL attempts with known prerequisite failures
under SKIP LOCKED. Presence of any changelog for the instance and
database skips baseline sync. With no history and no configured data
source, append DATABASE_SYNC_START and DATABASE_SYNC_END with the owner
replica and the admin lookup error. With history, look up the active
release or the full sheet by its canonical digest. No managed database
connection is opened for these failures.

### Managed PostgreSQL transactions

A single worker per replica scans available attempts every five seconds.
It verifies project, instance, environment, non-deleted plan, target
ownership, existing history, project sheet reference, SHA-256 digest and
the complete statement list before claiming an attempt. This path handles
ASCII schema-qualified writes ending in a semicolon. INSERT accepts one
integer tuple and explicit columns. UPDATE and DELETE require one integer
equality predicate. UPDATE accepts one integer assignment. The worker
skips tenant mode, releases and prior backup requests.

The worker listens on bytebase_signal before committing its metadata
claim. It matches cancellation by project and attempt. A separate managed
connection uses the task run application name. The worker records a
pending changelog, executes all commands in one PostgreSQL transaction
and checks ownership again before commit. The metadata transaction used
to claim work ends before opening the managed connection.

### Task read query planning

End-user authentication retains the decoded principal through workspace
membership verification within the request. The principal query runs
in one implicit PostgreSQL transaction. It still validates every stored
profile and MFA payload in creation order, including deactivated users.
The refresh path keeps its explicit transaction. The metadata pool
reuses prepared statements for fixed principal, workspace IAM, project
webhook, plan existence and task run reads. SQL assembled from dynamic
filters remains outside the statement cache.

### Unsynced review targets

The review worker checks eligible direct targets in spec and target
order, applying the project sample limit per spec. A PostgreSQL or MySQL
target without a db_schema row fails before SQL evaluation. ClickHouse
and Redis count toward total units even when no rule reviewer runs.
If a unit needs a live evaluator the worker leaves the run available.
A failed review preserves earlier findings and open threads. Its terminal
update checks the attempt, status and replica before requesting another
rollout check.

### Linked thread resolution

The update returns the issue's plan ID with the edited comment. A
successful RESOLVED write queues the project and plan for the rollout
worker. An OPEN write or a text-only edit sends no request. The worker
loads the current completed check for that approval version, then runs
the same approval, review, thread and generation checks used after plan
check completion. The queue is bounded at 100 entries as in the Go bus.

### SQL review on draft creation

CreateIssue and the allowMissing path of UpdateIssue share the draft
transaction. It returns the issue and a flag indicating whether the
transaction inserted it. Only the inserting request asks the review
worker to run. The internal call uses the same workspace, deadline,
target resolution and queue write as RunReview. It emits no second RPC
audit record. The worker receives its notification after the slot write.

### Submitting a change draft

UpdateIssue checks project permissions before opening the transaction.
It serializes with draft creation and rollout on advisory lock 1005,
then locks the issue, linked plan and plan check. It rereads labels
under lock. A draft-only mask keeps the locked labels even if the UI
sends an older copy. The write merges the draft flag and labels into
the payload. After commit the API records label changes and submission
activity, then sends the check version and generation to the same
approval worker that handles check completion. The worker checks
the version and generation again before recording approval.

Review target resolution includes databases without an environment.
Building a task still requires an environment. Review completion can
therefore appear in activity even if task creation fails.

### Approvals with optional checks

For create database drafts the approval event records whether a plan
check existed. The evaluator compares the optional PostgreSQL xmin
against the current row under lock. A new check invalidates an event
that observed no row. For changes, submission still requires a current
check. With SQL review enforcement disabled, failed and canceled
checks allow approval evaluation. Automatic rollout independently
requires a successful check without errors.

### PostgreSQL literal writes

The worker checks every command before claiming the task. The accepted
subset includes multi-row VALUES with explicit columns, multiple SET
assignments and equality predicates separated by AND. Values may be
integers, fixed-point decimals, booleans, NULL or ordinary quoted text.
Tables remain schema-qualified. Double-quoted identifiers and text can
contain Unicode, semicolons and doubled delimiters. The last command can
end at the end of the sheet. The worker validates every command before
claiming, then uses the same byte offsets to execute and log each command
and count autocommits for the retry policy. It sends the original SQL
slices without re-encoding values. Escape strings, backslashes in text,
multiline literals and general expressions remain outside this subset.

### PostgreSQL transaction directives

The worker hashes the original sheet and parses a leading UTF-8 BOM
and supported transaction directives before claiming the run. It
records the original byte offset of the command body. Each transaction
attempt uses the same isolation level. The metadata log references
the original sheet, including CRLF and indentation in the prefix.

### Explicit PostgreSQL autocommit

With txn-mode off, execute each command directly on the managed
connection and leave its isolation at the database default. Check
ownership before each statement. Each command emits its original
byte range and a response, including a zero-row entry on failure.
There are no transaction-control log entries in this mode. A task
can fail after a preceding statement has committed.

### SQL Review V2 target resolution failures

The worker resolves canonical direct resource names inside the claim
query. Missing or deleted instances, missing databases and mismatched
instance scopes produce per-target errors. It counts failures across
the sampled targets and selects the first three reasons in spec and
target order. An unsynced target anywhere in the sample selects
FAILED_PRECONDITION, including after the displayed reasons. Other
supported resolution failures select UNKNOWN.

### SQL Review V2 on draft plan edits

A spec edit returns the linked database issue ID from the locked
transaction separately from activity. A repeated spec may require
a new review even when the activity diff is empty. For reviewable
specs the request persists the check, queues the review and then
wakes the check worker. Queue errors are best effort for review.
Title-only edits leave the review attempt unchanged.

### Replacing approval on submitted SQL edits

When a submitted database plan acquires a new checked spec version,
the plan and linked issue update share the advisory lock, row locks
and transaction. The issue replaces only its approval object. Labels,
risk level and submitted issue metadata remain intact. The new check
and SQL review are scheduled after commit.

### Approval after label edits and removing plan targets

Changing canonical labels on a submitted database change resets approval
to the current plan version in the issue write. Draft labels, unchanged
sets, database creation and plans with rollouts retain approval. The
worker reads the current version after commit. Licensed approval
workflows can enqueue missing or stale checks before evaluation.

A check blocks rollout when its approval input version matches the
plan and it is incomplete or has errors. The approval path carries
the observed xmin or the absence of a row. Rollout creation compares
that observation again under lock, in addition to checking plan
specs, issue approval, review freshness and open threads. An old review
can be replaced even after an edit removes the last target.

### Creator approval retry

IssueDetailApprovalFlow calls RetryIssueApproval with the issue name.
Connect and POST /v1/projects/{project}/issues/{issue}:retryApproval
share a handler. Resolve the issue in the authenticated workspace,
reject drafts and require the creator email before returning an
already current finding. For a submitted database change, capture
the plan version and check generation. Reuse the worker evaluator
in a request transaction and confirm workspace, creator and issue
identity before commit. Reload the issue and pass eligible plan
references to the existing rollout queue. The consumer checks the
current review, approval, threads and check state again.

### Review completion and automatic rollout

After a successful guarded completion, read the current issue to plan
link and enqueue the plan reference. A superseded completion rolls
back without sending a request. The shared consumer loads the current
generation and rechecks eligibility. Disabled or missing consumers
and a crash between commit and enqueue still need recovery coverage.

### Outdated review slots

The direct target workers can claim supported AVAILABLE slots even
when the linked plan version has advanced. The slot keeps its original
approval input version through success or failure. GetReviewRun reports
outdated by comparing that version to the plan. Replacement attempts
and a change in replica ownership still invalidate the terminal write.

### Concurrent managed PostgreSQL migrations

The pending scheduler admits attempts under the plan limit. Each
replica dispatches up to two supported non-release PostgreSQL attempts
from AVAILABLE. A short metadata transaction locks candidates with
SKIP LOCKED, validates the sheet and publishes the owner. Register
the project and run ID with the replica listener before commit.
Move the metadata connection and cancellation receiver into a separate
Tokio task after commit. The next poll reaps finished tasks, checks
the replica gate and uses available slots. Only a current RUNNING
owner may publish terminal results.

### SQL editor history during an upgrade

Both Connect service names route to the same Get, Search and List handlers.
The requested List method travels with the handler into authorization.
The existing REST gateway retains the QueryHistoryService paths. No new
storage, queue or frontend build is required for these reads.

### Independent review completion

A JoinSet tracks up to two empty review completions per replica. Claims
remain atomic and use SKIP LOCKED. A notification, poll or finished
task wakes the dispatcher. Each completion has its own transaction
for finding updates, the guarded run transition and the completion
comment. Only committed transitions request a rollout check. Failure
aggregation for unsupported or unsynced direct targets stays inline.

### Deferred PostgreSQL constraints

A successful command response can precede a rejected commit. The
worker records the server error on COMMIT and the deferred ROLLBACK
event from the pinned pgx contract. The transaction has already been
consumed at that point. A confirmed server lock timeout can enter the
same bounded retry loop as a rolled-back command. The worker keeps
one changelog entry across attempts and rechecks ownership after
backoff. A connection failure during commit leaves the outcome unknown.

### Issue decisions and task cancellation

Read the current approval before resolving the actor's step role.
Lock the issue and its linked plan and compare the approval and plan
input version before updating. Append the activity after commit.
Only the last approval requests the automatic rollout check. Batch
status writes sort and deduplicate IDs, then lock and validate all
issues in one project before updating them together.

A separate PostgreSQL connection listens on bytebase_signal per replica.
A failed listener reconnects after five seconds. Existing attempts
keep their own metadata and target connections. The signal registry
matches a task by project and 64-bit run ID and keeps pending receivers
across a reconnect. Claims without a live listener are rolled back.

### Completing approved grants

The final vote snapshots the locked issue and commits before dispatch.
Access activation checks the workspace, project and grant payload and
computes the expiry from the requested duration at activation. An
absolute expiry survives unchanged. Role assignment resolves the member
and patches the current project policy under the IAM advisory lock.
A matching role and condition expression share a binding. A new binding
records the issue number in its condition description.

### Constant projections in plan checks

The statement report worker loads target scope and schema presence in
the same query. Once per sheet it checks every statement against a
restricted grammar of numeric, Boolean and NULL projections. Unknown
expressions defer the entire run, including any recognized prefix.
Version checks and the transactional claim still apply.

For PostgreSQL the pinned driver opens a lazy handle outside tenant
mode. A constant projection has no changed tables, statement types or
row estimates. The worker validates the connection configuration and
returns the empty change summary without sending SQL. TLS, tenant mode,
multiple sources and successful MySQL summaries remain outside this path.

### Syntax-only review scheduling

The review worker scans a page of up to eight candidate runs with
SKIP LOCKED. It considers a single change spec with synchronized,
project-owned PostgreSQL or MySQL targets, a supported effective
policy including SYNTAX and a sheet up to 64 KiB. All statements must be recognized
constant projections. The 64 KiB limit bounds the extra memory held
while inspecting a locked page. A cursor moves beyond ineligible
sheets on the next scan and wraps at the end.

The claim transaction checks approval generation, stores replica
ownership and returns the attempt. Separate completion transactions
lock previous findings and check ownership again before committing
thread resolution and the completion event.

### PostgreSQL task dispatch

A committed promotion sends separate notifications to the prerequisite
scanner and PostgreSQL worker. Sharing one permit would let either
consumer miss work. The driver also checks for eligible work when a
running attempt exits. Every scan retains replica admission, row locking
and the two-attempt bound. Polling still covers remote promotions.

The driver and rollback preview share condition fragments. Captures of
the table and SET clause stay separate from identifiers in predicates.
Projection reviews and reports scan complete SELECT statements including
ordinary SQL strings with doubled quotes. Backslash escapes, functions
and table references remain outside that grammar.

### PostgreSQL prior backups

Task payloads request prior backup. The executor reads the persisted
attempt payload after promotion to determine whether to skip it. An
INSERT-only sheet needs synchronized metadata even when it produces no
archive table. A row copy requires complete schema-qualified UPDATE
or DELETE statements. The execution parser supplies byte boundaries.
Group predicates by table and preserve first-use order. UNION copies a
matching row once when conditions overlap. Positions cover the first
through last write on each table. Reject conflicting write kinds on the
same table before copying anything. Keep unclassified sheets queued.

Copy the predicate's original rows into a separate table under
bbdataarchive and attach a task comment before opening the migration
changelog. Preserve the source and target names, positions and backup
events for PreviewTaskRunRollback. The original write and any retries
use the same backup. The application only returns preview SQL. The
verifier runs that SQL in a disposable target to compare restored data.

A rejected or canceled copy logs the failing operation. The attempt
cannot enter migration until all copies and comments complete. Prior
archives remain if a later table fails. A cancellation during the
managed CREATE cancels the query and records CANCELED on the run.

### Synchronized PostgreSQL rule reviews

The worker reads the nearest enforced review policy with the plan and
sheet. For a single synchronized PostgreSQL target with only SYNTAX and
REQUIRE_WHERE enabled, it can recognize up to 64 one-line writes on
public tables. This covers DELETE and integer UPDATE with a quoted
column. A mixed or unrecognized sheet stays queued. No statement is
executed against the managed database during review.

Findings carry sheet coordinates, a rule code and a fingerprint derived
from the spec, engine, rule, code, statement, relative range and target.
Occurrence numbers distinguish duplicates. A group starts at three
statements and shows up to 50 entries. The sorted member fingerprints
identify that group even when statements move. Completion locks earlier
roots in resource order. Thread edits, the ownership check, new roots
and the completion event share a transaction.

### SQL-only findings across databases

One review unit can cover up to 16 distinct direct targets of the same
engine without sampling. Sort their resource names before fingerprinting.
The worker groups by rule in first occurrence order, preserving all codes
and routing the result to the first matching anchor. Advice for NULL
comparisons appears once when shared across a group and per item otherwise.

This path requires an explicit policy with SYNTAX and only supported
SQL-only rules. Every line must match an enabled rule. PostgreSQL uses
public-qualified tables and quoted columns for integer assignments and
NULL comparisons. MySQL uses simple unqualified identifiers. Both allow
simple ALTER TABLE renames and column drops. Each sheet still has the
64 KiB and 64 statement limits. Catalog-dependent rules, default-policy
analysis of writes and mixed-engine sheets remain outside this path.

### First PostgreSQL baseline

The executor inspects a prospective first migration in a read-only
repeatable-read transaction on the managed database. It releases metadata
locks before contacting the target and checks the candidate row versions
again before claiming. Only supported schemas proceed. The current reader
covers the standard public schema, up to 32 ordinary permanent tables and
128 columns per table, with optional single-column integer or UUID primary
keys. Supported columns include smallint, integer, bigint, UUID, text,
varchar, Boolean, numeric, date and timestamps with or without time zone.
It does not provide general introspection or periodic sync.

The schema projection locks the existing schema row before the database
row. Its upsert preserves catalog configuration and compares the time of
the read with the current projection. Only a successful projection changes
the database sync status. A stale read can still supply its own immutable
history. The baseline and subsequent migration have separate changelogs.

### PostgreSQL versioned releases

The executor loads the release and its project-owned sheets in file order.
It checks the digests and parses the entire batch before claiming the run.
One query fetches the distinct blobs and another checks the project references
after the catalog preflight. A live VERSIONED revision on that database
suppresses just that version. Deleted revisions permit execution again.

A release uses one pending changelog. Each unapplied file uses the same
command, cancellation and retry path as a single sheet. A separate
metadata write records its version and authoring project after execution.
A post-run snapshot is attempted even after a file error. Only a successful
release updates the database release pointer.

### PostgreSQL schema changes

The executor classifies complete commands using the same byte boundaries
used for logging. A schema-changing command anywhere in a supported sheet
requests a snapshot after execution, including after rollback. The shared
snapshot path also serves versioned releases. A standard DML-only sheet
skips the final read. The managed transaction, history insert and changelog
update commit independently, so recovery may see a durable schema and
history alongside a pending changelog.

The column query joins PostgreSQL 18 NOT NULL constraints by relation
and attribute number. Older servers return no matching constraint.
The projection preserves explicit names and the dump quotes nondefault
names independently of the primary key definition.

### Explicit PostgreSQL synchronization

SyncDatabase reads the managed catalog before returning. BatchSyncDatabases
authorizes the full list and validates the parent before queuing work.
A process-local set coalesces duplicate identities. A worker polls it every
ten seconds, reloads connection settings and checks current ownership.
At most two queued targets run concurrently. Connections to metadata are
released while waiting on managed database reads.

The API and rollout executor use the same catalog reader. A refresh updates
the projection and sync status without creating a migration history row.
GetDatabaseSchema and GetDatabaseMetadata read the stored row again after
a cache miss so a newer concurrent result takes precedence.

### PostgreSQL instance discovery and refresh scheduling

Direct instance synchronization reads the server version, roles and
database names with a managed connection. The catalog and schema readers
share admin source selection and TLS policy. The metadata update replaces
only server-observed fields. Database reconciliation restores existing
ownership on reactivation, filters by the configured database list and
archives absent rows. The response lists the visible user databases
before applying that filter. Creation attempts discovery outside the
registration transaction. Validation alone does not enqueue work.

Explicit batches, instance discovery and failed migration snapshots share
the same database refresh queue. Replica checks precede draining the queue.
An expired heartbeat permits work to resume after the replica count cache
expires. The guard applies to the worker. Direct RPCs retain their IAM checks.

### Periodic discovery and background cancellation

The first discovery tick comes fifteen minutes after startup. Each eligible
replica attempts transaction advisory lock 1003 on a dedicated connection.
The winner checks instance activation, project state and sync intervals.
After discovery it reads database metadata in pages of 256 and queues
identities for the ten-second dispatcher. Explicit refreshes remain independent
of this lock. A successful prior backup queues a refresh after the last
table comment. Supported archive tables appear in database metadata but
stay out of restore SQL.

Task runs and plan checks share one PostgreSQL notification listener.
Task keys contain the project and run ID. Plan check keys also include the
approval input version. The local RPC sends cancellation after the conditional
write succeeds. Dropping a blocked evaluation releases its metadata request.
The conditional claim still checks status and version before publishing.

### Primary key review on synchronized targets

For simple CREATE TABLE sheets, fetch at most 16 catalog projections of
64 KiB each in target order. Require distinct targets. Validate schema
names before computing finding fingerprints. A PostgreSQL target with no
public namespace contributes no finding for a public table. A missing
db_schema row still follows the unsynchronized review path. Defer existing
relations, event triggers, duplicate table names and mixed operations.
An inline key or trailing PRIMARY KEY clause must reference distinct
declared integer columns in this subset. A valid keyed sheet produces
zero findings and may resolve previous threads.

### CheckRelease and VCS admission

Connect and REST share project authorization and canonical target
resolution. The check validates targets before applying the project
sample. It uses the release file validator and reads sheet content through
project references. Inline SQL stays in memory. The check writes neither
sheet rows nor releases. CheckRelease has no audit annotation in the
pinned service definition.

Recent VCS identities refresh directly. New and expired identities
take advisory transaction lock 1004 keyed by the workspace hash,
recheck activity, count seats over 2160 hours and upsert when permitted.
Admission commits before checking each database. Applied versions with
a changed digest yield warnings. Unsupported analysis returns an error.

### PostgreSQL primary key order and removed columns

Read column metadata in physical order, skipping dropped attributes.
Read the key position from pg_index.indkey and select the operator
class at the same subscript. Sort the key columns by this position
before writing index metadata and restore SQL. Limit primary keys to
16 simple columns with default operator classes and no included
columns. Table-level key creation currently accepts integer and UUID
columns. DROP COLUMN supports the default dependency checks and
optional IF EXISTS.

### PostgreSQL write predicates and archive ranges

Execution, prior backup and rollback preview share the predicate and
assignment grammar. PostgreSQL evaluates the original expression. A
backup SELECT keeps each statement's relation spelling and condition.
Grouping uses the decoded schema and table. Quoted relation names for
copies are limited to simple ASCII identifiers because they also enter
archive names and table comments.

Backup and preview advance a shared character cursor over the original
sheet with CRLF counted as a single line break. The execution log
continues to store byte offsets. Rollback reads only assignment targets
when deciding whether a unique key remains usable.

### PostgreSQL and MySQL review of mixed writes

SQL review distinguishes a clean statement, a finding and a statement
outside the supported grammar. A disabled REQUIRE_WHERE or REQUIRE_IS_NULL
rule emits no finding. An unsupported predicate defers the whole review.
The worker bounds the number of statements even when all are clean.
One-line updates accept integer arithmetic and literal NULL. Simple
WHERE comparisons include NULL on either side, IS NULL, IS NOT NULL
and integer ranges.

The differential fixture compares reordered statements and target
sets, switches review rules, and retries a mixed sheet after a crash.
A separate submitted issue retains the open finding until its next
review supersedes the thread. Check for one task for the corrected
statement and no execution under a manual rollout policy.

### SQL editor constant projections

Resolve the database under the authenticated workspace and recheck
ownership and active state when reading the instance configuration.
Check database access and the select or explain permission. Resolve
the eligible PostgreSQL source and row policy as described below.
Validate the complete batch before connecting. Restrict it to 64 KiB
and 32 constant SELECT statements. Only the editor accepts AS aliases.

Use a read-only transaction. Read column metadata from PostgreSQL and
rows in text format so NUMERIC stays exact. Record the original SQL
in query history and omit rows in audit responses. Keep the engine
latency per result and the elapsed duration for the whole request.

### PostgreSQL definitions and SDL downloads

Resolve shared and project-scoped names through the existing database
authorization path. Require bb.databases.getSchema before reading
stored schema metadata. Recheck workspace, instance owner and database
project in the read. Only the SDL path requests a sync on cache miss.
Render from the structured projection independently of raw_dump.

The bounded renderer covers ordinary schemas, tables, simple primary
keys and views. SDL embeds the primary key, omits owners and skips the
backup schema. The dump uses ALTER statements. Validate metadata shape
before returning output. Multi-file downloads validate entry names and
reject duplicates. The comparison decodes each archive, checks CRCs
and compares the full mapping of paths to SQL.

### Table and constraint renames during rollout

The PostgreSQL executor validates all statements before claiming a
sheet. For public tables it recognizes table and constraint renames
and single-table drops with optional IF EXISTS. The same command
boundaries drive execution and task logs. Read the live catalog after
execution to project the actual relation and index names. A table
rename alone can leave the primary key with its previous name.

### Primary keys added after creation

Validate up to 64 statements as a single change before emitting PK101.
Collect each new table and its eligible integer columns in statement
order. A later ADD PRIMARY KEY can reference that table exactly once.
Repeated, unknown and unsupported key columns defer the entire review.
Use the same interpretation when checking target schemas and emitting
findings. Walk the original statement order for positions and stable
thread fingerprints.

### PostgreSQL key attachment through review and execution

Review accepts a PostgreSQL constraint name on a later key addition
and defers conflicting names within the supported sheet. The executor
tracks columns of simple unconditional CREATE TABLE statements in the
transaction. It can follow intervening row writes. It discards the
column map when other DDL invalidates those assumptions. Only integer
and UUID columns are eligible for a later key. Match names using
PostgreSQL folding for unquoted ASCII identifiers and preserve index
order from the target catalog.

### Read-only routing for the SQL Editor

An explicit source ID takes precedence. For constant reads select
the only reader, reject ambiguous readers and fall back to admin
only when no reader is present. Reuse the instance service's feature
and activation checks before opening a reader. With query policy
licensing and the default policy, disallow selecting admin when a
reader exists. A licensed workspace may explicitly allow admin selection.

### SQL Editor PostgreSQL plans

Query with explain enabled validates the same complete constant SELECT
batch before connecting. Check bb.sql.explain and build each EXPLAIN
from the validated statement and requested enum. A result row limit
does not rewrite the planned SQL. Retain the statement, engine column
types and plan format. Skip masking reasons for plans. Query history
keeps the original input and the audit response excludes plan rows.

### SQL Editor query restrictions

Read both QUERY_DATA payloads in the same metadata statement as the
database and instance. Match the workspace and resource type at each
level. Decode the stored proto JSON only with FEATURE_QUERY_POLICY.
As in GetPolicy, include records with enforce set to false. Only the
workspace flag permits explicit admin selection when readers exist.

The PostgreSQL editor accepts a terminal unsigned LIMIT of one to nine
digits. A single integer per branch keeps UNION ALL arity fixed. Limit
each chain to 32 branches and keep the existing 32-statement and 64 KiB
request bounds. Rewrite only the numeric token of a larger existing
limit. Keep a smaller limit or zero unchanged. When no clause exists,
insert it before trailing whitespace and the terminator. Plans bypass
this rewrite. Neither ReviewRun nor plan checks accept these extensions.

### SQL Editor download archives

The Connect and REST Export handlers reuse database resolution, source
selection, licensed limits and the read-only projection transaction.
The method selects bb.sql.export and the EXPORT history type. Only
the default and DOWNLOAD destinations are supported for CSV and JSON.
Reject unsafe archive path segments, password requests and admin mode.
Clear the password before building any audit request.

A successful response contains ZIP bytes. Each statement contributes
its executed SQL and a formatted result under the instance and database
directory. Format numeric text as strings, keep signed integers exact
and preserve duplicate columns in CSV. JSON uses the last duplicate key
and Go-compatible escaping. The audit response omits download bytes.

### PostgreSQL text changes from review through recovery

A PostgreSQL rule review can inspect a single literal pattern and a
text append in an otherwise supported one-line statement. An unfiltered
update still produces WH101 when REQUIRE_WHERE is enabled. The executor,
backup query and rollback preview share the broader predicate grammar.
PostgreSQL handles collation, NULL and wildcard matching on the target.
The backup stores matching rows before execution. Rollback updates only
columns identified on the left side of SET.

### Access grant requests

CreateAccessGrant and its REST route use the same project permission
check, Enterprise JIT entitlement and project switch. Target lookups
bind each database to its project and workspace and enforce the shared
or project-scoped instance name. The handler accepts up to 64 PostgreSQL
targets and 64 KiB of SQL recognized by the constant projection parser.
It preserves the original SQL and stores a SHA-256 digest of the trimmed
query. The authenticated principal owns the grant.

Approval selection considers REQUEST_ACCESS before fallback rules.
It recognizes boolean constants and direct unmask and data export flags.
Unsupported conditions or templates stop creation before any write.
An approval with a human step keeps the grant pending. Otherwise the
existing issue completion path starts the TTL or retains the absolute
expiration and appends a status comment.

### Database schema previews

DiffMetadata checks `bb.databases.diffMetadata`. DiffSchema checks
`bb.databases.get` on the database behind the source name. Resolve
the target changelog inside the same workspace and database project.
Use its sync history if present and the stored schema otherwise. The
preview path reads metadata without requesting a synchronization or
opening a connection to the managed database.

The initial PostgreSQL model covers an empty public schema or one table
with up to 128 columns. It renders create, drop, trailing column changes,
nullability and integer widening. The SDL input accepts a single simple
CREATE TABLE in public. Indexes, references, defaults, quoted or reserved
names, other engines and general multi-object diffs remain open.

### SQL and spreadsheet output

SQLService.Export uses the same bounded PostgreSQL reader, result limit
and authorization for all four download formats. SQL output emits one
INSERT per row with a quoted placeholder table for constant projections.
XLSX output uses a single Sheet1 with inline text cells, including empty
text for NULL. The workbook is a nested ZIP part in the download.

### Apply integer column changes

PostgreSQL migration sheets accept ALTER COLUMN TYPE and SET DATA TYPE
for smallint, int, integer and bigint on simple public table names.
These statements enter the existing DDL transaction and schema snapshot
path. PostgreSQL validates the conversion against the actual values.
Expressions in USING, custom types, arrays and combined ALTER clauses
remain outside the supported grammar.

### PostgreSQL database creation

The task dispatcher accepts a single PostgreSQL creation spec on a live
instance. It checks the target, environment, project sheet reference and
content digest, then regenerates the two commands from the plan. It uses
the same quoted identifiers as rollout creation. Each command runs
separately on the administrative database. The metadata transaction
ends before managed I/O. Ownership is checked again before each command.

The worker reconnects to the new database for schema projection. An
unsuccessful projection schedules another sync. The run follows the
existing replica heartbeat, cancellation and terminal update rules.

### PostgreSQL column defaults

The managed catalog reader joins each column to pg_attrdef and reads
the expression via pg_get_expr. It accepts a bounded constant for a
known column type. It stores that expression in column metadata and
prints it before NOT NULL in the restore SQL. If it cannot reproduce
a default, it declines the snapshot. Generated and identity columns
remain outside this reader.

### Metadata startup before serving requests

The server takes a transaction-scoped PostgreSQL advisory lock on key
1002, shared with the Go migrator. A second pooled connection executes
the pinned SQL. Fresh initialization inserts the latest version with
the schema and generated global secret in one transaction. For upgrades
each file commits with its own version row. Authentication, heartbeat
and workers start after the guard commits. A replica that waited for
another replica reads the committed version before choosing its steps.

### Draft issue migration at 3.21.1

Before recording this step, capture one timestamp and page through
projects in groups of 100. Lock the project rows to capture a stable
maximum plan ID per project, then release them. For each candidate
batch acquire the same project/plan advisory locks as the issue and
rollout writers. Recheck eligibility with row locks. Allocate issue
IDs while holding a NO KEY UPDATE lock on the project. A subsequent
startup skips the plans already linked by previous committed batches.

### Audit references before the workspace migration

At 3.13.21 the migrator snapshots numeric principal IDs and emails.
It reads up to 10,000 matching audit records in ID order. A single
parameterized update per batch replaces only the user key in each
payload. The next batch starts after the highest scanned ID. On restart
the predicate excludes already converted email references. Missing
principals and non-numeric IDs retain their original values.

### Legacy metadata

The server recognizes 3.5.14 as the earliest supported version in the
two-column instance_change_history schema. A database at that version
runs 234 steps. The test preserves a synthetic auth secret and workspace
ID through the old key names, the SYSTEM setting and the current
server_config and workspace tables.

### Connect authentication discovery diagnostics

Only the GetAuthenticationInfo route installs the unary diagnostics interceptor.
Connect handles decompression, decoding and handler dispatch. The interceptor
retains a shared reference to the decoded transport bytes until the handler
returns. It rewrites recognized decoder errors with INVALID_ARGUMENT and uses
the pinned request descriptor for JSON token positions. Successful requests
skip reparsing. The REST gateway continues to reject unknown fields.

### Constraint review across database targets

The ReviewRun worker reads synchronized schemas in plan target order while
claiming a job. It limits this projection to 16 targets and 64 KiB of metadata
per target. Named MySQL indexes and PostgreSQL constraints use the pinned
Omni descriptor. An index may be unique on a subset of databases. The worker
filters the target set before sorting it for fingerprinting. This preserves
the link between each database and its schema when target order changes.

Explicit MySQL constraint drops derive the kind from SQL. A single PostgreSQL
DROP CONSTRAINT uses the public schema, matching foreign keys, checks, exclusions
and constraint indexes in the order used by Omni. Exclusions produce no DC101.
The existing completion transaction applies thread changes and review events.

### PostgreSQL primary key lifecycle in migration tasks

The executor recognizes optional constraint names in inline and table-level
primary keys. It accepts DROP CONSTRAINT on public tables and the explicit
RESTRICT form for column, constraint and table drops. The managed PostgreSQL
server enforces dependency checks. A successful change is reflected through
the existing catalog scan, including the actual backing index name, column
order and nullability. Task history stores the schema and SQL dump together.

### Review of primary key removal

DC101 describes a constraint drop. PK102 describes a primary key still
missing at the end of the change. The two results use independent fingerprints
and share the statement anchor. For a single PostgreSQL DROP CONSTRAINT,
the schema resolver carries the affected table only when the constraint is a
primary key. For explicit MySQL key removals, the reviewer pairs later key
additions by table and records unsettled drops by original line. The
completion transaction can retain one thread and supersede the other.

### SQL editor set operations

Query and Export use the same PostgreSQL projection scanner. It consumes
one literal and optional alias at a time so quoted commas, semicolons and
UNION ALL text stay in the original statement. Each union has at most 32
branches and 64 columns. Branches must have equal widths. The scanner
checks type families by column, preserving PostgreSQL's left-to-right
resolution of leading nulls. The existing row cap applies to each complete
statement. The read-only driver supplies column names and result types.
The plan-check and review worker recognizer remains independent.

### Runner shutdown and replica ownership

Main owns a Tokio JoinSet for the schedulers, cleaner, sync workers and
approval and rollout queue consumers. On SIGTERM or SIGINT, it requests
worker cancellation and stops accepting HTTP connections. It awaits HTTP
drain and top-level runner termination concurrently. Dropping a scheduler
cancels tasks in its nested JoinSet. The heartbeat worker remains separate
so its final DELETE follows its own last UPSERT. The final operation has a
three-second deadline. A crashed process relies on expiry and the reaper.

### PostgreSQL task sessions on shutdown

Each managed connection opened by a task keeps a receiver for the server
shutdown signal. This includes inspection before a claim. The connection
driver polls PostgreSQL until completion, independently of the task future.
After joining the schedulers, main broadcasts shutdown and waits up to three
seconds for the receivers to disappear while HTTP drains. Active drivers
request cancellation over a second connection with the same TLS settings.
The heartbeat is released after this bounded wait and the HTTP drain.

### PostgreSQL key changes on newly created tables

SQL Review tracks the final primary key state for each supported CREATE
in a sheet. A named key dropped later can reopen a missing-key finding
at the CREATE. An ADD can settle it again. The target filter checks the
names of tables and named indexes against synchronized public schemas.
The executor separately tracks eligible columns of fresh tables inside a
transaction. A matching explicit constraint drop makes those columns
available for a new primary key. Other DDL clears the evidence.

### SQL Editor download encryption

Export takes the password out of the request before constructing the audit
payload. The query path checks access, selects the data source and applies
row limits as usual. After releasing the PostgreSQL client, at most two
blocking workers at a time can format and compress these archives. A worker
holds its permit until it exits even if the caller disconnects. The output
is buffered in memory for the existing ExportResponse.content field.

### SQL Editor access grants

Query and Export resolve database access and validate every statement with
the bounded PostgreSQL projection parser. When the project enables JIT,
the server looks up active grants in the metadata store for this principal,
workspace, project, database, trimmed statement hash, schema and container.
Each request reads the current grants so revocation takes effect on the
next request and restart needs no in-memory grant cache. The selected
resource name travels with the response and the audit record. Data source
selection, row limits and database visibility still apply.

### Compound PostgreSQL review conditions

The review worker consumes one complete predicate at a time. It recognizes
AND and OR between predicates, including a single level of grouped terms.
This keeps the AND in BETWEEN and connectors inside strings with their
operands. Each predicate contributes at most one NU101 finding. Unsupported
syntax or more than 64 terms in a statement defers the entire sheet.
The worker retains the existing single-condition MySQL grammar.

### PostgreSQL secondary indexes

The read-only catalog transaction fetches all index keys in one query per
nonempty public schema. It groups keys by table OID and orders each index
by its own column positions. The existing bounds of 32 tables and 16 keys
per index combine with a limit of 32 indexes per table. Reject unsupported
catalogs before publishing a snapshot. The archive schema still accepts
plain generated tables only. The executor recognizes transactional CREATE
INDEX and DROP INDEX in validated scripts and uses the same catalog reader
for the resulting schema history.

### Constraint timing in PostgreSQL catalogs

The index query joins pg_constraint by backing index and table. Primary
and unique constraints carry their deferral flags in the stored metadata.
Restore SQL emits primary keys before unique constraints, then standalone
indexes. Within a transaction PostgreSQL checks an initially deferred
constraint at commit. The executor records the resulting commit error and
captures the rolled-back schema on failure.

### Export synchronized PostgreSQL indexes

GetSchemaString and GetDatabaseSDLSchema share the table renderer for
stored PostgreSQL metadata. SQL definitions emit constraints after the
owner statement. SDL puts them inside CREATE TABLE. Both place standalone
indexes after the table and retain per-key direction and NULL ordering.
The single file and archive paths consume the same rendered objects.

### PostgreSQL schema editor drafts

PreviewPane requests GetSchemaString without an object type. Resolve the
database and check bb.databases.getSchema before rendering the request
schemas under the resolved database name. Drafts are local to the request.
An explicit object type still selects a stored object.

The editor calls DiffMetadata separately with targetMetadata. This checks
bb.databases.diffMetadata and reads a fresh source snapshot. Preview never
submits SQL. A scheduled migration parses the entire sheet before execution
and records the resulting columns in db_schema and sync_history.

### ReviewRun and synchronized key replacement

Match a DROP CONSTRAINT with an immediately following ADD PRIMARY KEY
on the same public table. Resolve the old name and the new key columns
against each target's own synchronized schema before sorting target names.
The removal stays anchored to the first statement. The replacement settles
the missing primary key rule for that sheet. The usual completion
transaction reconciles both threads and updates rollout eligibility.

### PostgreSQL column catalog batches

Both schema sync and the migration worker read columns within the same
read-only repeatable-read transaction as the relation and index scans.
Collect up to eight relation OIDs from the ordered table list. Query
pg_attribute once per group and group the rows by relation OID, retaining
attribute order. Drain the group in table name order before loading more.
This preserves key associations even when OID order differs from name order.

### PostgreSQL table and column comments

The catalog reader loads public table comments with relation metadata
and column comments in the existing column batches. Restore SQL and
definition exports share the same renderer for these comments. The
migration worker recognizes complete COMMENT ON TABLE and COMMENT ON
COLUMN statements and records their byte ranges with other DDL.

### PostgreSQL editor result pages

Query and Export resolve the original statement against IAM and eligible
JIT grants. Validate the entire literal batch before opening a managed
connection. Each sort key is an ordinal in the projection, with optional
direction and NULL placement. The PostgreSQL server orders rows and
applies the offset. Preserve the original SQL in query history when the
execution limit changes.

### Issuer document parsing

The login page obtains public provider settings through GetAuthenticationInfo.
A discovery miss reads the response body to completion and visits JSON
members in wire order. Skip unrelated values without constructing a JSON
tree. Keep only the public authorization endpoint in the existing cache,
partitioned by issuer and certificate verification mode.

### Stored authentication metadata diagnostics

User profile and membership binding reads use the same descriptor decoder as
other store messages. When it rejects a scalar, the authentication path
locates the original borrowed JSON value using the decoder's byte position.
The field descriptor supplies the JSON name and type. Error columns count
Unicode characters from the start of the line. Successful reads incur no
additional parse. Refresh has already consumed the credential at this point.

### Primary keys on PostgreSQL tables with mixed column types

ReviewRun tracks keyable fields separately from other plain columns.
The executor checks key members against the field declarations on CREATE
and on a later ADD after an explicit DROP. PostgreSQL supplies the actual
column nullability, key order and stored index definitions during sync.

### Cleaner lifetime and metadata contention

The cleaner uses one RequestDb without an HTTP deadline. Each fixed query
borrows a pooled connection and runs in its own transaction. A blocked
delete holds one connection. Dropping the worker signals cancellation
through the request channel. The heartbeat runs independently. The cleaner
starts with retention followed by task, plan check and review recovery.

### Direct database change issues

CreateIssue and the create branch of UpdateIssue share authorization
and plan-scoped allocation. A submitted issue inherits missing fields from
the requested project's plan. On commit the handler requests review,
appends reviewSubmission activity and schedules approval for the current
plan version. The response describes the issue at creation. The background
worker checks review completion before creating rollout tasks.

### Submission notifications

The committed database change and successful draft transition share the
issue creation renderer. After recording submission activity, resolve
workspace-scoped subscriptions, actor, original creator and external URL.
Validate each destination and enqueue its rendered message before sending
the approval job. HTTP delivery runs outside the transaction. TestWebhook
still waits for the provider response and returns a redacted error for
stored destinations.

### Retry of grant approval finding

The authenticated creator can retry an incomplete access or role grant
finding. The evaluator reads the same workspace subscription and workflow
as plan approvals. It checks the project, creator, type, status and original
payload at write time. A replaced finding is returned without activating
the grant. A matching template keeps the request pending. A skipped
finding can activate the grant or bind the role before closing the issue.

### PostgreSQL negation across review and backup

Review consumes a prefix NOT before locating a comparison or group. The
finding points to the comparison inside the expression. The executor,
prior backup and rollback preview use the same predicate grammar and
retain the submitted text. PostgreSQL evaluates the condition against the
target rows, including comparisons that yield an unknown result.

### Rollout delivery ownership

The task executor, replica limit handler and task skip path use the same
project and plan ledger. Only a successful insert schedules a notification.
The worker resolves the plan, environment order and matching project
subscriptions after commit, using a separate metadata request. The provider
renderer formats a rollout link without attributing a background event
to a user.

### PostgreSQL typed editor projections

ReviewRun and Task Executor split validated field lists only at top-level
commas. Precision and scale stay together when a key is attached to a new
table. Only integer and UUID fields can belong to the key.

The SQL Editor recognizes a bounded set of PostgreSQL literal casts before
opening a connection. UNION ALL checks use the explicit type of NULL.
The read-only transaction resolves cast names in pg_catalog first, sets ISO
dates and requests round-trip float text. Prepared column metadata chooses
the RowValue kind. INT2 joins INT4 and INT8 on the int64 path. FLOAT4
and FLOAT8 use doubleValue. DATE, UUID, VARCHAR and NUMERIC keep their
PostgreSQL text representation. Query history, grants and audit retain the
original SQL. TIME pads nonzero fractions to microseconds and TIMESTAMP passes
wall-clock fields through the protobuf timestamp at precision six.
The editor still rejects relation access and general expressions.

### Grant approval conditions

Access creation and creator-only retries share the approval CEL environment.
Each validated target contributes its database, instance, engine and
effective environment. The database environment takes precedence. A
role retry supplies the role and requested lifetime in whole days and
checks each workspace environment. With no targets the evaluator uses
the request variables alone. The project fallback sees only the project ID.

### PostgreSQL scalar primary keys

The catalog reader retains each key column's default operator class in
index order. The database eligibility query already checks all column types
and collations. Within a fresh table the executor resolves key members
against the complete declaration list. ReviewRun can follow a key change
on a synchronized table only when the replacement resolves to distinct,
nonnullable columns of recognized scalar types on each target.

### PostgreSQL typed schema previews

PostgreSQL schema previews share the catalog scalar type check with
ReviewRun. The SDL reader keeps numeric modifier commas inside a single
column and expands aliases before comparison. A synchronized editor draft
can carry database, schema and table ownership through a second migration.
Review and execution recognize a complete quoted CREATE emitted by the
preview. The review fingerprint uses the original multiline statement.
The executor submits the original SQL under the existing task transaction.

### MySQL prior backup previews

The rollback preview uses the existing task run, project sheet and first
completed prior backup log. For MySQL, statement start positions select
the interval. Only matching writes contribute to the comment. The unnamed
schema supplies column order and key membership. The service makes no
connection to the managed database during a preview.

### MySQL instance preview and validation

MySQL inspection uses one mysql_async connection for a bounded TCP
loopback preview. Only the catalog names required by ListInstanceDatabase
are fetched. Validation pings a connection after releasing metadata locks.
The preview and validation code shares the stored password decoder with
PostgreSQL. It does not write instance or schema metadata.

### MySQL catalog synchronization

MySQL instance discovery reads the server version and flags, roles and
catalog names before patching observed metadata. It reuses reconciliation
for database selection, soft deletion, ownership and queued refreshes. An
empty database projects the unnamed schema, character set, collation and
restore text under the existing schema timestamp and database locks.

### MySQL InnoDB schema projections

MySQL refresh reads InnoDB tables, columns and indexes in three bounded
catalog queries. The projection preserves ordinal columns and orders indexes
by name. The metadata and restore text share one schema history write.
MySQL shares the PostgreSQL discovery tick, advisory lock, activation rules
and per-database due times. The React store continues to use SyncDatabase.

### MySQL SQL editor projections

SQLService routes validated MySQL literal batches to one read-only
transaction after resolving database access, the data source and query
policy. Text protocol preserves decimal scale. History, audit and export
use the same response path as PostgreSQL. The SQL download quotes
identifiers according to the target dialect.

### PostgreSQL 18 editor constraints

PostgreSQL 18 exposes an ordinary NOT NULL declaration as a named
constraint in the catalog. The schema reader preserves that name. The
editor recognizes the generated name when a draft replaces the column
list, including a type change on the same required column.

### MySQL review and migration prerequisites

ReviewRun tracks MySQL integer, short VARCHAR, date, datetime and bounded
decimal columns through primary key checks. The task runner handles
missing migration prerequisites with the existing atomic claim, replica
ownership and conditional terminal update. A cancellation that wins the
race retains the canceled state and suppresses a failure delivery.

### MySQL database creation

The existing task dispatcher admits MySQL database creation using the
same sheet hash, ownership, environment and metadata reservation checks
as PostgreSQL. A short-lived MySQL connection executes the generated DDL.
After commit, the runner projects the database schema or queues a refresh.

### InnoDB migration transactions

The migration dispatcher checks the entire sheet and the current MySQL
schema before claiming the task. It revalidates the candidate after
managed I/O. The executor records an initial schema when needed and
writes command ranges and affected rows in the run log. The managed
connection holds the table metadata lock through commit or rollback.

### MySQL transfers and interrupted commits

MySQL and PostgreSQL share a parser for leading transaction directives
and original sheet offsets. MySQL rejects autocommit in this path.
Sheets with a leading byte order mark also record post-execution schema
history. The Go classifier inspects the original sheet before the driver
removes that mark. MySQL UPDATE accepts an integer increment or decrement of the same
column. A canceled command uses a separate connection to interrupt the
blocked query on its owning session. A transfer can use several statements in one transaction. On
restart, stale task cleanup marks the abandoned run failed. The separate
metadata changelog can remain pending even after a managed commit.

### MySQL independent statement commits

The MySQL executor groups a transactional sheet into one batch. For
txn-mode=off, each statement holds a separate InnoDB transaction while
the engine and primary key are checked. The executor confirms ownership
before committing and logs the command response only after commit.

### MySQL additive schema migrations

MySQL migration tasks can create an integer InnoDB table, add a
defaulted integer column or add a single-column index. Schema changes
record a fresh projection and a history entry even on duplicate errors.
The worker verifies ownership before sending DDL to MySQL.

### MySQL versioned releases

PostgreSQL and MySQL share release validation and revision persistence.
The MySQL worker checks each file against the initial target catalog,
opens a dedicated connection per file and records one final snapshot.
A retry skips committed versions and executes remaining files in order.

### MySQL prior backup

The MySQL executor checks for the archive database before migration
history starts. A supported UPDATE or DELETE copies the keyed row to a
timestamped table in bbdataarchive and labels it with the task and source.
The archive has its own queued schema sync.

### MySQL multi-statement backup

MySQL prior backup collects integer keys across UPDATE or DELETE
statements for one table. The archive records one position range through
the last command, including line breaks. A single query copies matching
original rows before any migration command executes.

### MySQL review of migration sheets

The rule worker accepts explicit InnoDB creation with integer zero
defaults. MySQL filters may combine comparisons with AND or OR. A NULL
comparison retains its exact spelling and source range in the finding.

### Nested review conditions and automatic rollout

The review worker scans at most 64 terms with up to 16 nested groups.
MySQL XOR and NOT still expose ordinary NULL comparisons. Null-safe
equality does not raise NU101. A corrected sheet can retire the thread
and unblock rollout for its matching approval generation.

### Canceling MySQL prior backup

The MySQL backup worker retains its dedicated connection while a
control connection interrupts a blocked archive copy. It records the
active backup step in the public log before marking the run canceled.

The archive commit precedes the completion event. After a crash in this
window, the stale owner check fails the run without replaying the DML.

### Generated MySQL backup columns

InnoDB data sheets record explicit insert and update fields. Check
each field against synchronized table metadata. The backup reads
writable columns in ordinal order, leaving generated values to MySQL.

### MySQL key lists and rollback

MySQL execution and rollback preview share a bounded id list grammar.
The archive flattens validated integer keys for one copy per original row.
Migration commands retain their order and original SQL text.

### MySQL bulk inserts

The review worker and MySQL task executor validate the same two-column
INSERT form. A statement can contain up to 32 integer rows. Each INSERT
produces one command range and one response, including affected rows.

### MySQL transactions across tables

The executor groups writable columns by table for eligibility checks.
Acquire metadata locks in table name order before sending the commands
in their original order inside one InnoDB transaction.

### MySQL archive groups

MySQL prior backup groups statements by source table in order of first
use. Each item records the span from its first to last split segment.
A single archive timestamp covers every table in the sheet.

### MySQL mixed writes and durable prefixes

Each MySQL command carries its validated target through execution and
backup planning. Atomic transactions lock all targets in sorted order.
With txn-mode off each transaction locks its own table and checks the
live InnoDB key before writing. The worker logs success after commit.

### MySQL release schema dependencies

The MySQL release worker reads the active version set before claim and
again at execution. It checks pending files in order against the live
catalog plus integer columns introduced by earlier pending files. This
temporary view is local to validation. Normal schema sync persists the
actual target definitions after execution.

### Versioned retries after sheet retirement

Versioned tasks filter the ordered file list against active revisions
for the target instance and database before reading any sheet content.
Only pending files go through the project reference and digest checks.
An all-applied task bypasses the content query. The worker compares
revisions again before claim and reads them once more before execution.

### MySQL additive DDL in review

ReviewRun and the task executor share the grammar for MySQL integer
column additions and single-column indexes. Review tracks declared
columns and indexes in statement order for tables created in a sheet.
Primary key findings stay anchored to the original CREATE.

### Reconcile version changes at claim

Versioned attempts retain the bounded release manifest through claim.
When active versions change, the worker reconstructs the pending list
in release order. It checks project references and content digests again
and rechecks MySQL schema dependencies before executing the new list.

### MySQL query and export pages

Query and Export share a bounded projection parser. MySQL accepts
literal UNION ALL arms, ordinal ordering and LIMIT with optional OFFSET.
The read-only connection consumes up to 32 rows per result and preserves
the database column types even on an empty page.

### MySQL literal query plans

MySQL plans use the same bounded projection validator and read-only
connection as query results. The worker prefixes each validated statement
with EXPLAIN or EXPLAIN FORMAT=JSON. It preserves the original SQL limit
and does not attach column masking fields to plan rows.

### Typed MySQL editor results

After resolving the engine, the SQL editor validates the entire batch
against one dialect before opening the managed connection. MySQL accepts
literal CAST operands and simple backtick aliases. In LIMIT offset,count
the editor replaces only the count when the request cap is lower.

### MySQL transaction directives and backup ranges

Execution and MySQL rollback preview use the same parser for leading
transaction directives. The scheduler keeps the body position in the
original sheet. The first backup segment includes the header even when
the executed command starts on a later line.

### MySQL bulk insert columns

ReviewRun and the MySQL task executor share the column and row
validator for integer INSERT statements. Review resolves columns in file
order. Execution checks every destination against synchronized metadata
and the schema changes introduced by earlier files in the release.

### MySQL multi-column updates

Review and execution recognize the same independent integer SET
assignments. Review locates NULL comparisons in the original SQL after
the assignment list. The worker checks every column against metadata
and archives the original row once for repeated primary keys.

### MySQL schema export

Database schema exports select the metadata renderer after checking
bb.databases.getSchema on the requested database. MySQL uses the first
schema and unqualified tables. Both SDL formats share the same table
writer. ZIP entries use flat, case-insensitively unique file names.

### MySQL schema synchronization and DDL

The MySQL driver assembles column and index metadata in ordinal order.
It uses the same table writer as schema export for the raw dump. Index
visibility and comments survive refresh and subsequent definition reads.

### MySQL synchronized constraints

MySQL synchronization reads referencing and referenced columns together
in ordinal order and records CHECK enforcement. A constraint count from
the initial catalog query guards against partial projections. Databases
without constraints skip the extra catalog queries.

### MariaDB preview and catalog sync

MariaDB 10.11 uses the existing loopback password transport for database
discovery and validate-only requests. Explicit catalog sync shares the
instance reconciliation transaction. An empty schema dump preserves the
MariaDB session setting for explicit timestamp defaults.

### MariaDB SQL editor

MariaDB shares the MySQL text protocol for constant projections.
The SQL editor checks every statement in a batch before opening the
managed connection. Query and export use the same projection reader.

### MariaDB table snapshots

The MariaDB 10.11 reader canonicalizes integer types before writing
schema metadata. The dump writer unwraps the extra SQL quoting used
in stored defaults and renders ignored indexes with IGNORED.

### MariaDB constraints and DDL

The MariaDB constraint reader uses CHECK_CONSTRAINTS directly.
Column checks have the same name as their column. Both the dump and
GetSchemaString emit them inline and keep named table checks separate.

### MariaDB creation worker

The scheduler admits MariaDB for DATABASE_CREATE. The worker verifies
the plan and sheet before claiming the run and uses the MariaDB schema
reader after executing the managed statement.

### MariaDB rule review

The review worker resolves the target engine set before selecting the
common MySQL and MariaDB rule subset. The MariaDB path checks every
statement before the worker claims the review.

### MariaDB data migrations

MariaDB migration tasks share the integer DML, additive DDL and versioned release
executor with MySQL. The worker selects the MariaDB reader for schema
validation and history snapshots. It rechecks the metadata versions
after target I/O and before claiming the run.

### MariaDB periodic discovery and unsynced review

The periodic instance scan schedules MariaDB through the existing
advisory lock and activation checks. A direct review target without a
schema reports missing metadata and leaves prior threads open.

### MariaDB row archives and rollback preview

MariaDB data sheets use the archive planner for explicit integer keys.
The preview API reads the completed backup log and reconstructs the SQL
without applying it to the managed database.

### MariaDB generated columns

MariaDB introspection preserves generated expressions and the virtual
or stored kind. Archive copy and restore select writable columns so the
database recomputes the other values.

### MariaDB timestamp defaults and invisible columns

MariaDB sync records automatic timestamps and invisible columns.
The renderer emits explicit NULL for nullable timestamps. The bounded
integer task executor defers tables with invisible columns.

### Standalone Redis discovery

Redis previews and instance refresh share a short-lived RESP2 session.
The driver reads the server version and configured database count. If
the server disallows CONFIG GET, INFO keyspace supplies database numbers.
A schema projection contains only the database name and an empty dump.

### Redis connection lifecycle

Redis connection validation opens a short-lived session after releasing
the metadata connection. Verified TLS reuses the PostgreSQL root and client
certificate configuration. Redis authenticates, names the client and sends PING.
The existing instance service handles saved credentials and the initial sync.

### Redis editor reads

The SQL editor checks every Redis command before opening a session.
A session selects the authorized database once. The driver projects scalar,
null and array values into numbered rows. The SQL service records history
and removes rows from audit responses.

### Migration task prerequisites

The prerequisite worker handles Redis attempts with a missing baseline
source, sheet or release. Each terminal transition checks replica ownership.
The cleaner fails a stale running attempt while a queued retry can be claimed
by a new replica.

### Review metadata failures

Direct review targets with missing metadata fail before SQL analysis.
The plan worker distinguishes missing schema from missing admin source
and publishes the failure through GetPlanCheckRun.

### 2026-12-16 Descriptor generator cache reuse

The three Go descriptor generators use -trimpath to keep disposable directory names out of their compiled outputs. Web fixtures also key their per-batch cache by this option. The production server has no new dependency.

### Rollout capability errors

Rollback preview determines backup generator support before validating
backup table references. Session monitoring resolves the plan, task and
admin source before checking whether the driver can read activity.

### Submitted plan edits

Plan spec edits lock the plan and linked issue in one transaction.
Submitted grant issues share the approval reset and spec change comment
path. The database change workflow owns subsequent SQL review scheduling.

Role requests allocate a project issue before emitting its creation event.
The approval lookup compares the original grant before committing a finding.
Only a skipped approval can trigger immediate policy assignment.

### MySQL and MariaDB TLS

MySQL and MariaDB build rustls options from stored source bytes.
An explicit CA replaces built-in roots. Client certificate and key are
validated together before opening a connection. Discovery and SQL queries
share this configuration.

### InnoDB release columns

MySQL 8 schema inspection keeps statement eligibility separate from
snapshot completeness. A denied InnoDB lookup fails a first baseline
after claim. For an existing baseline the task can still apply DDL.
A failed final inspection leaves the history link empty and schedules a
refresh of the live schema. MariaDB skips this MySQL 8 query.

The release executor tracks each integer column introduced by CREATE
TABLE and ALTER TABLE in file order. A later statement can reference
these columns before the next schema sync. A retry uses existing catalog
definitions when earlier revisions have already committed.

### Column removal and key findings

For a column drop with an optional PostgreSQL replacement key, the rule worker matches each target to its
synchronized schema before sorting. It applies the positive project
CI sample limit to the direct target list in plan order, before grouping. DO101 covers the statement. PK102
covers only databases losing their key. Each finding hashes its own sorted
target list to keep comment identity stable when a plan reorders targets.

### Rollout holds and writer contention

The automatic rollout worker reads open thread state with the plan.
It can still start a missing or stale review. An inline review can resolve
the thread, so the worker refreshes that decision before building tasks.
The transaction checks again for changes during target resolution.

### Redis collection reads

Standalone Redis editor queries validate the whole batch before
selecting the authorized database. HMGET numbers fields in request order,
including duplicates, nulls and empty strings. A WRONGTYPE result stops
later commands and keeps prior rows. Audit excludes result rows.

### Redis SQL Editor downloads

Redis Query and Export share command validation, database selection and
typed protobuf rows. Bulk replies move directly into string cells. The
download path checks export permissions and grants, records history and
omits archive bytes and passwords from audit. CSV, JSON and XLSX retain
the integer row index and the value column.

### MariaDB DDL review

MariaDB uses the common parser for bounded ALTER, DROP and TRUNCATE
forms. The review retains the original engine in the fingerprint. It tracks
explicit primary key removals by table name through later additions.

### Missing admin connections in task runs

The task prerequisite worker checks the source types before claiming
known driver failures. An empty list or only READ_ONLY entries cannot
supply an admin connection. Redis logs backup start when requested.
The pinned driver has no backup generator, so no backup end is written
before the admin lookup fails.

### Release input validation in task runs

After the baseline exists, resolve the active release by project and ID.
Count matches across trains before reading one file. For a declarative
release the executor validates cardinality and sheet existence before
writing the version-only execution event and acquiring an admin driver.

### Additive PostgreSQL declarative releases

The PostgreSQL worker computes one bounded declarative change from
the stored schema. It checks that the live catalog yields the same command
and rechecks the sheet hash, project reference and schema before claim.
The execution log contains generated SQL. An unchanged schema still gets
a history entry and sync. Only successful attempts update the release
pointer. Declarative runs create no versioned revision.

### PostgreSQL declarative baseline and transaction boundaries

A first declarative release uses the live PostgreSQL snapshot that
will be recorded as the baseline. Later releases require agreement
between stored and live schema changes. The worker validates the full
declaration before claiming the task. It logs each generated command
separately and executes all commands inside one managed transaction.

### Shared PostgreSQL declarative previews and execution

PostgreSQL DiffSchema and declarative tasks share a parser for one
public table and a renderer that returns an ordered statement list.
For additive changes, a synchronized source can retain database, schema
and table ownership context omitted from raw SDL. The RPC joins statements
for display. The executor preserves the same bytes in its command logs.

### Reviewing and executing PostgreSQL schema comment previews

ReviewRun and the PostgreSQL task parser recognize the exact trailing
comment reset emitted by DiffSchema. The review keeps the sheet hash
and anchors missing-key findings to the CREATE. The executor records
separate command ranges including the original statement separators.

### Reviews across multiple database engines

The single-spec ReviewRun worker reads engines in sampled target
order. It groups targets by the first appearance of each engine and
moves each schema with its target. Each group has separate fingerprints.
A run is claimed only when every sampled group can be evaluated.

### Independent multi-spec reviews

For up to four direct change specifications, ReviewRun reads ordered
sheets under the review row lock. It checks that every specification
survived the joins, that identifiers are unique and that sampled targets
are disjoint. It stages findings in plan order and claims the run once.
A group split by the page limit is reconsidered from its first row.

### Mixed review eligibility and sampling

The review worker counts only specifications that require direct
sheets. Release and database creation entries do not change this count.
Redis and ClickHouse targets consume their original positions in the
sample and require workspace and project resolution. They supply no V2
findings and need no synchronized schema for that decision.

### PostgreSQL default review policy resolution

When no enforced project or workspace review policy exists, the worker
applies the eleven pinned Go defaults to supported fresh PostgreSQL
table previews. The requested key correction follows the same finding
reconciliation as an explicit project rule.

### Default PostgreSQL write review

For PostgreSQL UPDATE and DELETE reviews under the default rules,
the worker resolves one relation and its referenced integer columns on
each synchronized target before passing the complete SQL to the rule
evaluator. ReviewRun uses the existing atomic result reconciliation.

### PostgreSQL metadata transport

A shared PostgreSQL metadata configuration supplies the
migration and API pool, notification listener, periodic discovery lock and
task executor sessions. Verified connections require TLS and validate both
the chain and the requested host. For absolute URL files a watcher checks
the contents once per second. It probes a candidate pool and rechecks the file
before switching new acquisitions and reconnecting LISTEN. Each in-flight
request retains its original pool and cancellation transport until cleanup.
Managed databases retain their own policies.

### Typed PostgreSQL write reviews

ReviewRun collects column references by public relation for each supported
PostgreSQL write. It resolves names and scalar types against all sampled
catalogs before evaluating the complete sheet and reconciling comments.

### PostgreSQL defaults and unique conflicts

PostgreSQL executes default values and resolves unique conflicts in the
target transaction. The executor preserves the original statements and uses the
server command tag for affected rows. A sheet containing only supported inserts
follows the existing prior backup path without copying rows.

### Default MySQL and MariaDB write review

Default review accepts bounded writes to synchronized InnoDB tables with
an unnamed schema. MySQL and MariaDB share reference checks. Each engine
retains its own findings and review identities.

### Structured PostgreSQL editor values

The editor validates each structured literal before starting a read-only
transaction. PostgreSQL formats values using its own type output functions.
The response and exporters preserve their text form and distinguish JSON null
from SQL NULL. Existing access grants continue to bind the full statement.

### Binary data and zoned timestamps in the PostgreSQL editor

PostgreSQL emits hex BYTEA and text bit strings in a read-only transaction.
Query returns bytes in the RowValue oneof. CSV uses quoted hex with a 0x
prefix, SQL uses decode with hex, and JSON and XLSX use base64.
For explicitly offset TIMESTAMPTZ values the editor reads the session zone
and retrieves instants in UTC. The existing locked chrono-tz version provides
the display abbreviation and offset at each instant, including DST changes.
Export formats the local time and offset with RFC3339 fractional precision.

### MySQL and MariaDB column defaults in migration sheets

ReviewRun and Task Executor share the MySQL integer write parser. A bare
DEFAULT in a non-key column preserves the original statement so each InnoDB
target evaluates its own schema default. The backup path records update keys.
Rollback preview restores the affected columns from archived rows and skips
plain inserts while retaining their positions in the sheet.

### MySQL and MariaDB primary key ranges

The MySQL and MariaDB task parser records validated integer keys on each
command. For a bounded inclusive interval the prior backup path copies existing
rows using the same primary key lookup as a list. Overlapping predicates
retain each original statement for execution and rollback SQL. The archive
contains one before image per existing key.

### Compound filters under full review policies

The full-policy ReviewRun eligibility check reads each UPDATE and DELETE
filter as complete terms, retaining the original SQL for source locations.
Quoted text and the AND inside BETWEEN stay in the same term. The worker
checks assignments and every predicate against each target catalog before
taking ownership of a run.

### MySQL and MariaDB binary projections

MySQL and MariaDB editor reads inspect the wire type and character set
before decoding a cell. Binary strings with character set 63 keep raw bytes,
including embedded zeroes, padding and truncated multibyte characters.
The archive writer emits MySQL hex literals for SQL downloads and reuses
the CSV, JSON and XLSX encodings of the binary RowValue.

### SQL editor timestamp precision

The SQL editor obtains timestamp accuracy from PostgreSQL column type
modifiers and MySQL or MariaDB column decimals. This preserves the output
scale chosen by UNION and trailing zeros omitted by the text protocol.
PostgreSQL zone conversion uses the rounded instant returned by the server.

### PostgreSQL task conflict updates

ReviewRun first resolves a single explicit primary key and one payload
column across all synchronized PostgreSQL targets for a single-row upsert.
The PostgreSQL task parser tags conflict updates while consuming each
statement. One such statement excludes the entire sheet from the rowless
and predicate-based archive plans. Versioned files, sheets without backup
and attempts with a persisted skip execute the original commands on the
target. PostgreSQL resolves unique key waits and supplies the affected count.

### 2026-12-17 PostgreSQL SQL editor pilot

The SQL editor pilot launches one application at a time against paired
metadata databases and separate PostgreSQL targets. It uses the real
Connect handler and checks persisted effects after each timed interval.

### SQL editor request overhead

SQL editor audit serialization temporarily detaches the result row vectors
and restores them before returning the RPC. PostgreSQL session setup reads the
display zone and selects UTC in one fixed batch. Each read-only statement
pipelines its description and execution before the next statement is sent.

### Redis editor collection windows

Redis editor range reads validate inclusive indexes and reserve their
maximum row count before dialing. MGET and HMGET still require an exact
reply length. List and sorted set windows may return fewer rows. Missing
ranks use a null cell and expiration sentinels remain signed strings.

### MySQL and MariaDB duplicate key updates

ReviewRun and Task Executor parse the entire INSERT before accepting
ON DUPLICATE KEY UPDATE. Each assigned column must occur in the input and
refer to its own VALUES expression. The server executes the original SQL
so affected row counts, lock waits and rollback follow InnoDB semantics.

### Prior backup failure for duplicate key updates

The backup planner marks an unsupported duplicate key update before
execution. A claimed task logs backup start and checks the archive database
in the task workspace. If present, the worker reports the transformation error
in the backup end event and task result before creating history or copying rows.

### Tenant role for PostgreSQL task execution

Each eligible PostgreSQL tenant attempt queries the owner on its own
target connection. SET ROLE runs before history creation and applies to
transactional statements, retries and autocommit on that connection.
The existing project version check covers the setting during baseline sync.

### PostgreSQL tenant migration ownership

Baseline inspection uses the configured login. Tenant archive copies and
migration execution select the live database owner on separate connections.
Post-migration schema reads reset the role before taking a snapshot.

### PostgreSQL provisioning and declarative roles

A declarative migration logs its release file before switching to
the tenant owner. A failed role switch stops the run before diff events,
history and target writes. Database creation uses the maintenance login.

### Tenant SQL summary checks

Constant SELECT checks use the same owner lookup as migration attempts.
In tenant mode a short-lived target connection verifies role membership
without executing the submitted sheet. Standard reports keep lazy connection
validation. The plan worker rechecks the generation before writing results.

### InnoDB SQL summary checks

Plan and release SQL summaries share driver selection. MySQL and
MariaDB validate connection options lazily for constant projections after
project and schema resolution. PostgreSQL tenant checks verify the owner
on a live connection.

### INSERT VALUES summaries

A shared batch parser validates each VALUES tuple before plan checks
or versioned releases count affected rows. Plan checks read the target
table statistic from synchronized metadata. GetPlanCheckRun exposes
the statement type and affected rows. CheckRelease aggregates the counts
of unapplied files after driver validation.

Under the existing issue and plan locks, approval finding reads the
finished generation and version. It binds reports by instance, database
and sheet digest. Each changed table gets a separate CEL activation
with the same total table rows and affected rows for that report.

### PostgreSQL VALUES review

The PostgreSQL VALUES parser returns borrowed column and literal pairs,
a row count and the remaining input. Plan checks use the count.
ReviewRun checks every value against each target catalog before it
can supersede a finding. Approval uses the completed report.

### Redis migration scripts

Redis migrations share the task claim, generation check, cancellation
registration and changelog lifecycle with SQL tasks. The worker validates
all commands before claiming and opens a dedicated RESP2 connection for
the sheet. SELECT changes only that connection. Final schema sync uses
the original database, even after a command fails.

### Redis arguments and backup markers

Redis task parsing tracks raw line offsets separately from decoded
arguments. Byte strings remain binary through RESP framing. Integer
replies indicate command success without changing the task row count.
The original database remains the schema sync target after SELECT.

### Redis editor arguments

The Redis editor and task executor share argument decoding.
Editor parsing retains the raw statement for history and the validated
argument bytes for RESP requests. Query and Export reuse these bytes
after checking access to the database.

### Release INSERT limits

CheckRelease collects the original SQL, line number and tuple count for
each statement during the bounded VALUES parse. Plan summaries use the
same parser without retaining statement text. Inline and referenced
sheets share the review path.

### Default InnoDB insert reviews

Default-policy ReviewRun collects InnoDB insert operands from the task
parser. It checks every sampled schema before claiming the sheet.
Existing rule evaluation and thread reconciliation handle following
updates and deletes in the same sheet.

### Redis task cancellation boundaries

The Redis worker verifies that its replica still owns the running
attempt after each COMMAND_EXECUTE log insert. A blocked insert can
outlive a cancellation or ownership change. A final check narrows the
window between metadata validation and the separate Redis write.
It cannot make those operations atomic.

### Redis transaction groups

The Redis parser pairs each MULTI with EXEC or DISCARD and records
the expected reply count. Each task keeps one connection. EXEC drains
the exact number of scalar replies, including nulls, binary values and
element errors. A disconnected session cannot replay the group.

### Versioned Redis migration files

Versioned Redis tasks use the shared release loader, reference locks
and revision checks. Each pending file opens a new Redis session on the
task database. One changelog covers the attempt. The stored release
name advances only after every pending file succeeds.

### Engine selection for plan, release and review checks

Plan advice and reports use the pinned engine capability list.
The ReviewRun worker also skips standard reviews for BigQuery,
CockroachDB, DynamoDB and Redshift. Each claim path uses the same
reviewer list. Mixed reviews preserve sampling order and evaluate
the remaining supported targets against their own catalogs.

### Sample instance admission

Connect and project REST routes share sample admission. The handler
uses the instance creation permission and reads project status and the
workspace reservation from one metadata snapshot after IAM.

### Neon branch discovery

Neon discovery checks the destination permission before provider
requests. Each call has a two-minute budget. Branch inspection uses
at most four concurrent tasks and restores request order. The client
checks direct endpoint eligibility without opening database sessions.
A request-scoped client holds the API key and rejects redirects.

### Neon instance import

ImportInstances shares the project and workspace creation permission.
Validate one to twenty entries, duplicate IDs and duplicate branches before
contacting the provider. At most four workers resolve connection settings,
validate the PostgreSQL connection and register instances without starting
an immediate schema sync. A workspace advisory lock serializes the write
and quota check. No metadata connection is held during provider requests
or target validation. Each success commits independently. The response
retains input order even when provider requests finish out of order.

### Review completion under contention

The projection query reads specifications in plan order. Before
assigning issue comment creation timestamps, merge the findings from all
engines in a specification by statement line and priority. A stable sort
keeps ties in first-target order. Existing fingerprints retain thread
identity across retries.

The scanner uses a short database deadline. A claimed run completes in
a separate transaction tied to the worker lifetime. The result writer
locks prior findings in resource order, then checks replica and attempt
before committing. Rollout lookup starts with a fresh query deadline.

### PostgreSQL nullable updates

PostgreSQL task admission, archive generation and rollback preview
share the assignment grammar. A comma in a quoted literal or in the
argument list of COALESCE or NULLIF belongs to the assignment. The
rollback field list includes only the destination columns. PostgreSQL
evaluates defaults and null handling inside the target transaction.
