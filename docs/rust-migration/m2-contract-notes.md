# M2 contract tracing (partial; not implementation-ready)

Pinned source remains 746a8d401e9ecce10deec8e0069efe67660cef11. These are
observations from source, not verified Rust behavior.

## Login

backend/api/v1/auth_service.go: AuthService.Login resolves the authentication
workspace before authentication, authenticates password/IDP/MFA, rejects web login
for non-end-user identities and rejects deactivated users before provisioning.
It resolves/provisions the workspace, checks restrictions/license, may return an
MFA challenge, generates a token and calls finalizeLogin. These dependencies must
be real; a password-only success stub would lose the contract.

finalizeLogin: web callers receive access and refresh cookies; issueSessionCookies
creates an opaque refresh token, stores its hash and expiry with the user email,
and adds the refresh cookie. Non-web callers receive Token in the response body.
End users have last-login profile updated and receive a converted User with workspace.
Failure to update the login profile is logged and tolerated; token/session creation
and conversion errors have different behavior and cannot all be flattened.

Still trace: cookie names/SameSite/Secure/origin handling, password hashing, JWT
claims/expiry/refresh rotation, bootstrap signup, audit failures, lockout counters,
RBAC/license restrictions and frontend request/cookie behavior. Original tests and
isolated PostgreSQL fixtures must establish the observable transitions.

## Projects

backend/api/v1/project_service.go: ListProjects parses pagination with maximum
1000, scopes FindProjectMessage by the context workspace, validates filter/order,
fetches limit+1, truncates and emits a next page token if another row exists.
SearchProjects is a separate operation whose permission-filtering contract must
also be traced. Do not equate the two.

backend/api/v1/common.go: parseLimitAndOffset defaults nonpositive request limit
to 10 and caps it at maximum. A supplied page token sets offset; a negative token
Limit errors, but the effective limit comes from request PageSize. This detail is
observed behavior, not a proposed pagination redesign. Trace token encoding before
porting and test malformed, negative and cross-request cases.

backend/store/project.go: Store.ListProjects always predicates workspace, hides
deleted by default, applies optional filters/IDs and orders by caller keys followed
by project.resource_id ASC. Cache publication is serialized with invalidation.
Do not remove the tiebreak or rely on a cache fake as metadata evidence.

Still trace: ACL/interceptors, CEL filter grammar, converters/protojson presence,
resource name scoping, unique constraints, concurrent cache invalidation, list/search
permission differences and the actual retained frontend callers.

## Required next evidence

Execute interoperability probes for Connect envelopes and protojson; choose Rust
metadata/crypto/policy dependencies only after coverage evaluation. Establish paired
Go/Rust isolated metadata fixtures, synthetic accounts, colliding scope keys,
pagination ties, denied/expired sessions and frontend login-to-project-list E2E.
Read backend/store/AGENTS.md before SQL work, frontend/AGENTS.md and E2E harness
instructions before browser work. These notes do not mark auth/projects specified.


## Session store and next membership dependencies

web_refresh_token.go has no cache and no workspace key: hash is globally unique;
user_email references principal(email) ON UPDATE CASCADE. Atomic consume does not
filter expiration. All six methods now have a real Rust PostgreSQL implementation
and differential fixtures; session service integration is pending.

backend/api/auth/auth.go resolvePrincipal performs fresh account lookup, rejects
missing/deactivated accounts and empty workspace, then verifyWorkspaceMembership
and ResolvePrincipalAsUser. Service/workload accounts must match their stored
workspace. END_USER membership accepts direct users, group membership snapshots,
and allUsers only in self-hosted mode. Group snapshot lookup errors are ignored by
source membership traversal. These checks must precede API authorization.

Refresh uses GetUserByEmail and FindWorkspace, a separate code path from the general
API's resolvePrincipal; trace both instead of assuming they are interchangeable.
Source rotation inherits the stored absolute refresh expiry. RPC audit/transport
context, license-dependent durations, cookies and membership still need real ports.
