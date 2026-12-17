# Logout vertical slice

`/bytebase.v1.AuthService/Logout` is now a real Connect unary route when the Rust
server is configured with `BYTEBASE_METADATA_URL`. It reads `server_config.authSecret`
from an existing metadata schema and never creates/migrates tables. Current metadata
connection support is explicitly `sslmode=disable` for disposable/local metadata;
production TLS, source configuration/CLI compatibility and migrations remain pending.

The service follows source AuthService.Logout, clearSessionAndSetCookies, auth
interceptor admission and unary workspace audit behavior. It deletes the supplied
refresh cookie's hash, clears both cookies, and records an audit row for a valid
workspace-bound principal. No password login or feature gate is faked: clearing
cookies takes the source's empty-token branch, which does not consult license policy.

Source behaviors preserved:

- Authorization takes precedence over access-cookie parsing. Malformed Authorization
  format returns unauthenticated before any deletion/audit. A well-formed but expired,
  invalid, MCP-originated, deactivated or nonmember JWT is allowed to log out anonymously.
- Valid end-user, service-account and workload tokens resolve real account/membership.
  Audit principal prefixes and workload actor provenance match source.
- Refresh-cookie extraction is the original simple scan; it does not unquote. Access
  cookies use Go-style unquoting/invalid-value skipping, first-match rules and default
  net/http count limit. Go standard library license retained in third-party/go.
- No refresh cookie is required. Source does not bind the refresh cookie to the access
  token at logout; anonymous possession can terminate that opaque session.
- Metadata deletion failures are logged, cookies are still cleared. Audit insertion
  failures are also logged without changing the response. Authenticated requests can
  audit even when no session row is deleted. No workspace means no audit row.
- Audit payload is validated/canonicalized with the actual pinned AuditLog descriptor.
  Request/response are `{}`, severity INFO, resource/status omitted, latency present,
  request metadata follows X-Real-IP, X-Forwarded-For, then peer IP. Audit insert is
  detached from request cancellation and awaited on the ordinary success path.

The route uses wire-equivalent buffa Empty for source's empty LogoutRequest and
Empty response. Full generated v1 types/reflection/validation infrastructure remains
unfinished. Generic transport error-message differences from the runtime evaluation
still apply, and gRPC/gRPC-Web/streaming/REST/browser CORS are not verified here.

Other gaps: principal/cache TTL and invalidation, cancellation/deadline windows across
all DB operations/audit scheduling, stdout audit sink and runtime settings, full
server activity/telemetry integration and production packaging. These remain in scope;
the auth feature is not marked complete. No fake Login/Refresh endpoints are exposed.

## Full application differential

```bash
npm --prefix benchmarks/connect-web-client ci --ignore-scripts --no-audit --no-fund
cargo build --locked --release --bins --examples
python3 benchmarks/verify_logout.py --source ../bytebase-source --go /path/to/go --node /path/to/node --binary target/release/bytebase-rust
```

The harness builds the pinned full Go app, boots it on fresh isolated PostgreSQL,
stops it, seeds synthetic data and a fixture secret, clones its initialized metadata
to another database, then starts Go and Rust with separate ports/database ownership.
Only Go owns background runners, and they only touch its disposable DB. No customer,
production or pre-existing database is read or migrated. All services/clusters are
stopped and removed afterward.

42 HTTP requests cover JSON/binary, anonymous/valid/expired/bad JWT, malformed header,
cookie quoting/precedence, gzip request/response negotiation, deactivation, workspace mismatch, service/workload actors,
forwarding metadata, missing/quoted refresh cookies and both database failure paths.
Responses (including repeated Set-Cookie) and session rows match. Audit payloads match
except latency; generated audit IDs/timestamps are not compared. Raw latency/payloads
are retained in logout-cases.json. Exact audit counts are asserted for every case.

Eight additional actual Connect-web calls use AuthService's real pinned descriptor,
not the earlier synthetic service. Descriptor files are loaded in dependency order
into the client registry. Both JSON/binary and anonymous/authenticated calls work,
with matching audit effects saved in logout-web-cases.json. These run under Node;
a browser and a complete frontend login-to-project-list workflow are still required.
