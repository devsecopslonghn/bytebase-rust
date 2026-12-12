# Results (2026-12-12)

Source 746a8d401e9ecce10deec8e0069efe67660cef11; destination base 261d7f1.
Toolchain and host details: ../../benchmarks/results/environment.txt.

## M1 HTTP slice

- `cargo fmt --check`: passed (rust-fmt.log).
- `cargo clippy --locked --all-targets -- -D warnings`: passed (rust-clippy.log).
- `cargo test --locked`: passed; zero Rust unit tests. Behavioral evidence is the
  external differential harness, not this empty test count (rust-test.log).
- `cargo build --locked --release`: passed (rust-release.log).
- `python3 benchmarks/verify_http.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/bytebase-rust`:
  64 cases passed; status/body/security headers/content type/Allow match extracted
  pinned Go health + security middleware + nonembedded fallback on original Echo.
  Raw records: http-cases.json; summary: http-differential.json.
- Both SaaS modes; GET health/query string/trailing slash, HEAD, POST, OPTIONS,
  unknown route; forwarded protocol empty/https/HTTPS/http. SIGTERM, SIGINT,
  invalid configuration and port conflict checked against real Rust processes.
- The first differential run exposed HEAD content-type mismatch; fixed from Echo's
  real behavior. OPTIONS 204 and nonembedded fallback are explicitly preserved.

The Go oracle executes extracted functions, not the full server. Dev CORS,
metrics, TLS termination, embedded frontend hashes, Connect transports, metadata,
auth and jobs are not covered by M1. There is no full API or memory parity claim.
No in-flight request draining or slow-client stress claim is made.

## Full Go baseline

Build passed in ../bytebase-source with:
`go build -ldflags '-w -s' -p=16 -o /tmp/bytebase-migration-go-baseline ./backend/bin/server/main.go`.
Output: ../../benchmarks/results/go-build.log (exit 0).
`python3 benchmarks/run_go_baseline.py --binary /tmp/bytebase-migration-go-baseline`
passed on a fresh isolated PostgreSQL 16.16 cluster. Full server initialized schema
3.25.3 and returned 200/body OK at /healthz. Raw response: go-baseline.json;
startup/shutdown: go-startup.log. Server and PostgreSQL stopped and cluster deleted.
No customer/production database was accessed. No workflow, frontend or performance
baseline has been established yet. Go release flags strip symbols but this is the
source default development mode without embedded frontend; not a production build.
