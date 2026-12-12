# Decisions

- 2026-12-12: Retain React/TypeScript frontend as the compatibility client; UI rewrite
  is outside the current assumption. Full backend parity remains the goal.
- HTTP-only pilot first to establish runnable transport and a differential harness.
  Authentication/project listing follows tracing of real metadata and policy dependencies.
- Axum 0.8 HTTP routing and Tokio async runtime selected for M1 after consulting
  https://docs.rs/axum/latest/axum/ on 2026-12-12. Routing defaults require explicit
  checks (Axum GET automatically handles HEAD; source Echo registers GET only).
- Source Go toolchain is 1.27.5. Download metadata verified against
  https://go.dev/dl/?mode=json; archive checksum validated before extraction.
- Do not advertise any memory improvement until equivalent functionality is measured.
- Licensing is tracked per component using source LICENSE and LICENSE.enterprise.

- M2 token codec uses ring HMAC_SHA256 signing/constant-time verification, OS
  entropy via getrandom, SHA-256 hashing and raw URL-safe base64. Consulted
  https://docs.rs/ring/latest/ring/hmac/, https://docs.rs/getrandom/latest/getrandom/,
  https://docs.rs/sha2/latest/sha2/ and https://docs.rs/base64/latest/base64/.
  Evaluated jsonwebtoken latest and 9.3.1 Validation docs: library defaults (required
  exp, time leeway, audience checks and typed kid) differ from pinned Go refresh
  extraction. Selected a deliberately HS256-only codec with explicit context checks;
  no hand-written cryptographic primitive or signature equality comparison.
  Serde is used only for JWT JSON here, not as a protobuf JSON compatibility claim.
- Time is supplied by callers for deterministic expiry tests; mint interface currently
  accepts whole seconds. Subsecond minting and exhaustive encoding/json corner-case
  parity (case-insensitive fields, repeated fields, CR/LF in base64) are unverified.
  Token primitives remain implemented, not fully verified in the feature matrix.
- Token verification deliberately excludes store account/membership/role decisions.
  No auth HTTP handler is exposed until these real dependencies are implemented.
- Auth-derived components retain the source licensing exceptions, including any
  applicable permission-control/enterprise terms. The notices in third-party/bytebase
  apply to these ports too; this repository makes no blanket MIT relicensing claim.
