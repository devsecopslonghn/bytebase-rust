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
