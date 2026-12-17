# Bytebase CEL compatibility fork

This local Rust crate derives from ponix-dev/cel-core 0.5.1, Git revision
77277ec6a336646d946ee549a5012116378b82e4, crates/cel-core. It is not published.
Original source hashes are recorded in upstream-files.json. Original upstream crate
remains a dev-only baseline dependency; its 33 measured differences are preserved.
The fork is a normal Rust dependency used by conditional workspace discovery and
the actual Refresh route.

Upstream is MIT OR Apache-2.0. Both license texts are retained from the pinned Git
revision. Parsing/type-checking, AST, evaluation and all upstream inline tests are
retained. Documentation crate paths are mechanically renamed to bytebase_cel; every
source file carries a local derivative notice. Go duration parsing behavior follows
Go 1.27.5 time/format.go; the Go BSD notice is retained at ../../third-party/go/LICENSE.
Bytebase's translated IAM integration retains its own source license exceptions.

Local semantic changes:

- A distinct Unknown carrying missing declared attribute names; strict operations,
  function calls, collections, conditionals and comprehensions propagate it. Logical
  false/true dominance and unknown/error precedence follow the actual pinned cel-go
  evaluator. Errors never become unknowns.
- Timestamps retain UTC/fixed/local location for string conversion and arithmetic;
  equality/comparison still use the instant. Zero-argument accessors use UTC as the
  source standard-library overloads do; explicit timezone accessors stay explicit.
- Durations use Go's signed 64-bit nanosecond range, exact integral/truncated
  fractional parsing, accepted signs/zero/microsecond spellings, int conversion and
  source floating-point string conversion. Arithmetic overflow remains an error.
- Map addition and dynamic string/bytes indexing are rejected like the source.
- Parser expression nesting and selected AST paths enforce source recursion bounds;
  logical chains are balanced and repeated unary operators collapse by parity like Go.
  Evaluation runs on a dedicated stack sized for source-accepted nested expressions.

The upstream 331 inline tests and 27 executable doctests are retained. The unparser's
double-negative expectation now reflects source unary parity normalization. Two upstream
ignored illustrative doctests remain ignored, unchanged in intent. Differential
fixtures and expected outcomes come from actual Bytebase common.EvalBindingCondition
and actual Store, not self-generated expectations. See ../../docs/rust-migration/
partial-cel-workspace.md for exact evidence and limits. This is selected IAM behavior
coverage, not full CEL conformance or every parser/resource boundary. Source IAM CEL
has no configured cost limit and does not receive a cancellation context; no arbitrary
cost budget or error-to-allow fallback is added. See ../../docs/rust-migration/refresh-slice.md.

The committed upstream.patch makes local source changes reviewable independently
of the vendored upstream code. Regenerate/check it with
`python3 benchmarks/export_cel_patch.py --check` from the repository root after Cargo
has fetched the baseline cel-core 0.5.1 crate. The exporter verifies every original
source hash before comparing the local derivative; no network runs at application
startup.

The CelService wire encoder optionally records logical operator grouping
from lexer tokens before tree balancing. Existing parse callers skip
collection and retain the original AST and evaluation behavior.
