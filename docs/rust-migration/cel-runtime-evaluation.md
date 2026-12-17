# CEL candidate evaluation

Source: backend/common/cel.go IAMPolicyConditionCELAttributes and EvalBindingCondition,
backend/common/cel_attributes.go, backend/store/workspace.go ListWorkspacesByEmail,
backend/api/v1/auth_service.go Refresh at the pinned revision.

Observed: Refresh uses conditional workspace discovery. SQL first matches direct,
group email/legacy group ID, or optional allUsers membership, scoped to nondeleted
workspaces. It checks each binding through EvalBindingCondition with one request.time
snapshot, deduplicates valid workspaces and orders by created_at. This differs from
general auth membership, including conditional evaluation, deleted workspaces and SQL
JSONB filtering. Malformed binding/payload or SQL errors propagate; CEL errors skip a
binding. Binding conditions must not be replaced by generic membership success.

Go declares four resource string attributes and request.time timestamp, enables its
string extension and a 1 MiB parser expression limit. Only request.time is supplied
to partial evaluation. A bool determines validity; successfully evaluated non-bool
results (including residual unknowns) are accepted. Compile/runtime errors are errors.
Unknown values can dominate ordinary errors under Go's partial evaluator. Replacing
all missing-value/runtime errors with true would erase the required distinction.

Candidate: cel-core 0.5.1, development dependency only, examples/cel_probe.rs. Its
[official API](https://docs.rs/cel-core/0.5.1/cel_core/) provides Env compile/check,
standard library, typed variables and evaluation. The probe declares the exact five
source names and only enables its string extension. No production handler uses this
candidate; the application normal dependency graph excludes it. No custom permissive
partial evaluator or Go subprocess is added to the runtime.

The gate directly calls the real source common.EvalBindingCondition, with fixed
seconds/nanos and explicit TZ per process. 67 expressions run under both UTC and
Asia/Ho_Chi_Minh: 134 comparisons, 101 equal, 33 different.

| Difference | Count | Consequence |
| --- | ---: | --- |
| Missing resource/residual expression | 32 | Candidate errors where Go accepts a genuinely unknown result, across boolean/ternary/function/comprehension/error combinations. |
| Timestamp string condition under Asia/Ho_Chi_Minh | 1 | Candidate accepts while source denies. This precludes auth adoption even independently of missing partial evaluation. |

Fixed input is Unix 1700000000 seconds plus 123456789 ns. The timestamp case evaluates
`string(request.time).startsWith("2023-11-14")`: both accept under UTC, while only
the candidate accepts under Asia/Ho_Chi_Minh. This records observed Go local-zone
behavior; fixtures set TZ explicitly so CI does not inherit the runner's timezone.

Other cases cover true/false/non-bool, expiration/start windows/nanosecond precision,
timestamp arithmetic and zone extraction, logical/error dominance, string extensions/
regex/Unicode, comprehensions and invalid names/types/syntax/runtime operations. No
full CEL conformance, parser resource-limit, cancellation or all-extension claim.

Raw errors and outputs remain in benchmarks/results/cel-cases.json. The gate compares
value/error classification and allowed booleans; parser error text is retained but
not an equality claim. Reviewed differences are explicit in
benchmarks/fixtures/cel-runtime-differences.json, including the candidate-allow/source-
deny outcome. The default command rejects any changed difference set. A successful
gate means the experiment reproduced, not that the candidate has parity.

```sh
cargo build --locked --release --example cel_probe
python3 benchmarks/verify_cel.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/cel_probe
```

--observe records an experiment without checking the reviewed difference fixture;
CI always uses the default checking mode. Inputs/source revision are pinned. Reference
and candidate exit normally; no listener/DB/server remains.

Next: supply an actual checked CEL implementation with correct unknown propagation
and source-compatible timestamp behavior, then verify real workspace SQL and binding
selection against Go Store. Options include a focused extension/fork of a Rust engine
or a separately evaluated native engine with explicit FFI/build/ownership provenance.
This probe does not establish runtime compatibility for another engine or workaround.
Actual Refresh integration remains pending this prerequisite.

Follow-up: the original candidate remains unchanged as a baseline. The local
checked partial fork and actual workspace Store comparison are documented in
[partial-cel-workspace.md](partial-cel-workspace.md). That follow-up closes these
33 measured outcomes and expands the gate; it does not certify full CEL conformance
or implement the public Refresh route.
