# Migration verification time and isolation

The sequential baseline is [run 49186521568](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49186521568).
It took 64m40s. The HA check alone took 641s because it observes a real
ten-minute grace period. Keep that observation intact.

## Integration CI

The build job runs fmt, clippy, workspace tests, one release build, descriptor
checks and the CEL probes. It packages the Go and Rust servers, the
project probe and a copy of the ignored loopback test executable without
debug symbols. The test executable stays separate from the production
server. Tests with specialized Go overlays still build their fixture variants.

Each downstream job checks the artifact manifest, the checked-out revision
and the Go source pin, installs the binaries, and runs on its own runner.
Each runner starts with an empty results directory. No branch cache supplies
an application binary. The required migration-slices job rejects any failed,
cancelled or skipped dependency. When adding a verifier, put the command in
one job and check the elapsed time for that group.

| Group | Initial suites | Seconds in baseline for known suites |
| --- | ---: | ---: |
| identity | 41 | 685 |
| rollout | 47 | 713 |
| catalog | 41 | 821 |
| ha | 1 | 641 |

Four rollout suites have no timing in the baseline. The table excludes setup,
artifact transfer and runner queues. It does not predict the new total.
The first parallel CI result is pending. Independent runners can increase
billed runner minutes even when elapsed time falls.

## Local iterations

Use a single existing target tree, one build owner and the shared orca-build
lock on the development host. A frozen revision needs its own source hashes,
binary hashes, timestamps and result directory. During verification prepare
the next changes separately in a source-only staging directory. Verify the
base hashes before applying them. Never copy the target tree. While CI runs,
continue independent changes and keep the published SHA's evidence separate.

For a batch of Connect-Web verifiers set BB_WEB_DESCRIPTOR_DIR to a new
private directory unique to that batch. The key covers the source pin,
generator, module files, Go version, platform and build flags. Each hit
checks the digest before copying into the verifier's temporary directory.
Unset it for the original per-call generation path. The optional
BB_LOOPBACK_TEST_BINARY is for the executable produced by that revision's
library tests only. Leave it unset during edits so Cargo checks freshness.

## Local validation of the workflow change

The original and split workflows retained the same 171 Cargo, Go, npm and
Python commands after accounting for the two new Go binary arguments.
Actionlint 1.7.9 passed. One fresh descriptor took 705ms and a second read
took 5ms with identical SHA-256. A deliberately damaged cache entry failed.
Logout and Refresh reused the release binary from 32cf2bb and passed 42
and 105 cases respectively, including 20 Web calls in total. Refresh
retains four reviewed diagnostic differences. No backend build was required
for these two verifier edits.

The stripped loopback binary also passed 20 workspace rotation cases and
four Web calls using the next local grant revision in debug mode. This
result validates fixture startup separately from release behavior.

## Keeping local disk use bounded

Wrap a sequential verification script with
`bash benchmarks/with_verifier_cache.sh bash /path/to/verify.sh suite1 suite2`.
The inner script invokes each verifier through orca-build. Keep logs and
case summaries outside the temporary directory. This wrapper removes its
own private batch directory on success, failure and handled termination.
CI uses isolated runner temporary directories. Never upload the synthetic
license fixture or copy it to a checkpoint.

Licensed suites share one synthetic Go overlay per sequential batch.
The public key, binary digest, generator, Go source pin, module files and
toolchain must match. The private directory must belong to the current
user. The one-hour synthetic license has a 45-minute reuse limit. Start
a new batch if it expires. Without the environment variable, each suite
still creates its own temporary fixture. Metadata databases and servers
are always separate.

On the same release build, access grants and audit search took 46s and
43s before sharing. After a 37s workspace rotation suite prepared the
fixture, they took 18s each. All 150 cases and 32 Web calls across the
three suites passed. These are local observations, excluding CI setup.

Check filesystem usage and live paths before retiring an old build tree.
Preserve active Rust and Go caches, the pinned Go server and source
checkpoints. Keep a single Cargo target directory across revisions and
stage new code without duplicating build artifacts.

## Access and workspace probes

Run the standalone workspace, login, credential and Connect probes on a
dedicated runner after the build. The exchange and Graph fixtures still
need the local Cargo test tree. Keep them and the descriptor checks on the
build runner. OIDC and LDAP use the same pinned Go server as other login
checks. Each overlay fixture keeps its specialized binary.

The probes job alone downloads the eleven additional release examples.
Compare both revision files with the verified server artifact and check
the probe hashes before installation. Retain these examples for one day.
The final job requires success from build, probes, identity, catalog,
rollout and HA. The move preserves 171 commands when counting npm setup
through the existing composite action and accounting for the two newly
supplied server paths. Local packaging checks with stand-ins rejected
corrupt bytes and a different checkout revision. Measure overall time
using the next full workflow, including runner queue time.
