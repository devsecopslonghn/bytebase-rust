# Migration verification time and isolation

The sequential baseline is [run 49186521568](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49186521568).
It took 64m40s. The HA check alone took 641s because it observes a real
ten-minute grace period. Keep that observation intact.

## Integration CI

The build job runs fmt, clippy, workspace tests, one release build, descriptor
checks and the standalone probes. It packages the Go and Rust servers, the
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
