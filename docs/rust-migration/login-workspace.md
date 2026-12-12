# Login workspace selection dependency

Source pin: 746a8d401e9ecce10deec8e0069efe67660cef11. Implements the actual
resolveWorkspaceForLogin helper in backend/api/v1/auth_service.go, using real
FindWorkspace/ListWorkspacesByEmail and GetServiceAccountByEmail metadata behavior.
This selects an internal credential result's workspace; it is not a Login endpoint,
request.workspace parser, provisioner or permission check.

src/auth/login_workspace.rs takes a resolved Principal and source SaaS mode. For an
end user it tries the nonempty preferred workspace, then profile.lastLoginWorkspace,
then the oldest eligible active member workspace. Every candidate uses the existing
WorkspaceStore query and source partial-CEL binding evaluation; a request hint or
stored preference alone grants no membership. Invalid/deleted/nonmember/false/error
condition candidates fall through, while a real metadata read/decode failure returns
an error. Self-hosted considers allUsers; SaaS excludes it. Group email/legacy ID
membership is scoped to the candidate workspace.

A service account ignores both hints and reads its owning workspace directly, matching
source GetServiceAccountByEmail with simple lowercase but without trimming. All source
returned columns are decoded. This helper does not reject a deleted SA/owning workspace:
source Login already rejects the deactivated credential earlier, and later admission
remains necessary. A missing SA is an error. Workload identities cannot use Login.

No member workspace returns an empty string. The real Login caller must then resolve
an invite/singleton target and provision membership/workspace, before policy/challenge/
session finalization. No invented default or successful session response is used.
The source oldest-workspace query orders only by created_at; equal timestamps and
concurrent membership/preference mutation do not have a stronger ordering/snapshot
guarantee in this port. It does not add a silent source behavior change.

Verification runs the unchanged source helper and actual Go Store, with original
getAndVerifyUser/lockout helpers for composed password cases. Two isolated databases
use the full pinned schema; input Principals for standalone cases are internal test
fixtures, while the three composition cases resolve real password/key credentials
before selecting. No fake successful membership callback is injected.

55 release comparisons cover preference/last/oldest precedence, missing/deleted/nonmember
candidates, case-sensitive user membership, self-hosted/SaaS allUsers, allowed/denied/
unknown/error CEL, scoped group collisions/revocation, independent service-account
ownership, lowercase/Unicode simple-case/no-trim lookup, source stage deletion behavior,
missing SA and unsupported WI, real password->workspace selection, actual missing-table
errors and independence of the other principal branch from that table. Metadata
snapshots before and after prove selection performs no writes; composed successful
credentials leave no password attempt row.

One malformed selected workspace payload compares the shared error class/prefix and
retains exact raw diagnostics: Go reports `invalid value for string field title: 42`,
Rust reports a serde type error. Exact diagnostic parity is pending, as in the existing
workspace/Refresh scope. An ineligible candidate's bad payload is not decoded, matching
source. The other 54 returned records compare exactly. No permission result or selected
workspace is normalized away.

```sh
cargo build --locked --release --bins --examples
python3 benchmarks/verify_login_workspace.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/login_workspace_probe
```

Raw evidence: benchmarks/results/login-workspace-{cases,summary}.json. CI runs the
release gate and uploads artifacts. Password regression remains 123 cases after the
simple-lowercase helper extraction. General v1 codecs, request/audit workspace resolution,
real provisioning, restrictions/license/MFA issuance, profile/session/audit finalization,
IDP/email-code/signup and retained frontend remain required for full Login. Broader
CEL/metadata diagnostics, caches, deadlines, ordering/concurrency and performance are
still incomplete against full backend parity.
