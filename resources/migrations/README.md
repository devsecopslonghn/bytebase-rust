# Metadata schema

The SQL files are copied from backend/migrator/migration at
746a8d401e9ecce10deec8e0069efe67660cef11. The repository notices in
third-party/bytebase apply. The metadata startup verifier compares every
embedded file with the pinned source and checks the newest version.

Use only a dedicated disposable PostgreSQL database with public as the
current schema. Startup initializes an empty database or upgrades a
known 3.5.14 or later fixture through 3.25.3. Each file and its version row
commit together. Committed steps survive a later failure. Restore the
fixture snapshot to undo them. Other versions require separate handling.

The test baseline benchmarks/fixtures/metadata-3.21.0.sql is copied
from backend/migrator/migration/LATEST.sql at ancestor
bb44f0d98496c3b8f9692e98af23df8b3a30ef3b, immediately before the
3.21.1 draft backfill. The server never executes the test baseline.
The 3.21.1 candidate predicate comes from migration_3_21_1.go in the
pinned source. The backfill commits up to 100 candidates per transaction.

The 3.13.20 schema fixture comes from the same path at ancestor
6f7c2c65fed465c59ee85668868f13c3b644c432. The 3.13.21 audit migration
uses a snapshot of principal IDs and emails and commits up to 10,000
audit rows per transaction. An unknown ID keeps its original reference.

The historical 3.5.14 fixture is the LATEST.sql from ancestor
699c507f1ddf527f3457a2c26c63635884bdf86a, with the two-column version
history. For the scripts through 3.13.20 the verifier also applies
the repository's whitespace convention to the reference SQL, stripping
trailing spaces, tabs and extra final newlines. Go uses the original
bytes. The fixture compares schema-only dumps and all recorded versions.
