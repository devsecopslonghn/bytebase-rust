# Metadata schema

The SQL files are verbatim copies from backend/migrator/migration at
746a8d401e9ecce10deec8e0069efe67660cef11. The repository notices in
third-party/bytebase apply. The metadata startup verifier compares every
embedded file with the pinned source and checks the newest version.

Use only a dedicated disposable PostgreSQL database with public as the
current schema. Startup initializes an empty database or upgrades a
3.24.2 or 3.25.x fixture through 3.25.3. Each file and its version row
commit together. Committed steps survive a later failure. Restore the
fixture snapshot to undo them. Other versions require separate handling.
