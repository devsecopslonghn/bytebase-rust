# Pinned licensing assets

Source: devsecopslonghn/bytebase at
746a8d401e9ecce10deec8e0069efe67660cef11, backend/enterprise.

dev.pub.pem and prod.pub.pem are unchanged verification public keys from keys/.
No private signing key is stored here. plan.json is the complete PlanConfig
converted from plan.yaml by the source Go YAML/protojson decoders, with JSON keys
sorted for reproducibility. It includes all plans and instance feature declarations;
the current Rust slice uses the plan feature membership only.

Reproduce/check with benchmarks/export_license_config.py --source PATH --check.
Public-key and plan bytes are checked against the pinned clean source. Source
license exceptions/notices remain applicable; see third-party/bytebase.
