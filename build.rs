fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/auth-descriptors.bin");
    buffa_build::Config::new()
        .descriptor_set("proto/auth-descriptors.bin")
        .files(&["auth.proto"])
        .generate_json(true)
        .generate_views(false)
        .enum_attribute(
            ".bytebase.v1.IdentityProviderType",
            "#[allow(clippy::upper_case_acronyms)]",
        )
        .enum_attribute(
            ".bytebase.v1.State",
            "#[allow(clippy::upper_case_acronyms)]",
        )
        .include_file("wire_modules.rs")
        .compile()
}
