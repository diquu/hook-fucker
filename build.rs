use embed_manifest::{
    embed_manifest,
    manifest::ExecutionLevel,
    new_manifest,
};

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let manifest = new_manifest("diquu.hook-fucker")
            .requested_execution_level(ExecutionLevel::RequireAdministrator)
            .ui_access(false);

        embed_manifest(manifest).expect("failed to embed the Windows administrator manifest");
    }

    println!("cargo:rerun-if-changed=build.rs");
}
