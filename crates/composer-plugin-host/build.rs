//! Compiles the extension API with protox, so building needs no protoc.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "../../proto/composer/plugins/v1/plugin.proto";
    println!("cargo:rerun-if-changed={proto}");
    let files = protox::compile(["composer/plugins/v1/plugin.proto"], ["../../proto"])?;
    tonic_prost_build::configure().build_server(false).build_transport(false).compile_fds(files)?;
    Ok(())
}
