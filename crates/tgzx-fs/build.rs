fn main() {
    println!("cargo:rerun-if-changed=proto/update_metadata.proto");
    println!("cargo:rerun-if-changed=proto/puffin.proto");
    prost_build::compile_protos(&["proto/update_metadata.proto", "proto/puffin.proto"], &["proto/"])
        .expect("compile .proto files");
}
