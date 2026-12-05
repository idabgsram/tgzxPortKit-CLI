//! Rust types generated from `proto/update_metadata.proto` at build time
//! by prost-build. Everything here is re-exported under
//! `crate::payload::proto` so the rest of the module uses familiar
//! Rust names (`Manifest`, `PartitionUpdate`, etc.).

#![allow(clippy::doc_markdown)]
#![allow(clippy::large_enum_variant)]

include!(concat!(env!("OUT_DIR"), "/chromeos_update_engine.rs"));

// Convenience aliases to match the names used inside AOSP code.
pub type Manifest = DeltaArchiveManifest;
pub type OpType = install_operation::Type;
