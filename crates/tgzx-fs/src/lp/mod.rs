//! Android LP (Logical Partition) metadata parser and builder.
//!
//! Equivalent to AOSP's `lpunpack` and `lpmake` tools, implemented in pure Rust.
//!
//! # Quick start
//!
//! ```ignore
//! use std::path::Path;
//! use tgzx_fs::lp::{lpunpack, lpmake, LpMakeArgs, LpGroup, LpPartition};
//! use std::collections::HashMap;
//!
//! // Unpack a super.img
//! let names = lpunpack(Path::new("super.img"), Path::new("/tmp/out")).unwrap();
//! println!("Extracted: {:?}", names);
//!
//! // Build a super.img
//! let args = LpMakeArgs {
//!     device_size: 4 * 1024 * 1024 * 1024,
//!     metadata_size: 65536,
//!     metadata_slots: 3,
//!     sparse: false,
//!     virtual_ab: true,
//!     groups: vec![LpGroup { name: "default".into(), max_size: 0 }],
//!     partitions: vec![LpPartition {
//!         name: "system".into(),
//!         readonly: true,
//!         size: 1024 * 1024 * 1024,
//!         group: "default".into(),
//!     }],
//!     images: HashMap::new(),
//!     super_name: "super".into(),
//! };
//! lpmake(&args, Path::new("new_super.img")).unwrap();
//! ```

pub mod types;
pub mod parser;
pub mod builder;

#[allow(unused_imports)]
pub use builder::{check_partition_name, lpmake, lpunpack, lpunpack_partition, LpGroup, LpMakeArgs, LpPartition};
#[allow(unused_imports)]
pub use parser::open_super_img;
#[allow(unused_imports)]
pub use types::LpMetadata;
