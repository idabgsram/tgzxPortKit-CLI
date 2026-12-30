//! Android Verified Boot 2.0: the signed `vbmeta` images and the dm-verity data of the
//! partitions they describe, in the formats of AOSP's `avbtool`.

pub mod key;
pub mod partition;
pub mod vbmeta;
pub mod verity;

pub use key::AvbKey;
pub use partition::{add_hashtree, check_chained, check_partition, footer, hash_image, hashtree_overhead, strip_footer, Footer};
pub use vbmeta::{Chain, Descriptor, Hash, Hashtree, VbMeta};
