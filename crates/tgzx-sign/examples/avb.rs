//! Development helper: `avb KEY.pem OUT_VBMETA PARTITION=IMAGE...` adds verity data to the
//! images (a name starting with `+` is only hashed) and signs a vbmeta image for them.
use std::path::Path;
use tgzx_sign::signers::avb::*;

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let key = AvbKey::from_pem(&std::fs::read_to_string(&a[0]).map_err(|e| e.to_string())?)?;
    let mut v = VbMeta { rollback_index: 7, ..Default::default() };
    v.set(Descriptor::Property { key: "a.b".into(), value: b"c d".to_vec() });
    for p in &a[2..] {
        let (name, img) = p.split_once('=').ok_or("PARTITION=IMAGE")?;
        let salt = [0x5a; 32];
        v.set(match name.strip_prefix('+') {
            Some(n) => Descriptor::Hash(hash_image(Path::new(img), n, &salt)?),
            None => Descriptor::Hashtree(add_hashtree(Path::new(img), name, &salt, true, None)?),
        });
    }
    std::fs::write(&a[1], v.to_bytes(Some(&key))?).map_err(|e| e.to_string())
}
