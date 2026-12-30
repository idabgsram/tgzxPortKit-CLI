//! Development helper: `policy WORK PART...` lists the policy files init would compile for
//! the partition trees in WORK (`<part>_build/tree`); missing ones start with `!`.
use tgzx_pipeline::{selinux::split_policy, stage::Layout};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let p = split_policy(&Layout::new(a[0].as_ref()), &a[1..]).expect("a split policy");
    p.files.iter().for_each(|(_, f)| println!("{}", f.display()));
    p.missing.iter().for_each(|m| println!("!{m}"));
}
