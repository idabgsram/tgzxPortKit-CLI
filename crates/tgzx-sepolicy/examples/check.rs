//! `check [--sdk N] FILE...`: prints the result for one policy.
use tgzx_sepolicy::{check, Sdk, Source};

fn main() {
    let mut names: Vec<String> = std::env::args().skip(1).collect();
    let mut sdk = Sdk::NEWEST;
    if names.first().is_some_and(|a| a == "--sdk") {
        sdk = names[1].parse().unwrap();
        names.drain(..2);
    }
    let texts: Vec<String> = names.iter().map(|n| String::from_utf8_lossy(&std::fs::read(n).unwrap()).into_owned()).collect();
    let src: Vec<_> = names.iter().zip(&texts).map(|(n, t)| Source { name: n.clone(), text: t }).collect();
    let r = check(&src, sdk);
    println!("types {} attributes {} rules {} errors {} unsupported {}", r.types, r.attributes, r.rules, r.errors.len(), r.unsupported.len());
    r.errors.iter().chain(&r.unsupported).take(12).for_each(|e| println!("{e}"));
    std::process::exit(!r.ok() as i32);
}
