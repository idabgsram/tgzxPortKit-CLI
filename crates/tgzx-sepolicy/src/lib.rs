//! Checks a split SELinux policy (CIL files) the way `init` compiles it with
//! `secilc -M true -G -N` before the first service starts. A policy that does not compile
//! there is a phone that does not boot.
//!
//! It resolves every name, evaluates the attributes and looks for conflicting rules. It writes
//! no binary policy. All errors are reported, not only the first. The language of the policies
//! that Android's build system writes (Android 8 and newer) is covered; for the rest of CIL
//! (blocks, macros, booleans, ...) the result names the statement in [`Report::unsupported`].

mod check;
mod order;
mod parse;
mod set;

pub use parse::{parse, List, Node};

/// A policy file: its name for messages, and its text.
pub struct Source<'a> {
    pub name: String,
    pub text: &'a str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    pub file: String,
    pub line: u32,
    pub text: String,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.text)
    }
}

#[derive(Debug, Default)]
pub struct Report {
    /// Why the policy does not compile; empty when it does.
    pub errors: Vec<Problem>,
    /// Statements this crate cannot judge. With any of them, `errors` may be incomplete.
    pub unsupported: Vec<Problem>,
    pub types: usize,
    pub attributes: usize,
    pub rules: usize,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.errors.is_empty() && self.unsupported.is_empty()
    }
}

/// SDK version of an Android release and its minor part: Android 14 is `Sdk(34, 0)`, the second
/// quarterly release of Android 16 is `Sdk(36, 1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sdk(pub u32, pub u32);

impl Sdk {
    /// The rules of the newest release this crate knows.
    pub const NEWEST: Sdk = Sdk(37, 1);
}

impl std::fmt::Display for Sdk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.0, self.1)
    }
}

impl std::str::FromStr for Sdk {
    type Err = String;

    /// `34`, or `36.1` as in `ro.build.version.sdk_full`
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, b) = s.trim().split_once('.').unwrap_or((s.trim(), "0"));
        match (a.parse(), b.parse()) {
            (Ok(a), Ok(b)) => Ok(Sdk(a, b)),
            _ => Err(format!("{s} is not an SDK version, for example 34 or 36.1")),
        }
    }
}

/// Checks the files as one policy, with the rules of the `secilc` of that Android release.
pub fn check(files: &[Source], sdk: Sdk) -> Report {
    check::run(files, sdk)
}
