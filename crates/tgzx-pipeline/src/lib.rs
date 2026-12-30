//! `tgzx make`: builds a ROM for a target device from a source ROM recipe and a device recipe.

pub mod avb;
pub mod config;
pub mod firmware;
pub mod images;
pub mod make;
pub mod recipe;
pub mod release;
pub mod reodex;
pub mod scripts;
pub mod selinux;
pub mod shellzip;
pub mod stage;
pub mod tbp;
pub mod updater_text;
pub mod zipsign;

pub use recipe::{load, Inputs, Recipe};

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum PError {
    /// A recipe config is missing, empty or contradicts itself.
    #[error("config: {0}")]
    Config(String),
    /// A partition image is missing or unreadable.
    #[error("input: {0}")]
    Input(String),
    /// A recipe script stopped with an error.
    #[error("{}: {message}", script.display())]
    Script { script: PathBuf, message: String },
    /// The SELinux policy does not compile.
    #[error("SELinux: {0}")]
    Selinux(String),
    /// The verified boot data cannot be made or does not check out.
    #[error("AVB: {0}")]
    Avb(String),
    /// The reodex stage cannot run or made files that do not check out.
    #[error("reodex: {0}")]
    Reodex(String),
    #[error(transparent)]
    Sh(#[from] tgzx_sh::ShError),
    #[error(transparent)]
    Ws(#[from] tgzx_workspace::WsError),
    #[error(transparent)]
    Fs(#[from] tgzx_fs::FsError),
    #[error("I/O error on {path}: {err}")]
    Io { path: PathBuf, err: std::io::Error },
}

pub type PResult<T> = Result<T, PError>;

pub(crate) fn io<T>(path: &std::path::Path, r: std::io::Result<T>) -> PResult<T> {
    r.map_err(|err| PError::Io { path: path.to_path_buf(), err })
}
