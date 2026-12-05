//! `tgzx make`: builds a ROM for a target device from recipes.

pub mod config;
pub mod recipe;
pub mod stage;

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
