use std::fmt;

#[derive(Debug)]
pub enum FsError {
    Io(std::io::Error),
    InvalidMagic { expected: u32, found: u32 },
    InvalidFormat(String),
    UnsupportedFeature(String),
    InodeNotFound(u32),
    OutOfBounds { offset: u64, size: u64 },
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidMagic { expected, found } =>
                write!(f, "Unsupported file: found magic {found:#06x} instead of {expected:#06x}"),
            Self::InvalidFormat(msg) => write!(f, "Invalid format: {msg}"),
            Self::UnsupportedFeature(feat) => write!(f, "Unsupported feature: {feat}"),
            Self::InodeNotFound(ino) => write!(f, "Inode {ino} not found"),
            Self::OutOfBounds { offset, size } =>
                write!(f, "Access out of bounds: offset {offset}, image size {size}"),
        }
    }
}

impl std::error::Error for FsError {}

impl From<std::io::Error> for FsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub type FsResult<T> = Result<T, FsError>;
