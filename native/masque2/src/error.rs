//! One error type for the whole engine (the netstack module reports through it).

#[derive(Debug, thiserror::Error)]
pub enum AetherError {
    #[error(transparent)]
    Netstack(#[from] crate::netstack::NetstackError),
    #[error("{0}")]
    Other(String),
}

impl AetherError {
    pub fn other(msg: impl Into<String>) -> Self {
        AetherError::Other(msg.into())
    }
}

pub type Result<T> = std::result::Result<T, AetherError>;
