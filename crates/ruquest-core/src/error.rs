use thiserror::Error;

#[derive(Error, Debug)]
pub enum RuquestError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("config error: {0}")]
    Config(String),

    #[error("dns error: {0}")]
    Dns(String),

    #[error("proxy error: {0}")]
    Proxy(String),

    #[error("adapter '{0}' not found")]
    AdapterNotFound(String),

    #[error("policy group '{0}' not found")]
    PolicyGroupNotFound(String),

    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, RuquestError>;
