use crate::api::TwoFactorProvider;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Could not reach the server: {0}")]
    Network(String),
    #[error("This server is behind Cloudflare Access and needs a service token.")]
    CloudflareAccess,
    #[error("The server redirected the request to {0}. Check the server URL.")]
    Redirected(String),
    #[error("{message}")]
    Server { status: u16, message: String },
    #[error("Two-step login is required.")]
    TwoFactorRequired(Vec<TwoFactorProvider>),
    #[error("Your session expired. Log in again.")]
    SessionExpired,
    #[error("Wrong master password.")]
    WrongPassword,
    #[error("Encrypted data failed its integrity check.")]
    MacMismatch,
    #[error("Encryption error: {0}")]
    Crypto(String),
    #[error("The vault is locked.")]
    Locked,
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("Unexpected server response: {0}")]
    Protocol(String),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Storage(e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Protocol(e.to_string())
    }
}
