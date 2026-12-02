/// Errors from key directories and the code built on them.
#[derive(Debug, thiserror::Error)]
pub enum VkdError {
    /// A proof failed to verify. The message says which check.
    #[error("verification failed: {0}")]
    Verification(String),
    /// The directory reported an error.
    #[error("directory error: {0}")]
    Directory(String),
    /// Bytes could not be decoded.
    #[error("decode error: {0}")]
    Decode(String),
    /// The request refers to an epoch or label the server does not have.
    #[error("not found: {0}")]
    NotFound(String),
    /// Misuse of an API (out-of-order audit, wrong parameters, ...).
    #[error("invalid argument: {0}")]
    Invalid(String),
}

impl VkdError {
    /// A [`VkdError::Verification`] with this message.
    pub fn verify(msg: impl Into<String>) -> Self {
        VkdError::Verification(msg.into())
    }
}
