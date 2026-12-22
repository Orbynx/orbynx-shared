/// An error that this library returns to Rust, Kotlin, or Swift callers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum NoiseError {
    /// The configured protocol name isn't a valid Noise protocol name.
    #[error("invalid Noise protocol name `{protocol_name}`: {reason}")]
    InvalidProtocolName {
        /// The protocol name that the caller provided.
        protocol_name: String,
        /// The parsing error that `snow` reported.
        reason: String,
    },

    /// Key generation failed. For example, `snow` doesn't support the configured Diffie-Hellman
    /// function, or the system random number generator failed.
    #[error("key generation failed: {reason}")]
    KeyGeneration {
        /// The error that `snow` reported.
        reason: String,
    },
}
