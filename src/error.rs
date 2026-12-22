use crate::handshake::HandshakeState;

/// An error that this library returns to Rust, Kotlin, or Swift callers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum NoiseError {
    /// The configured protocol name isn't a valid Noise protocol name, or the requested operation
    /// doesn't support the protocol that it names.
    #[error("invalid Noise protocol name `{protocol_name}`: {reason}")]
    InvalidProtocolName {
        /// The protocol name that the caller provided.
        protocol_name: String,
        /// The reason that the library rejected the protocol name.
        reason: String,
    },

    /// Key generation failed. For example, `snow` doesn't support the configured Diffie-Hellman
    /// function, or the system random number generator failed.
    #[error("key generation failed: {reason}")]
    KeyGeneration {
        /// The error that `snow` reported.
        reason: String,
    },

    /// The private key isn't usable. For example, it has the wrong length, or `snow` doesn't support
    /// the configured Diffie-Hellman function.
    #[error("invalid private key: {reason}")]
    InvalidPrivateKey {
        /// The reason that the library rejected the key. It never contains the key.
        reason: String,
    },

    /// The remote device's public key isn't usable.
    #[error("invalid remote public key: {reason}")]
    InvalidPublicKey {
        /// The reason that the library rejected the key.
        reason: String,
    },

    /// The handshake couldn't start. For example, `snow` doesn't support the configured
    /// cryptographic functions, or the system random number generator failed.
    #[error("handshake setup failed: {reason}")]
    HandshakeSetup {
        /// The reason that the handshake couldn't start.
        reason: String,
    },

    /// The handshake's current state doesn't allow the operation. This error doesn't change the
    /// state, so a handshake that is in progress can continue.
    #[error("operation not allowed in handshake state {state:?}")]
    InvalidHandshakeState {
        /// The current state of the handshake.
        state: HandshakeState,
    },

    /// The handshake failed and can't continue. For example, someone changed a message in
    /// transit, or the remote device doesn't hold the expected private key.
    #[error("handshake failed: {reason}")]
    HandshakeFailed {
        /// The reason that the handshake failed.
        reason: String,
    },

    /// The handshake already provided its session. Each handshake provides only one, because two
    /// sessions with the same keys would break the encryption.
    #[error("the handshake already provided its session")]
    SessionAlreadyCreated,

    /// The message is too long to encrypt.
    #[error("message of {length} bytes exceeds the limit of {max_length} bytes")]
    MessageTooLong {
        /// The length of the message, in bytes.
        length: u64,
        /// The longest message that the session can encrypt, in bytes.
        max_length: u64,
    },

    /// The session couldn't encrypt the message.
    #[error("encryption failed: {reason}")]
    EncryptionFailed {
        /// The error that `snow` reported.
        reason: String,
    },

    /// The session couldn't decrypt the message. For example, someone changed the message, or it
    /// arrived out of order.
    #[error("decryption failed: {reason}")]
    DecryptionFailed {
        /// The error that `snow` reported.
        reason: String,
    },
}
