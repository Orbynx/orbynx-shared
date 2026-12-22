use std::{
    fmt,
    sync::{Mutex, MutexGuard, PoisonError},
};

use crate::{error::NoiseError, handshake::Handshake};

/// The longest message that the Noise protocol allows, including the authentication tag.
const MAX_MESSAGE_LEN: usize = 65_535;

/// The length of the authentication tag that encryption adds to each message.
const TAG_LEN: usize = 16;

/// The longest plaintext that [`NoiseSession::encrypt`] accepts, in bytes.
pub const MAX_PLAINTEXT_LEN: usize = MAX_MESSAGE_LEN - TAG_LEN;

/// An encrypted session between two devices that completed a [`Handshake`].
///
/// Both devices can encrypt and decrypt at any time. Each direction has its own key, and each
/// message works only once.
///
/// Decrypt messages in the order that the remote device encrypted them. If the transport loses a
/// message for good, the session can't decrypt anything after it, so start a new handshake.
///
/// `snow` holds the session keys and frees them without wiping.
#[derive(uniffi::Object)]
pub struct NoiseSession {
    transport: Mutex<snow::TransportState>,
}

#[uniffi::export]
impl NoiseSession {
    /// Creates a session from a complete handshake.
    ///
    /// Before you exchange data, verify the remote device with
    /// [`Handshake::verification_code`] or [`Handshake::remote_public_key`].
    ///
    /// Each handshake provides one session. The handshake's other results stay available after
    /// you create the session.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The handshake's state isn't
    ///   [`HandshakeState::Complete`](crate::HandshakeState::Complete).
    /// - [`NoiseError::SessionAlreadyCreated`]: The handshake already provided its session.
    #[uniffi::constructor]
    pub fn new(handshake: &Handshake) -> Result<Self, NoiseError> {
        handshake.take_transport().map(|transport| Self {
            transport: Mutex::new(transport),
        })
    }

    /// Encrypts a message for the remote device.
    ///
    /// The result is 16 bytes longer than `plaintext`.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::MessageTooLong`]: `plaintext` is longer than 65,519 bytes. Split it into
    ///   smaller messages.
    /// - [`NoiseError::EncryptionFailed`]: The session has used every message number. Start a new
    ///   handshake.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(NoiseError::MessageTooLong {
                length: plaintext.len() as u64,
                max_length: MAX_PLAINTEXT_LEN as u64,
            });
        }

        let mut ciphertext = vec![0; plaintext.len() + TAG_LEN];
        let len = self
            .lock()
            .write_message(plaintext, &mut ciphertext)
            .map_err(|e| NoiseError::EncryptionFailed {
                reason: e.to_string(),
            })?;
        ciphertext.truncate(len);
        Ok(ciphertext)
    }

    /// Decrypts the next message from the remote device.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::DecryptionFailed`]: The message isn't authentic, is out of order, or was
    ///   already decrypted. The session doesn't change, so it can still decrypt the message that
    ///   it expects.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut plaintext = vec![0; ciphertext.len().saturating_sub(TAG_LEN)];
        let len = self
            .lock()
            .read_message(ciphertext, &mut plaintext)
            .map_err(|e| NoiseError::DecryptionFailed {
                reason: e.to_string(),
            })?;
        plaintext.truncate(len);
        Ok(plaintext)
    }
}

impl NoiseSession {
    /// Locks the session. A poisoned lock is safe to use, because a method that panics doesn't
    /// return the message that it was working on.
    fn lock(&self) -> MutexGuard<'_, snow::TransportState> {
        self.transport
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Shows no fields, so that key material can't appear in logs.
impl fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseSession").finish_non_exhaustive()
    }
}
