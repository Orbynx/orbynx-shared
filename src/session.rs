use crate::{error::NoiseError, handshake::Handshake};

/// The longest message that the Noise protocol allows, including the authentication tag.
const MAX_MESSAGE_LEN: usize = 65_535;

/// The length of the authentication tag that encryption adds to each message.
const TAG_LEN: usize = 16;

/// The longest plaintext that [`NoiseSession::encrypt`](crate::NoiseSession::encrypt) accepts, in
/// bytes.
pub const MAX_PLAINTEXT_LEN: usize = MAX_MESSAGE_LEN - TAG_LEN;

/// The encryption state behind [`crate::NoiseSession`].
pub(crate) struct NoiseSession {
    transport: snow::TransportState,
}

impl NoiseSession {
    /// Creates a session with the keys from a complete handshake.
    pub(crate) fn new(handshake: &mut Handshake) -> Result<Self, NoiseError> {
        handshake
            .take_transport()
            .map(|transport| Self { transport })
    }

    /// Encrypts a message for the remote device.
    pub(crate) fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(NoiseError::MessageTooLong {
                length: plaintext.len() as u64,
                max_length: MAX_PLAINTEXT_LEN as u64,
            });
        }

        let mut ciphertext = vec![0; plaintext.len() + TAG_LEN];
        let len = self
            .transport
            .write_message(plaintext, &mut ciphertext)
            .map_err(|e| NoiseError::EncryptionFailed {
                reason: e.to_string(),
            })?;
        ciphertext.truncate(len);
        Ok(ciphertext)
    }

    /// Decrypts the next message from the remote device.
    pub(crate) fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut plaintext = vec![0; ciphertext.len().saturating_sub(TAG_LEN)];
        let len = self
            .transport
            .read_message(ciphertext, &mut plaintext)
            .map_err(|e| NoiseError::DecryptionFailed {
                reason: e.to_string(),
            })?;
        plaintext.truncate(len);
        Ok(plaintext)
    }
}
