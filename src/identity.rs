use std::fmt;

use zeroize::Zeroizing;

use crate::{config::NoiseConfig, error::NoiseError};

/// A device's long-term (static) Noise key pair.
///
/// Dropping the identity wipes its private key from memory. In Kotlin, call `close()` to drop
/// the identity. In Swift, the identity drops when its last reference goes away.
///
/// This type can't wipe the following copies of the private key:
///
/// - The temporary copy that `snow` makes during key generation and frees without wiping.
/// - The copy that [`DeviceIdentity::private_key`] returns, which the caller owns.
#[derive(uniffi::Object)]
pub struct DeviceIdentity {
    private_key: Zeroizing<Vec<u8>>,
    public_key: Vec<u8>,
}

#[uniffi::export]
impl DeviceIdentity {
    /// Generates a random key pair for the Diffie-Hellman function that `config` names.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidProtocolName`]: The protocol name in `config` isn't valid.
    /// - [`NoiseError::KeyGeneration`]: `snow` doesn't support the Diffie-Hellman function, or
    ///   the system random number generator fails.
    #[uniffi::constructor]
    pub fn generate(config: NoiseConfig) -> Result<Self, NoiseError> {
        let keypair = snow::Builder::new(config.params()?)
            .generate_keypair()
            .map_err(|e| NoiseError::KeyGeneration {
                reason: e.to_string(),
            })?;

        // `snow::Keypair` doesn't wipe itself, so move the private key out instead of copying it.
        Ok(Self {
            private_key: Zeroizing::new(keypair.private),
            public_key: keypair.public,
        })
    }

    /// Returns the public key, which you can safely share with other devices.
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    /// Returns a copy of the private key.
    ///
    /// Use this method only to save the key in the Keychain or in storage that the Android
    /// Keystore protects. Nothing wipes the returned copy or the buffers that UniFFI uses to pass
    /// it to Kotlin or Swift, so overwrite the result after you use it.
    pub fn private_key(&self) -> Vec<u8> {
        self.private_key.to_vec()
    }
}

impl DeviceIdentity {
    /// Borrows the private key, so that other modules can use it without making a copy.
    pub(crate) fn private_key_bytes(&self) -> &[u8] {
        &self.private_key
    }
}

/// Redacts the private key so that it can't appear in logs.
impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("private_key", &"[REDACTED]")
            .field("public_key", &self.public_key)
            .finish()
    }
}
