use zeroize::Zeroizing;

use crate::{config::NoiseConfig, error::NoiseError};

/// The key pair behind [`crate::DeviceIdentity`]. Dropping it wipes the private key.
///
/// This type doesn't implement `Debug`, so that the private key can't appear in logs.
pub(crate) struct DeviceIdentity {
    private_key: Zeroizing<Vec<u8>>,
    public_key: Vec<u8>,
}

impl DeviceIdentity {
    /// Generates a random key pair.
    pub(crate) fn generate(config: &NoiseConfig) -> Result<Self, NoiseError> {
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

    /// Borrows the public key.
    pub(crate) fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Borrows the private key, so that callers can use it without making a copy.
    pub(crate) fn private_key(&self) -> &[u8] {
        &self.private_key
    }
}
