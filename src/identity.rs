use snow::resolvers::{CryptoResolver, DefaultResolver};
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

    /// Restores a key pair from a private key that [`Self::private_key`] returned earlier.
    pub(crate) fn from_private_key(
        private_key: Vec<u8>,
        config: &NoiseConfig,
    ) -> Result<Self, NoiseError> {
        let private_key = Zeroizing::new(private_key);
        let invalid = |reason: &str| NoiseError::InvalidPrivateKey {
            reason: reason.to_owned(),
        };

        let mut dh = DefaultResolver
            .resolve_dh(&config.params()?.dh)
            .ok_or_else(|| invalid("unsupported Diffie-Hellman function"))?;
        if private_key.len() != dh.priv_len() {
            return Err(invalid("unexpected length"));
        }
        if private_key.iter().all(|byte| *byte == 0) {
            return Err(invalid("the key is all zeros"));
        }
        dh.set(&private_key);
        let public_key = dh.pubkey().to_vec();
        Ok(Self {
            private_key,
            public_key,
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
