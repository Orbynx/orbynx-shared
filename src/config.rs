use snow::params::NoiseParams;

use crate::error::NoiseError;

/// The Noise protocol name that [`NoiseConfig::default`] uses.
///
/// In the XK handshake, both devices authenticate with their static keys. The initiator must know
/// the responder's public key before the handshake starts.
pub const DEFAULT_PROTOCOL_NAME: &str = "Noise_XK_25519_ChaChaPoly_BLAKE2s";

/// Settings for every part of this library that uses the Noise protocol.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoiseConfig {
    /// The full Noise protocol name, such as `Noise_XK_25519_ChaChaPoly_BLAKE2s`.
    ///
    /// Both devices must use the same protocol name.
    pub protocol_name: String,
}

impl Default for NoiseConfig {
    fn default() -> Self {
        Self {
            protocol_name: DEFAULT_PROTOCOL_NAME.to_owned(),
        }
    }
}

impl NoiseConfig {
    /// Parses the protocol name into `snow` parameters.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidProtocolName`]: The protocol name isn't valid.
    pub(crate) fn params(&self) -> Result<NoiseParams, NoiseError> {
        self.protocol_name
            .parse()
            .map_err(|e: snow::Error| NoiseError::InvalidProtocolName {
                protocol_name: self.protocol_name.clone(),
                reason: e.to_string(),
            })
    }
}

/// Returns the default configuration.
///
/// Kotlin and Swift callers use this function in place of [`NoiseConfig::default`].
#[uniffi::export]
pub fn default_noise_config() -> NoiseConfig {
    NoiseConfig::default()
}
