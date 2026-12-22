//! Noise protocol bindings for Apple and Android, built on [`snow`] and exported with UniFFI.

mod config;
mod error;
mod handshake;
mod identity;
mod session;
mod verification;

pub use config::{DEFAULT_PROTOCOL_NAME, NoiseConfig, default_noise_config};
pub use error::NoiseError;
pub use handshake::{Handshake, HandshakeState};
pub use identity::DeviceIdentity;
pub use session::{MAX_PLAINTEXT_LEN, NoiseSession};

uniffi::setup_scaffolding!();
