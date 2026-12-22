//! Noise protocol bindings for Apple and Android, built on [`snow`] and exported with UniFFI.

mod config;
mod error;
mod ffi;
mod handshake;
mod identity;
mod session;
mod verification;

pub use config::{DEFAULT_PROTOCOL_NAME, NoiseConfig};
pub use error::NoiseError;
pub use ffi::{DeviceIdentity, Handshake, NoiseSession, default_noise_config};
pub use handshake::HandshakeState;
pub use session::MAX_PLAINTEXT_LEN;

uniffi::setup_scaffolding!();
