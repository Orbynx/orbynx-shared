use std::{
    fmt,
    sync::{Mutex, MutexGuard, PoisonError},
};

use snow::{
    error::InitStage,
    params::{HandshakePattern, NoiseParams},
};

use crate::{config::NoiseConfig, error::NoiseError, identity::DeviceIdentity};

/// The size of the buffer for outgoing messages. The longest XK message is 64 bytes: a 32-byte
/// public key and two 16-byte authentication tags.
const MESSAGE_BUFFER_LEN: usize = 128;

/// The current step of a [`Handshake`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HandshakeState {
    /// It's this device's turn. Call [`Handshake::write_message`] and send the result.
    ReadyToWrite,
    /// It's the remote device's turn. Pass its next message to [`Handshake::read_message`].
    AwaitingMessage,
    /// Both devices are authenticated, and the handshake results are available.
    Complete,
    /// The handshake failed and can't continue. To try again, create a new [`Handshake`].
    Failed,
}

/// A Noise XK handshake between two devices.
///
/// The initiator starts the handshake and must already know the responder's public key. The
/// responder learns the initiator's public key during the handshake. The devices exchange three
/// messages:
///
/// 1. The initiator writes a message, and the responder reads it.
/// 2. The responder writes a message, and the initiator reads it.
/// 3. The initiator writes a message, and the responder reads it.
///
/// Use [`Handshake::state`] to find out what to do next.
///
/// The handshake proves that the remote device holds the private key for its public key. It
/// doesn't prove that you trust that key. As a responder, check
/// [`Handshake::remote_public_key`] before you exchange data.
///
/// `snow` keeps its own copy of the keys during the handshake and frees them without wiping.
#[derive(uniffi::Object)]
pub struct Handshake {
    /// The `snow` handshake, or `None` after the handshake fails.
    noise: Mutex<Option<Box<snow::HandshakeState>>>,
}

#[uniffi::export]
impl Handshake {
    /// Creates the initiator's side of a handshake with the device that owns
    /// `remote_public_key`.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidProtocolName`]: The protocol name in `config` isn't valid or doesn't
    ///   use the plain XK pattern.
    /// - [`NoiseError::InvalidPublicKey`]: `remote_public_key` has the wrong length or is all
    ///   zeros.
    /// - [`NoiseError::HandshakeSetup`]: `snow` doesn't support the configured cryptographic
    ///   functions.
    #[uniffi::constructor]
    pub fn initiator(
        identity: &DeviceIdentity,
        remote_public_key: &[u8],
        config: NoiseConfig,
    ) -> Result<Self, NoiseError> {
        // An all-zero key makes the shared secret predictable, so anyone could pose as the
        // responder. It usually means that the caller passed an uninitialized buffer.
        if remote_public_key.iter().all(|byte| *byte == 0) {
            return Err(NoiseError::InvalidPublicKey {
                reason: "the key is empty or all zeros".to_owned(),
            });
        }

        snow::Builder::new(xk_params(&config)?)
            .local_private_key(identity.private_key_bytes())
            .and_then(|builder| builder.remote_public_key(remote_public_key))
            .and_then(snow::Builder::build_initiator)
            .map(Self::new)
            .map_err(|e| match e {
                snow::Error::Init(InitStage::ValidateKeyLengths) => NoiseError::InvalidPublicKey {
                    reason: format!("unexpected length of {} bytes", remote_public_key.len()),
                },
                e => setup_error(e),
            })
    }

    /// Creates the responder's side of a handshake.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidProtocolName`]: The protocol name in `config` isn't valid or doesn't
    ///   use the plain XK pattern.
    /// - [`NoiseError::HandshakeSetup`]: `snow` doesn't support the configured cryptographic
    ///   functions.
    #[uniffi::constructor]
    pub fn responder(identity: &DeviceIdentity, config: NoiseConfig) -> Result<Self, NoiseError> {
        snow::Builder::new(xk_params(&config)?)
            .local_private_key(identity.private_key_bytes())
            .and_then(snow::Builder::build_responder)
            .map(Self::new)
            .map_err(setup_error)
    }

    /// Returns the current state of the handshake.
    pub fn state(&self) -> HandshakeState {
        state_of(&self.lock())
    }

    /// Creates the next message to send to the remote device.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't
    ///   [`HandshakeState::ReadyToWrite`].
    /// - [`NoiseError::HandshakeFailed`]: `snow` can't create the message. The state changes to
    ///   [`HandshakeState::Failed`].
    pub fn write_message(&self) -> Result<Vec<u8>, NoiseError> {
        let mut slot = self.lock();
        let mut noise = take_in_state(&mut slot, HandshakeState::ReadyToWrite)?;

        let mut message = vec![0; MESSAGE_BUFFER_LEN];
        let len = noise
            .write_message(&[], &mut message)
            .map_err(handshake_error)?;
        message.truncate(len);

        *slot = Some(noise);
        Ok(message)
    }

    /// Verifies and processes a message from the remote device.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't
    ///   [`HandshakeState::AwaitingMessage`].
    /// - [`NoiseError::HandshakeFailed`]: The message isn't authentic, is malformed, or carries a
    ///   payload, which this library doesn't support. The state changes to
    ///   [`HandshakeState::Failed`].
    pub fn read_message(&self, message: &[u8]) -> Result<(), NoiseError> {
        let mut slot = self.lock();
        let mut noise = take_in_state(&mut slot, HandshakeState::AwaitingMessage)?;

        let mut payload = vec![0; message.len()];
        let payload_len = noise
            .read_message(message, &mut payload)
            .map_err(handshake_error)?;
        if payload_len != 0 {
            return Err(NoiseError::HandshakeFailed {
                reason: "the message carries an unexpected payload".to_owned(),
            });
        }

        *slot = Some(noise);
        Ok(())
    }

    /// Returns the remote device's authenticated public key.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't [`HandshakeState::Complete`].
    pub fn remote_public_key(&self) -> Result<Vec<u8>, NoiseError> {
        self.when_complete(|noise| noise.get_remote_static().map(<[u8]>::to_vec))
    }

    /// Returns a hash that identifies this handshake.
    ///
    /// Both devices get the same hash, and every handshake produces a different one. The hash
    /// isn't secret.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't [`HandshakeState::Complete`].
    pub fn handshake_hash(&self) -> Result<Vec<u8>, NoiseError> {
        self.when_complete(|noise| Some(noise.get_handshake_hash().to_vec()))
    }
}

impl Handshake {
    fn new(noise: snow::HandshakeState) -> Self {
        Self {
            noise: Mutex::new(Some(Box::new(noise))),
        }
    }

    /// Locks the handshake. A poisoned lock is safe to use, because a method that panics leaves
    /// `None` behind, which is the failed state.
    fn lock(&self) -> MutexGuard<'_, Option<Box<snow::HandshakeState>>> {
        self.noise.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads a result from a complete handshake.
    fn when_complete<T>(
        &self,
        read: impl FnOnce(&snow::HandshakeState) -> Option<T>,
    ) -> Result<T, NoiseError> {
        let slot = self.lock();
        let state = state_of(&slot);
        slot.as_deref()
            .filter(|_| state == HandshakeState::Complete)
            .and_then(read)
            .ok_or(NoiseError::InvalidHandshakeState { state })
    }
}

/// Shows only the state, so that key material can't appear in logs.
impl fmt::Debug for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshake")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

fn state_of(slot: &Option<Box<snow::HandshakeState>>) -> HandshakeState {
    match slot {
        None => HandshakeState::Failed,
        Some(noise) if noise.is_handshake_finished() => HandshakeState::Complete,
        Some(noise) if noise.is_my_turn() => HandshakeState::ReadyToWrite,
        Some(_) => HandshakeState::AwaitingMessage,
    }
}

/// Takes the handshake out of `slot` if it's in the `expected` state.
///
/// The caller must put the handshake back after a successful step. If the step fails, the empty
/// slot marks the handshake as failed.
fn take_in_state(
    slot: &mut Option<Box<snow::HandshakeState>>,
    expected: HandshakeState,
) -> Result<Box<snow::HandshakeState>, NoiseError> {
    let state = state_of(slot);
    slot.take_if(|_| state == expected)
        .ok_or(NoiseError::InvalidHandshakeState { state })
}

/// Parses the configured protocol name and checks that it uses the XK pattern without modifiers.
fn xk_params(config: &NoiseConfig) -> Result<NoiseParams, NoiseError> {
    let params = config.params()?;
    if params.handshake.pattern != HandshakePattern::XK
        || !params.handshake.modifiers.list.is_empty()
    {
        return Err(NoiseError::InvalidProtocolName {
            protocol_name: config.protocol_name.clone(),
            reason: "the handshake supports only the XK pattern without modifiers".to_owned(),
        });
    }
    Ok(params)
}

fn setup_error(error: snow::Error) -> NoiseError {
    NoiseError::HandshakeSetup {
        reason: error.to_string(),
    }
}

fn handshake_error(error: snow::Error) -> NoiseError {
    NoiseError::HandshakeFailed {
        reason: error.to_string(),
    }
}
