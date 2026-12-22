use std::{
    fmt, mem,
    sync::{Mutex, MutexGuard, PoisonError},
};

use snow::{
    error::InitStage,
    params::{HandshakePattern, NoiseParams},
};

use crate::{
    config::NoiseConfig, error::NoiseError, identity::DeviceIdentity,
    verification::CommitmentExchange,
};

/// The size of the buffer for outgoing messages. The longest message is 96 bytes: a 32-byte public
/// key, a 32-byte payload, and two 16-byte authentication tags.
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
/// [`Handshake::remote_public_key`] before you exchange data. If you can't be sure that either
/// device has the right key, ask people to compare the [`Handshake::verification_code`].
///
/// After the handshake is complete, create a [`NoiseSession`](crate::NoiseSession) from it.
///
/// The messages follow the Noise standard. The first and third messages carry payloads that
/// protect the verification code, so the remote device must use this library too.
///
/// `snow` keeps its own copy of the keys during the handshake and frees them without wiping.
#[derive(uniffi::Object)]
pub struct Handshake {
    progress: Mutex<Progress>,
}

enum Progress {
    Running(Box<Running>),
    Complete(Box<Complete>),
    Failed,
}

struct Running {
    noise: snow::HandshakeState,
    commitment: CommitmentExchange,
}

struct Complete {
    remote_public_key: Vec<u8>,
    handshake_hash: Vec<u8>,
    /// The keys for the session, or `None` after a session takes them.
    transport: Option<snow::TransportState>,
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
    ///   functions, or the system random number generator fails.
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

        let noise = snow::Builder::new(xk_params(&config)?)
            .local_private_key(identity.private_key_bytes())
            .and_then(|builder| builder.remote_public_key(remote_public_key))
            .and_then(snow::Builder::build_initiator)
            .map_err(|e| match e {
                snow::Error::Init(InitStage::ValidateKeyLengths) => NoiseError::InvalidPublicKey {
                    reason: format!("unexpected length of {} bytes", remote_public_key.len()),
                },
                e => setup_error(e),
            })?;
        let commitment =
            CommitmentExchange::initiator(&identity.public_key()).map_err(setup_error)?;
        Ok(Self::new(noise, commitment))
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
        let noise = snow::Builder::new(xk_params(&config)?)
            .local_private_key(identity.private_key_bytes())
            .and_then(snow::Builder::build_responder)
            .map_err(setup_error)?;
        Ok(Self::new(noise, CommitmentExchange::responder()))
    }

    /// Returns the current state of the handshake.
    pub fn state(&self) -> HandshakeState {
        self.lock().state()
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
        let mut progress = self.lock();
        let mut running = progress.take_running(HandshakeState::ReadyToWrite)?;

        let mut message = vec![0; MESSAGE_BUFFER_LEN];
        let len = running
            .noise
            .write_message(running.commitment.next_payload(), &mut message)
            .map_err(handshake_error)?;
        message.truncate(len);

        *progress = running.advance()?;
        Ok(message)
    }

    /// Verifies and processes a message from the remote device.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't
    ///   [`HandshakeState::AwaitingMessage`].
    /// - [`NoiseError::HandshakeFailed`]: The message isn't authentic, is malformed, or doesn't
    ///   match the initiator's key commitment. The state changes to [`HandshakeState::Failed`].
    pub fn read_message(&self, message: &[u8]) -> Result<(), NoiseError> {
        let mut progress = self.lock();
        let mut running = progress.take_running(HandshakeState::AwaitingMessage)?;

        let mut payload = vec![0; message.len()];
        let payload_len = running
            .noise
            .read_message(message, &mut payload)
            .map_err(handshake_error)?;
        running
            .commitment
            .accept_payload(&payload[..payload_len], running.noise.get_remote_static())
            .map_err(handshake_error)?;

        *progress = running.advance()?;
        Ok(())
    }

    /// Returns the remote device's authenticated public key.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't [`HandshakeState::Complete`].
    pub fn remote_public_key(&self) -> Result<Vec<u8>, NoiseError> {
        self.lock()
            .complete()
            .map(|complete| complete.remote_public_key.clone())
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
        self.lock()
            .complete()
            .map(|complete| complete.handshake_hash.clone())
    }
}

impl Handshake {
    fn new(noise: snow::HandshakeState, commitment: CommitmentExchange) -> Self {
        Self {
            progress: Mutex::new(Progress::Running(Box::new(Running { noise, commitment }))),
        }
    }

    /// Takes the session keys out of a complete handshake.
    pub(crate) fn take_transport(&self) -> Result<snow::TransportState, NoiseError> {
        self.lock()
            .complete()?
            .transport
            .take()
            .ok_or(NoiseError::SessionAlreadyCreated)
    }

    /// Locks the handshake. A poisoned lock is safe to use, because a step that panics leaves
    /// [`Progress::Failed`] behind.
    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Progress {
    fn state(&self) -> HandshakeState {
        match self {
            Self::Running(running) if running.noise.is_my_turn() => HandshakeState::ReadyToWrite,
            Self::Running(_) => HandshakeState::AwaitingMessage,
            Self::Complete(_) => HandshakeState::Complete,
            Self::Failed => HandshakeState::Failed,
        }
    }

    /// Takes the handshake out to perform its next step, if it's in the `expected` state.
    ///
    /// This method leaves [`Progress::Failed`] behind, so a step that returns early fails the
    /// handshake. After a successful step, the caller must store the new progress.
    fn take_running(&mut self, expected: HandshakeState) -> Result<Box<Running>, NoiseError> {
        let state = self.state();
        if state == expected
            && let Self::Running(running) = mem::replace(self, Self::Failed)
        {
            return Ok(running);
        }
        Err(NoiseError::InvalidHandshakeState { state })
    }

    fn complete(&mut self) -> Result<&mut Complete, NoiseError> {
        let state = self.state();
        match self {
            Self::Complete(complete) => Ok(complete),
            _ => Err(NoiseError::InvalidHandshakeState { state }),
        }
    }
}

impl Running {
    /// Returns the progress after a successful step.
    fn advance(self: Box<Self>) -> Result<Progress, NoiseError> {
        if !self.noise.is_handshake_finished() {
            return Ok(Progress::Running(self));
        }
        Ok(Progress::Complete(Box::new(Complete {
            remote_public_key: self
                .noise
                .get_remote_static()
                .ok_or_else(|| handshake_error("the remote public key is missing"))?
                .to_vec(),
            handshake_hash: self.noise.get_handshake_hash().to_vec(),
            transport: Some(self.noise.into_transport_mode().map_err(handshake_error)?),
        })))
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

fn setup_error(error: impl fmt::Display) -> NoiseError {
    NoiseError::HandshakeSetup {
        reason: error.to_string(),
    }
}

fn handshake_error(error: impl fmt::Display) -> NoiseError {
    NoiseError::HandshakeFailed {
        reason: error.to_string(),
    }
}
