use std::{fmt, mem};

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

/// The current step of a `Handshake`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HandshakeState {
    /// It's this device's turn. Call `Handshake::write_message` and send the result.
    ReadyToWrite,
    /// It's the remote device's turn. Pass its next message to `Handshake::read_message`.
    AwaitingMessage,
    /// Both devices are authenticated, and the handshake results are available.
    Complete,
    /// The handshake failed and can't continue. To try again, create a new `Handshake`.
    Failed,
}

/// The progress behind [`crate::Handshake`].
pub(crate) enum Handshake {
    Running(Box<Running>),
    Complete(Box<Complete>),
    Failed,
}

pub(crate) struct Running {
    noise: snow::HandshakeState,
    commitment: CommitmentExchange,
}

pub(crate) struct Complete {
    remote_public_key: Vec<u8>,
    handshake_hash: Vec<u8>,
    /// The keys for the session, or `None` after a session takes them.
    transport: Option<snow::TransportState>,
}

impl Handshake {
    /// Creates the initiator's side of a handshake.
    pub(crate) fn initiator(
        identity: &DeviceIdentity,
        remote_public_key: &[u8],
        config: &NoiseConfig,
    ) -> Result<Self, NoiseError> {
        // An all-zero key makes the shared secret predictable, so anyone could pose as the
        // responder. It usually means that the caller passed an uninitialized buffer.
        if remote_public_key.iter().all(|byte| *byte == 0) {
            return Err(NoiseError::InvalidPublicKey {
                reason: "the key is empty or all zeros".to_owned(),
            });
        }

        let noise = snow::Builder::new(xk_params(config)?)
            .local_private_key(identity.private_key())
            .and_then(|builder| builder.remote_public_key(remote_public_key))
            .and_then(snow::Builder::build_initiator)
            .map_err(|e| match e {
                snow::Error::Init(InitStage::ValidateKeyLengths) => NoiseError::InvalidPublicKey {
                    reason: format!("unexpected length of {} bytes", remote_public_key.len()),
                },
                e => setup_error(e),
            })?;
        let commitment =
            CommitmentExchange::initiator(identity.public_key()).map_err(setup_error)?;
        Ok(Self::Running(Box::new(Running { noise, commitment })))
    }

    /// Creates the responder's side of a handshake.
    pub(crate) fn responder(
        identity: &DeviceIdentity,
        config: &NoiseConfig,
    ) -> Result<Self, NoiseError> {
        let noise = snow::Builder::new(xk_params(config)?)
            .local_private_key(identity.private_key())
            .and_then(snow::Builder::build_responder)
            .map_err(setup_error)?;
        let commitment = CommitmentExchange::responder();
        Ok(Self::Running(Box::new(Running { noise, commitment })))
    }

    /// Returns the current state.
    pub(crate) fn state(&self) -> HandshakeState {
        match self {
            Self::Running(running) if running.noise.is_my_turn() => HandshakeState::ReadyToWrite,
            Self::Running(_) => HandshakeState::AwaitingMessage,
            Self::Complete(_) => HandshakeState::Complete,
            Self::Failed => HandshakeState::Failed,
        }
    }

    /// Creates the next message to send to the remote device.
    pub(crate) fn write_message(&mut self) -> Result<Vec<u8>, NoiseError> {
        let mut running = self.take_running(HandshakeState::ReadyToWrite)?;

        let mut message = vec![0; MESSAGE_BUFFER_LEN];
        let len = running
            .noise
            .write_message(running.commitment.next_payload(), &mut message)
            .map_err(handshake_error)?;
        message.truncate(len);

        *self = running.advance()?;
        Ok(message)
    }

    /// Verifies and processes a message from the remote device.
    pub(crate) fn read_message(&mut self, message: &[u8]) -> Result<(), NoiseError> {
        let mut running = self.take_running(HandshakeState::AwaitingMessage)?;

        let mut payload = vec![0; message.len()];
        let payload_len = running
            .noise
            .read_message(message, &mut payload)
            .map_err(handshake_error)?;
        running
            .commitment
            .accept_payload(&payload[..payload_len], running.noise.get_remote_static())
            .map_err(handshake_error)?;

        *self = running.advance()?;
        Ok(())
    }

    /// Borrows the remote device's authenticated public key.
    pub(crate) fn remote_public_key(&self) -> Result<&[u8], NoiseError> {
        match self {
            Self::Complete(complete) => Ok(&complete.remote_public_key),
            _ => Err(self.invalid_state()),
        }
    }

    /// Borrows the hash that identifies this handshake.
    pub(crate) fn handshake_hash(&self) -> Result<&[u8], NoiseError> {
        match self {
            Self::Complete(complete) => Ok(&complete.handshake_hash),
            _ => Err(self.invalid_state()),
        }
    }

    /// Takes the session keys out of a complete handshake.
    pub(crate) fn take_transport(&mut self) -> Result<snow::TransportState, NoiseError> {
        match self {
            Self::Complete(complete) => complete
                .transport
                .take()
                .ok_or(NoiseError::SessionAlreadyCreated),
            _ => Err(self.invalid_state()),
        }
    }

    /// Takes the handshake out to perform its next step, if it's in the `expected` state.
    ///
    /// This method leaves [`Handshake::Failed`] behind, so a step that returns early fails the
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

    fn invalid_state(&self) -> NoiseError {
        NoiseError::InvalidHandshakeState {
            state: self.state(),
        }
    }
}

impl Running {
    /// Returns the progress after a successful step.
    fn advance(self: Box<Self>) -> Result<Handshake, NoiseError> {
        if !self.noise.is_handshake_finished() {
            return Ok(Handshake::Running(self));
        }
        Ok(Handshake::Complete(Box::new(Complete {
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
