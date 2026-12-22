use blake2::{Blake2s256, Digest};
use zeroize::Zeroizing;

use crate::{error::NoiseError, handshake::Handshake};

const COMMITMENT_LABEL: &[u8] = b"orbynx-noise key commitment v1";
const CODE_LABEL: &[u8] = b"orbynx-noise verification code v1";

/// The number of possible six-digit codes.
const CODE_COUNT: u64 = 1_000_000;

#[uniffi::export]
impl Handshake {
    /// Returns a six-digit code that people compare to verify the connection.
    ///
    /// Show the code on both devices and ask whether the codes match. If they match, no one is
    /// intercepting the connection. If they don't match, discard the handshake and don't exchange
    /// data. The code can start with zeros, so treat it as text and not as a number.
    ///
    /// An attacker has a one-in-a-million chance for each handshake, so limit how many times a
    /// remote device can retry.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't
    ///   [`HandshakeState::Complete`](crate::HandshakeState::Complete).
    pub fn verification_code(&self) -> Result<String, NoiseError> {
        self.handshake_hash().map(|hash| code_from_hash(&hash))
    }
}

fn code_from_hash(handshake_hash: &[u8]) -> String {
    let digest = Blake2s256::new()
        .chain_update(CODE_LABEL)
        .chain_update(handshake_hash)
        .finalize();
    // Reducing the whole digest keeps every code equally likely, to within a negligible margin.
    let code = digest.iter().fold(0, |remainder, byte| {
        (remainder * 256 + u64::from(*byte)) % CODE_COUNT
    });
    format!("{code:06}")
}

/// The handshake payloads that make a six-digit code safe to compare.
///
/// Without them, an attacker between the devices could choose a key last, and try keys until both
/// devices show the same code. To prevent that, the initiator commits to its choices before it
/// sees the responder's:
///
/// 1. Message 1 carries a hash of the initiator's public key and a random nonce.
/// 2. Message 2 carries no payload.
/// 3. Message 3 carries the nonce, so that the responder can check the hash.
///
/// The code depends on every message, so neither side can predict it while it can still change
/// its own input.
pub(crate) struct CommitmentExchange {
    /// The number of messages that this device has written or read.
    messages: u8,
    /// The initiator's commitment. The responder receives it in the first message.
    commitment: [u8; 32],
    /// The initiator's nonce, which stays secret until the third message. The responder doesn't
    /// use it.
    nonce: Zeroizing<[u8; 32]>,
}

impl CommitmentExchange {
    pub(crate) fn initiator(public_key: &[u8]) -> Result<Self, getrandom::Error> {
        let mut nonce = Zeroizing::new([0; 32]);
        getrandom::fill(nonce.as_mut_slice())?;
        Ok(Self {
            messages: 0,
            commitment: commit(public_key, nonce.as_slice()),
            nonce,
        })
    }

    pub(crate) fn responder() -> Self {
        Self {
            messages: 0,
            commitment: [0; 32],
            nonce: Zeroizing::new([0; 32]),
        }
    }

    /// Returns the payload for the next message that this device writes.
    pub(crate) fn next_payload(&mut self) -> &[u8] {
        self.messages += 1;
        match self.messages {
            1 => &self.commitment,
            3 => self.nonce.as_slice(),
            _ => &[],
        }
    }

    /// Checks the payload of a message that this device read. `remote_public_key` is the key that
    /// the remote device has authenticated so far.
    pub(crate) fn accept_payload(
        &mut self,
        payload: &[u8],
        remote_public_key: Option<&[u8]>,
    ) -> Result<(), &'static str> {
        self.messages += 1;
        match self.messages {
            1 => {
                self.commitment = payload
                    .try_into()
                    .map_err(|_| "the key commitment has the wrong length")?;
                Ok(())
            }
            3 => match remote_public_key {
                Some(key) if payload.len() == 32 && commit(key, payload) == self.commitment => {
                    Ok(())
                }
                _ => Err("the initiator's key doesn't match its commitment"),
            },
            _ if payload.is_empty() => Ok(()),
            _ => Err("the message carries an unexpected payload"),
        }
    }
}

fn commit(public_key: &[u8], nonce: &[u8]) -> [u8; 32] {
    Blake2s256::new()
        .chain_update(COMMITMENT_LABEL)
        .chain_update(public_key)
        .chain_update(nonce)
        .finalize()
        .into()
}
