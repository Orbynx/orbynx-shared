//! The public interface, which UniFFI exports to Kotlin and Swift.
//!
//! The objects in this module document the library for app developers and make it safe to call from
//! any thread. The other modules do the work.

use std::{
    fmt,
    sync::{Mutex, MutexGuard, PoisonError},
};

use crate::{
    config::NoiseConfig,
    error::NoiseError,
    handshake::{self, HandshakeState},
    identity, session,
};

/// Returns the default configuration.
///
/// Kotlin and Swift callers use this function in place of [`NoiseConfig::default`].
#[uniffi::export]
pub fn default_noise_config() -> NoiseConfig {
    NoiseConfig::default()
}

/// A device's long-term (static) Noise key pair.
///
/// Dropping the identity wipes its private key from memory. In Kotlin, call `close()` to drop
/// the identity. In Swift, the identity drops when its last reference goes away.
///
/// This type can't wipe the following copies of the private key:
///
/// - The temporary copy that `snow` makes when you generate or restore a key pair, and frees without
///   wiping.
/// - The buffers that UniFFI uses to pass the key to [`DeviceIdentity::from_private_key`], and the
///   original that the caller owns.
/// - The copy that [`DeviceIdentity::private_key`] returns, which the caller owns.
#[derive(uniffi::Object)]
pub struct DeviceIdentity {
    inner: identity::DeviceIdentity,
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
        identity::DeviceIdentity::generate(&config).map(|inner| Self { inner })
    }

    /// Restores the key pair from a private key that [`DeviceIdentity::private_key`] returned, or
    /// from any other raw key for the same Diffie-Hellman function.
    ///
    /// Use this constructor each time the app starts, so that the device keeps its identity.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidProtocolName`]: The protocol name in `config` isn't valid.
    /// - [`NoiseError::InvalidPrivateKey`]: The key has the wrong length or is all zeros, or
    ///   `snow` doesn't support the Diffie-Hellman function.
    #[uniffi::constructor]
    pub fn from_private_key(private_key: Vec<u8>, config: NoiseConfig) -> Result<Self, NoiseError> {
        identity::DeviceIdentity::from_private_key(private_key, &config).map(|inner| Self { inner })
    }

    /// Returns the public key, which you can safely share with other devices.
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key().to_vec()
    }

    /// Returns a copy of the private key.
    ///
    /// Use this method only to save the key in the Keychain or in storage that the Android
    /// Keystore protects. Nothing wipes the returned copy or the buffers that UniFFI uses to pass
    /// it to Kotlin or Swift, so overwrite the result after you use it.
    pub fn private_key(&self) -> Vec<u8> {
        self.inner.private_key().to_vec()
    }
}

/// Redacts the private key so that it can't appear in logs.
impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("private_key", &"[REDACTED]")
            .field("public_key", &self.inner.public_key())
            .finish()
    }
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
/// After the handshake is complete, create a [`NoiseSession`] from it.
///
/// The messages follow the Noise standard. The first and third messages carry payloads that
/// protect the verification code, so the remote device must use this library too.
///
/// `snow` keeps its own copy of the keys during the handshake and frees them without wiping.
#[derive(uniffi::Object)]
pub struct Handshake {
    inner: Mutex<handshake::Handshake>,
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
        remote_public_key: Vec<u8>,
        config: NoiseConfig,
    ) -> Result<Self, NoiseError> {
        handshake::Handshake::initiator(&identity.inner, &remote_public_key, &config).map(Self::new)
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
        handshake::Handshake::responder(&identity.inner, &config).map(Self::new)
    }

    /// Returns the current state of the handshake.
    pub fn state(&self) -> HandshakeState {
        lock(&self.inner).state()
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
        lock(&self.inner).write_message()
    }

    /// Verifies and processes a message from the remote device.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't
    ///   [`HandshakeState::AwaitingMessage`].
    /// - [`NoiseError::HandshakeFailed`]: The message isn't authentic, is malformed, or doesn't
    ///   match the initiator's key commitment. The state changes to [`HandshakeState::Failed`].
    pub fn read_message(&self, message: Vec<u8>) -> Result<(), NoiseError> {
        lock(&self.inner).read_message(&message)
    }

    /// Returns the remote device's authenticated public key.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't [`HandshakeState::Complete`].
    pub fn remote_public_key(&self) -> Result<Vec<u8>, NoiseError> {
        lock(&self.inner).remote_public_key().map(<[u8]>::to_vec)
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
        lock(&self.inner).handshake_hash().map(<[u8]>::to_vec)
    }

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
    /// - [`NoiseError::InvalidHandshakeState`]: The state isn't [`HandshakeState::Complete`].
    pub fn verification_code(&self) -> Result<String, NoiseError> {
        lock(&self.inner).verification_code()
    }
}

impl Handshake {
    fn new(inner: handshake::Handshake) -> Self {
        Self {
            inner: Mutex::new(inner),
        }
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

/// An encrypted session between two devices that completed a [`Handshake`].
///
/// Both devices can encrypt and decrypt at any time. Each direction has its own key, and each
/// message works only once.
///
/// Decrypt messages in the order that the remote device encrypted them. If the transport loses a
/// message for good, the session can't decrypt anything after it, so start a new handshake.
///
/// `snow` holds the session keys and frees them without wiping.
#[derive(uniffi::Object)]
pub struct NoiseSession {
    inner: Mutex<session::NoiseSession>,
}

#[uniffi::export]
impl NoiseSession {
    /// Creates a session from a complete handshake.
    ///
    /// Before you exchange data, verify the remote device with
    /// [`Handshake::verification_code`] or [`Handshake::remote_public_key`].
    ///
    /// Each handshake provides one session. The handshake's other results stay available after
    /// you create the session.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::InvalidHandshakeState`]: The handshake's state isn't
    ///   [`HandshakeState::Complete`].
    /// - [`NoiseError::SessionAlreadyCreated`]: The handshake already provided its session.
    #[uniffi::constructor]
    pub fn new(handshake: &Handshake) -> Result<Self, NoiseError> {
        session::NoiseSession::new(&mut lock(&handshake.inner)).map(|inner| Self {
            inner: Mutex::new(inner),
        })
    }

    /// Encrypts a message for the remote device.
    ///
    /// The result is 16 bytes longer than `plaintext`.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::MessageTooLong`]: `plaintext` is longer than 65,519 bytes. Split it into
    ///   smaller messages.
    /// - [`NoiseError::EncryptionFailed`]: The session has used every message number. Start a new
    ///   handshake.
    pub fn encrypt(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, NoiseError> {
        lock(&self.inner).encrypt(&plaintext)
    }

    /// Decrypts the next message from the remote device.
    ///
    /// # Errors
    ///
    /// - [`NoiseError::DecryptionFailed`]: The message isn't authentic, is out of order, or was
    ///   already decrypted. The session doesn't change, so it can still decrypt the message that
    ///   it expects.
    pub fn decrypt(&self, ciphertext: Vec<u8>) -> Result<Vec<u8>, NoiseError> {
        lock(&self.inner).decrypt(&ciphertext)
    }
}

/// Shows no fields, so that key material can't appear in logs.
impl fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseSession").finish_non_exhaustive()
    }
}

/// Locks an object's state.
///
/// A poisoned lock is safe to use. A handshake step that panics leaves the handshake in the failed
/// state, and a session method that panics doesn't return the message that it was working on.
fn lock<T>(inner: &Mutex<T>) -> MutexGuard<'_, T> {
    inner.lock().unwrap_or_else(PoisonError::into_inner)
}
