use blake2::{Blake2s256, Digest};
use orbynx_noise::{
    DEFAULT_PROTOCOL_NAME, DeviceIdentity, Handshake, HandshakeState, NoiseConfig, NoiseError,
    NoiseSession,
};

fn identity() -> DeviceIdentity {
    DeviceIdentity::generate(NoiseConfig::default()).unwrap()
}

fn initiator(identity: &DeviceIdentity, remote_public_key: Vec<u8>) -> Handshake {
    Handshake::initiator(identity, remote_public_key, NoiseConfig::default()).unwrap()
}

fn responder(identity: &DeviceIdentity) -> Handshake {
    Handshake::responder(identity, NoiseConfig::default()).unwrap()
}

fn deliver(from: &Handshake, to: &Handshake) {
    to.read_message(from.write_message().unwrap()).unwrap();
}

/// Runs a handshake between two devices and returns both sides.
fn connect(alice: &DeviceIdentity, bob: &DeviceIdentity) -> (Handshake, Handshake) {
    let (a, b) = (initiator(alice, bob.public_key()), responder(bob));
    deliver(&a, &b);
    deliver(&b, &a);
    deliver(&a, &b);
    (a, b)
}

/// Computes a commitment independently of the library, to pin the format of the messages.
fn commitment(public_key: &[u8], nonce: &[u8]) -> Vec<u8> {
    let input = [b"orbynx-noise key commitment v1", public_key, nonce].concat();
    Blake2s256::digest(input).to_vec()
}

/// Runs a handshake in which a custom initiator chooses its payloads. Returns the result of the
/// responder's last read, and the responder.
fn connect_custom_initiator(
    identity: &DeviceIdentity,
    first_payload: &[u8],
    last_payload: &[u8],
) -> (Result<(), NoiseError>, Handshake) {
    let bob = self::identity();
    let responder = responder(&bob);
    let mut initiator = snow::Builder::new(DEFAULT_PROTOCOL_NAME.parse().unwrap())
        .local_private_key(&identity.private_key())
        .unwrap()
        .remote_public_key(&bob.public_key())
        .unwrap()
        .build_initiator()
        .unwrap();
    let (mut message, mut payload) = ([0; 1024], [0; 1024]);

    let len = initiator
        .write_message(first_payload, &mut message)
        .unwrap();
    if let Err(error) = responder.read_message(message[..len].to_vec()) {
        return (Err(error), responder);
    }
    let reply = responder.write_message().unwrap();
    initiator.read_message(&reply, &mut payload).unwrap();
    let len = initiator.write_message(last_payload, &mut message).unwrap();
    (responder.read_message(message[..len].to_vec()), responder)
}

fn assert_failed((result, responder): (Result<(), NoiseError>, Handshake)) {
    assert!(
        matches!(result, Err(NoiseError::HandshakeFailed { .. })),
        "{result:?}"
    );
    assert_eq!(responder.state(), HandshakeState::Failed);
    assert!(responder.verification_code().is_err());
}

#[test]
fn both_devices_show_the_same_code() {
    let (a, b) = connect(&identity(), &identity());

    assert_eq!(
        a.verification_code().unwrap(),
        b.verification_code().unwrap()
    );
    assert_eq!(a.verification_code(), a.verification_code());
}

#[test]
fn codes_always_have_six_digits() {
    let (alice, bob) = (identity(), identity());

    // One code in ten starts with a zero, so 300 handshakes are practically certain to find one.
    let found_leading_zero = (0..300).any(|_| {
        let code = connect(&alice, &bob).0.verification_code().unwrap();
        assert_eq!(code.len(), 6, "{code}");
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()), "{code}");
        code.starts_with('0')
    });
    assert!(found_leading_zero);
}

/// Every version of the library must derive the same code, or devices can't verify each other.
#[test]
fn code_is_derived_from_the_handshake_hash() {
    let (a, _) = connect(&identity(), &identity());
    let hash = a.handshake_hash().unwrap();
    let digest = Blake2s256::digest([b"orbynx-noise verification code v1", &hash[..]].concat());

    // Work out the digest modulo 1,000,000 in two halves that fit in a u128.
    let half = |bytes: &[u8]| u128::from_be_bytes(bytes.try_into().unwrap()) % 1_000_000;
    let shift = u128::MAX % 1_000_000 + 1;
    let expected = (half(&digest[..16]) * shift + half(&digest[16..])) % 1_000_000;

    assert_eq!(a.verification_code().unwrap(), format!("{expected:06}"));
}

#[test]
fn code_is_unavailable_until_the_handshake_is_complete() {
    let bob = identity();
    let (a, b) = (initiator(&identity(), bob.public_key()), responder(&bob));
    let check = |side: &Handshake| {
        let state = side.state();
        assert_eq!(
            side.verification_code(),
            Err(NoiseError::InvalidHandshakeState { state })
        );
    };

    check(&a);
    check(&b);
    deliver(&a, &b);
    check(&b);
    deliver(&b, &a);
    check(&a);
    let message = a.write_message().unwrap();
    assert!(a.verification_code().is_ok());
    check(&b);
    b.read_message(message.clone()).unwrap();
    assert!(b.verification_code().is_ok());
}

#[test]
fn code_stays_available_after_the_session_starts() {
    let (a, _) = connect(&identity(), &identity());
    let code = a.verification_code();
    NoiseSession::new(&a).unwrap();

    assert_eq!(a.verification_code(), code);
}

/// Mallory tricks Alice into using the wrong public key, and then connects to Bob.
#[test]
fn interceptor_causes_different_codes() {
    let (alice, bob, mallory) = (identity(), identity(), identity());
    let (alice_side, _) = connect(&alice, &mallory);
    let (_, bob_side) = connect(&mallory, &bob);

    // The codes match by chance once in a million runs.
    assert_ne!(
        alice_side.verification_code().unwrap(),
        bob_side.verification_code().unwrap()
    );
}

#[test]
fn initiator_that_keeps_its_commitment_is_accepted() {
    let mallory = identity();
    let nonce = [7; 32];
    let first = commitment(&mallory.public_key(), &nonce);

    let (result, responder) = connect_custom_initiator(&mallory, &first, &nonce);
    assert_eq!(result, Ok(()));
    assert!(responder.verification_code().is_ok());
}

/// Without this check, an attacker could try nonces until the codes match.
#[test]
fn initiator_cannot_change_its_nonce() {
    let mallory = identity();
    let first = commitment(&mallory.public_key(), &[7; 32]);

    assert_failed(connect_custom_initiator(&mallory, &first, &[8; 32]));
}

/// Without this check, an attacker could try keys until the codes match.
#[test]
fn initiator_cannot_change_its_key() {
    let (committed, used) = (identity(), identity());
    let nonce = [7; 32];
    let first = commitment(&committed.public_key(), &nonce);

    assert_failed(connect_custom_initiator(&used, &first, &nonce));
}

#[test]
fn malformed_commitments_are_rejected() {
    let mallory = identity();
    let nonce = [7; 32];
    let first = commitment(&mallory.public_key(), &nonce);

    for bad_first in [&[][..], &first[..31], &[&first[..], &[0]].concat()] {
        assert_failed(connect_custom_initiator(&mallory, bad_first, &nonce));
    }
    // These commitments are honest about the nonce, but the nonce has the wrong length.
    for bad_nonce in [&[][..], &[7; 31], &[7; 33]] {
        let first = commitment(&mallory.public_key(), bad_nonce);
        assert_failed(connect_custom_initiator(&mallory, &first, bad_nonce));
    }
}

#[test]
fn responder_cannot_send_a_payload() {
    let bob = identity();
    let a = initiator(&identity(), bob.public_key());
    let mut responder = snow::Builder::new(DEFAULT_PROTOCOL_NAME.parse().unwrap())
        .local_private_key(&bob.private_key())
        .unwrap()
        .build_responder()
        .unwrap();
    let (mut message, mut payload) = ([0; 1024], [0; 1024]);

    responder
        .read_message(&a.write_message().unwrap(), &mut payload)
        .unwrap();
    let len = responder.write_message(b"payload", &mut message).unwrap();
    assert_failed((a.read_message(message[..len].to_vec()), a));
}
