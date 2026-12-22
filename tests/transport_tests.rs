use orbynx_noise::{
    DeviceIdentity, Handshake, HandshakeState, MAX_PLAINTEXT_LEN, NoiseConfig, NoiseError,
    NoiseSession,
};

/// Creates both sides of a handshake that hasn't started.
fn new_handshake() -> (Handshake, Handshake) {
    let config = NoiseConfig::default();
    let alice = DeviceIdentity::generate(config.clone()).unwrap();
    let bob = DeviceIdentity::generate(config.clone()).unwrap();
    (
        Handshake::initiator(&alice, bob.public_key(), config.clone()).unwrap(),
        Handshake::responder(&bob, config).unwrap(),
    )
}

fn complete_handshake() -> (Handshake, Handshake) {
    let (a, b) = new_handshake();
    b.read_message(a.write_message().unwrap()).unwrap();
    a.read_message(b.write_message().unwrap()).unwrap();
    b.read_message(a.write_message().unwrap()).unwrap();
    (a, b)
}

/// Creates the sessions of two connected devices.
fn connect() -> (NoiseSession, NoiseSession) {
    let (a, b) = complete_handshake();
    (
        NoiseSession::new(&a).unwrap(),
        NoiseSession::new(&b).unwrap(),
    )
}

fn assert_rejects(session: &NoiseSession, ciphertext: &[u8], case: &str) {
    let result = session.decrypt(ciphertext.to_vec());
    assert!(
        matches!(result, Err(NoiseError::DecryptionFailed { .. })),
        "{case}: {result:?}"
    );
}

#[test]
fn messages_travel_in_both_directions() {
    let (alice, bob) = connect();

    for round in 0..100 {
        let request = format!("request {round}").into_bytes();
        let reply = format!("reply {round}").into_bytes();
        assert_eq!(
            bob.decrypt(alice.encrypt(request.clone()).unwrap()),
            Ok(request)
        );
        assert_eq!(
            alice.decrypt(bob.encrypt(reply.clone()).unwrap()),
            Ok(reply)
        );
    }
}

#[test]
fn both_devices_can_send_at_the_same_time() {
    let (alice, bob) = connect();
    let from_alice = [b"a1", b"a2"].map(|text| alice.encrypt(text.to_vec()).unwrap());
    let from_bob = [b"b1", b"b2"].map(|text| bob.encrypt(text.to_vec()).unwrap());

    assert_eq!(bob.decrypt(from_alice[0].clone()).unwrap(), b"a1");
    assert_eq!(alice.decrypt(from_bob[0].clone()).unwrap(), b"b1");
    assert_eq!(alice.decrypt(from_bob[1].clone()).unwrap(), b"b2");
    assert_eq!(bob.decrypt(from_alice[1].clone()).unwrap(), b"a2");
}

#[test]
fn messages_can_have_any_length_up_to_the_limit() {
    let (alice, bob) = connect();
    assert_eq!(MAX_PLAINTEXT_LEN, 65_519);

    for len in [0, 1, 1_000, MAX_PLAINTEXT_LEN] {
        let plaintext = vec![7; len];
        let ciphertext = alice.encrypt(plaintext.clone()).unwrap();
        assert_eq!(ciphertext.len(), len + 16);
        assert!(
            bob.decrypt(ciphertext.clone()).unwrap() == plaintext,
            "{len}"
        );
    }
}

#[test]
fn messages_over_the_limit_are_rejected() {
    let (alice, bob) = connect();

    assert_eq!(
        alice.encrypt(vec![7; MAX_PLAINTEXT_LEN + 1]),
        Err(NoiseError::MessageTooLong {
            length: 65_520,
            max_length: 65_519
        })
    );
    // The session still works.
    assert_eq!(
        bob.decrypt(alice.encrypt(b"next".to_vec()).unwrap())
            .unwrap(),
        b"next"
    );
}

#[test]
fn ciphertext_hides_the_plaintext() {
    let (alice, _) = connect();
    let plaintext = b"a secret message";
    let first = alice.encrypt(plaintext.to_vec()).unwrap();
    let second = alice.encrypt(plaintext.to_vec()).unwrap();

    assert!(!first.windows(plaintext.len()).any(|part| part == plaintext));
    assert_ne!(first, second);
}

#[test]
fn changed_messages_are_rejected_without_breaking_the_session() {
    let (alice, bob) = connect();
    let ciphertext = alice.encrypt(b"hello".to_vec()).unwrap();

    for byte in 0..ciphertext.len() {
        let mut changed = ciphertext.clone();
        changed[byte] ^= 1;
        assert_rejects(&bob, &changed, &format!("byte {byte}"));
    }
    for len in (0..ciphertext.len()).chain([ciphertext.len() + 1, 65_535, 65_536]) {
        let mut changed = ciphertext.clone();
        changed.resize(len, 0);
        assert_rejects(&bob, &changed, &format!("{len} bytes"));
    }
    assert_eq!(bob.decrypt(ciphertext.clone()).unwrap(), b"hello");
}

#[test]
fn repeated_messages_are_rejected() {
    let (alice, bob) = connect();
    let first = alice.encrypt(b"first".to_vec()).unwrap();
    bob.decrypt(first.clone()).unwrap();

    assert_rejects(&bob, &first, "repeated");
    let second = alice.encrypt(b"second".to_vec()).unwrap();
    assert_eq!(bob.decrypt(second.clone()).unwrap(), b"second");
}

#[test]
fn messages_out_of_order_are_rejected() {
    let (alice, bob) = connect();
    let first = alice.encrypt(b"first".to_vec()).unwrap();
    let second = alice.encrypt(b"second".to_vec()).unwrap();

    assert_rejects(&bob, &second, "out of order");
    assert_eq!(bob.decrypt(first.clone()).unwrap(), b"first");
    assert_eq!(bob.decrypt(second.clone()).unwrap(), b"second");
}

#[test]
fn messages_from_the_wrong_sender_are_rejected() {
    let (alice, bob) = connect();
    let (stranger, _) = connect();

    let own_message = alice.encrypt(b"hello".to_vec()).unwrap();
    assert_rejects(&alice, &own_message, "sent back to its sender");
    let other_message = stranger.encrypt(b"hello".to_vec()).unwrap();
    assert_rejects(&bob, &other_message, "from another session");
}

#[test]
fn session_needs_a_complete_handshake() {
    let (a, b) = new_handshake();
    let error = |handshake: &Handshake| NoiseSession::new(handshake).unwrap_err();
    let invalid = |state| NoiseError::InvalidHandshakeState { state };

    assert_eq!(error(&a), invalid(HandshakeState::ReadyToWrite));
    assert_eq!(error(&b), invalid(HandshakeState::AwaitingMessage));
    b.read_message(b"not a message".to_vec()).unwrap_err();
    assert_eq!(error(&b), invalid(HandshakeState::Failed));
}

/// Two sessions with the same keys would encrypt different messages with the same key and number,
/// which reveals their contents.
#[test]
fn handshake_provides_only_one_session() {
    let (a, b) = complete_handshake();
    let alice = NoiseSession::new(&a).unwrap();
    let bob = NoiseSession::new(&b).unwrap();

    assert_eq!(
        NoiseSession::new(&a).unwrap_err(),
        NoiseError::SessionAlreadyCreated
    );
    assert_eq!(a.state(), HandshakeState::Complete);
    assert_eq!(a.handshake_hash(), b.handshake_hash());
    assert!(a.remote_public_key().is_ok());
    assert_eq!(
        bob.decrypt(alice.encrypt(b"hello".to_vec()).unwrap())
            .unwrap(),
        b"hello"
    );
}
