use blake2::{Blake2s256, Digest};
use orbynx_noise::{
    DEFAULT_PROTOCOL_NAME, DeviceIdentity, Handshake, HandshakeState, NoiseConfig, NoiseError,
    NoiseSession,
};

/// The two devices in a handshake, with new identities.
struct Devices {
    alice: DeviceIdentity,
    bob: DeviceIdentity,
}

impl Devices {
    fn new() -> Self {
        Self {
            alice: identity(),
            bob: identity(),
        }
    }

    /// Creates both sides of a handshake from Alice, the initiator, to Bob, the responder.
    fn handshake(&self) -> (Handshake, Handshake) {
        let config = NoiseConfig::default();
        (
            Handshake::initiator(&self.alice, self.bob.public_key(), config.clone()).unwrap(),
            Handshake::responder(&self.bob, config).unwrap(),
        )
    }

    /// Advances a new handshake until message `index` (0 to 2) is ready to deliver. Returns that
    /// message and the device that must read it.
    fn pending_message(&self, index: usize) -> (Vec<u8>, Handshake) {
        let (initiator, responder) = self.handshake();
        let (mut writer, mut reader) = (initiator, responder);
        for _ in 0..index {
            deliver(&writer, &reader);
            std::mem::swap(&mut writer, &mut reader);
        }
        (writer.write_message().unwrap(), reader)
    }
}

fn identity() -> DeviceIdentity {
    DeviceIdentity::generate(NoiseConfig::default()).unwrap()
}

fn config(protocol_name: &str) -> NoiseConfig {
    NoiseConfig {
        protocol_name: protocol_name.to_owned(),
    }
}

fn deliver(from: &Handshake, to: &Handshake) {
    to.read_message(from.write_message().unwrap()).unwrap();
}

fn complete(initiator: &Handshake, responder: &Handshake) {
    deliver(initiator, responder);
    deliver(responder, initiator);
    deliver(initiator, responder);
}

fn invalid_state<T>(state: HandshakeState) -> Result<T, NoiseError> {
    Err(NoiseError::InvalidHandshakeState { state })
}

/// Checks that `reader` rejects `message` and then refuses to continue.
fn assert_rejects(reader: &Handshake, message: &[u8], case: &str) {
    let result = reader.read_message(message.to_vec());
    assert!(
        matches!(result, Err(NoiseError::HandshakeFailed { .. })),
        "{case}: {result:?}"
    );
    assert_eq!(reader.state(), HandshakeState::Failed, "{case}");
}

/// Simulates two devices that connect again after both apps restarted.
#[test]
fn restored_identities_complete_a_handshake() {
    let saved = Devices::new();
    let restore = |identity: &DeviceIdentity| {
        DeviceIdentity::from_private_key(identity.private_key(), NoiseConfig::default()).unwrap()
    };
    let restarted = Devices {
        alice: restore(&saved.alice),
        bob: restore(&saved.bob),
    };

    let (initiator, responder) = restarted.handshake();
    complete(&initiator, &responder);

    assert_eq!(
        initiator.remote_public_key().unwrap(),
        saved.bob.public_key()
    );
    assert_eq!(
        responder.remote_public_key().unwrap(),
        saved.alice.public_key()
    );
}

#[test]
fn handshake_moves_through_every_state() {
    use HandshakeState::{AwaitingMessage, Complete, ReadyToWrite};
    let (initiator, responder) = Devices::new().handshake();
    let states = || (initiator.state(), responder.state());
    assert_eq!(states(), (ReadyToWrite, AwaitingMessage));

    let message = initiator.write_message().unwrap();
    assert_eq!(message.len(), 80);
    assert_eq!(states(), (AwaitingMessage, AwaitingMessage));
    responder.read_message(message.clone()).unwrap();
    assert_eq!(states(), (AwaitingMessage, ReadyToWrite));

    let message = responder.write_message().unwrap();
    assert_eq!(message.len(), 48);
    assert_eq!(states(), (AwaitingMessage, AwaitingMessage));
    initiator.read_message(message.clone()).unwrap();
    assert_eq!(states(), (ReadyToWrite, AwaitingMessage));

    let message = initiator.write_message().unwrap();
    assert_eq!(message.len(), 96);
    assert_eq!(states(), (Complete, AwaitingMessage));
    responder.read_message(message.clone()).unwrap();
    assert_eq!(states(), (Complete, Complete));
}

#[test]
fn complete_handshake_authenticates_both_devices() {
    let devices = Devices::new();
    let (initiator, responder) = devices.handshake();
    complete(&initiator, &responder);

    assert_eq!(
        initiator.remote_public_key().unwrap(),
        devices.bob.public_key()
    );
    assert_eq!(
        responder.remote_public_key().unwrap(),
        devices.alice.public_key()
    );
    assert_eq!(initiator.handshake_hash().unwrap().len(), 32);
    assert_eq!(initiator.handshake_hash(), responder.handshake_hash());
}

#[test]
fn handshakes_between_the_same_devices_are_unique() {
    let devices = Devices::new();
    let (first, second) = (devices.handshake(), devices.handshake());
    complete(&first.0, &first.1);
    complete(&second.0, &second.1);

    assert_ne!(first.0.handshake_hash(), second.0.handshake_hash());
}

#[test]
fn results_are_unavailable_until_the_handshake_is_complete() {
    let devices = Devices::new();
    for index in 0..3 {
        let (message, reader) = devices.pending_message(index);
        let state = HandshakeState::AwaitingMessage;
        assert_eq!(reader.remote_public_key(), invalid_state(state));
        assert_eq!(reader.handshake_hash(), invalid_state(state));
        reader.read_message(message.clone()).unwrap();
    }
}

#[test]
fn calls_out_of_turn_do_not_break_the_handshake() {
    use HandshakeState::{AwaitingMessage, Complete, ReadyToWrite};
    let (initiator, responder) = Devices::new().handshake();

    assert_eq!(
        initiator.read_message(vec![0; 48]),
        invalid_state(ReadyToWrite)
    );
    assert_eq!(responder.write_message(), invalid_state(AwaitingMessage));
    complete(&initiator, &responder);

    for side in [&initiator, &responder] {
        assert_eq!(side.write_message(), invalid_state(Complete));
        assert_eq!(side.read_message(vec![0; 48]), invalid_state(Complete));
        assert_eq!(side.state(), Complete);
    }
}

#[test]
fn failed_handshake_cannot_continue() {
    let devices = Devices::new();
    let (message, reader) = devices.pending_message(0);
    assert_rejects(&reader, &[0; 80], "invalid message");

    let failed = HandshakeState::Failed;
    assert_eq!(reader.read_message(message.clone()), invalid_state(failed));
    assert_eq!(reader.write_message(), invalid_state(failed));
    assert_eq!(reader.remote_public_key(), invalid_state(failed));
    assert_eq!(reader.handshake_hash(), invalid_state(failed));
}

#[test]
fn responder_without_the_expected_key_is_rejected() {
    let devices = Devices::new();
    let (initiator, _) = devices.handshake();
    let impostor = Handshake::responder(&identity(), NoiseConfig::default()).unwrap();

    let message = initiator.write_message().unwrap();
    assert_rejects(&impostor, &message, "impostor");
}

#[test]
fn changed_messages_are_rejected() {
    let devices = Devices::new();
    for index in 0..3 {
        let len = devices.pending_message(index).0.len();
        for byte in 0..len {
            let (mut message, reader) = devices.pending_message(index);
            message[byte] ^= 0x80;
            assert_rejects(&reader, &message, &format!("message {index}, byte {byte}"));
        }
    }
}

#[test]
fn messages_with_the_wrong_length_are_rejected() {
    let devices = Devices::new();
    for index in 0..3 {
        let len = devices.pending_message(index).0.len();
        for wrong_len in (0..len).chain([len + 1, 65_535, 65_536]) {
            let (mut message, reader) = devices.pending_message(index);
            message.resize(wrong_len, 0);
            let case = format!("message {index}, {wrong_len} bytes");
            assert_rejects(&reader, &message, &case);
        }
    }
}

#[test]
fn messages_from_another_handshake_are_rejected() {
    let devices = Devices::new();
    // Any initiator can start a handshake, so replaying message 0 only fails at message 2.
    for index in 1..3 {
        let (message, _) = devices.pending_message(index);
        let (_, reader) = devices.pending_message(index);
        assert_rejects(&reader, &message, &format!("message {index}"));
    }
}

#[test]
fn devices_with_different_protocols_cannot_connect() {
    let devices = Devices::new();
    let (initiator, _) = devices.handshake();
    let responder =
        Handshake::responder(&devices.bob, config("Noise_XK_25519_ChaChaPoly_SHA256")).unwrap();

    let message = initiator.write_message().unwrap();
    assert_rejects(&responder, &message, "different protocol");
}

/// Uses `snow` directly as the initiator, to check that the handshake and the session follow the
/// Noise standard. The first and third payloads carry the key commitment and its nonce.
#[test]
fn responder_works_with_a_standard_noise_initiator() {
    let devices = Devices::new();
    let (_, responder) = devices.handshake();
    let mut initiator = snow::Builder::new(DEFAULT_PROTOCOL_NAME.parse().unwrap())
        .local_private_key(&devices.alice.private_key())
        .unwrap()
        .remote_public_key(&devices.bob.public_key())
        .unwrap()
        .build_initiator()
        .unwrap();
    let nonce = [7; 32];
    let commitment = Blake2s256::new()
        .chain_update(b"orbynx-noise key commitment v1")
        .chain_update(devices.alice.public_key())
        .chain_update(nonce)
        .finalize();
    let (mut message, mut payload) = ([0; 1024], [0; 1024]);

    let len = initiator.write_message(&commitment, &mut message).unwrap();
    responder.read_message(message[..len].to_vec()).unwrap();
    let reply = responder.write_message().unwrap();
    initiator.read_message(&reply, &mut payload).unwrap();
    let len = initiator.write_message(&nonce, &mut message).unwrap();
    responder.read_message(message[..len].to_vec()).unwrap();
    assert_eq!(
        responder.handshake_hash().unwrap(),
        initiator.get_handshake_hash()
    );

    let mut transport = initiator.into_transport_mode().unwrap();
    let session = NoiseSession::new(&responder).unwrap();
    let len = transport.write_message(b"ping", &mut message).unwrap();
    assert_eq!(session.decrypt(message[..len].to_vec()).unwrap(), b"ping");
    let reply = session.encrypt(b"pong".to_vec()).unwrap();
    let len = transport.read_message(&reply, &mut payload).unwrap();
    assert_eq!(&payload[..len], b"pong");
}

#[test]
fn unusable_remote_public_keys_are_rejected() {
    let alice = identity();
    for key in [vec![], vec![1; 31], vec![1; 33], vec![0; 32]] {
        let result = Handshake::initiator(&alice, key.clone(), NoiseConfig::default());
        assert!(
            matches!(result, Err(NoiseError::InvalidPublicKey { .. })),
            "{key:?}: {result:?}"
        );
    }
}

#[test]
fn other_protocols_are_rejected() {
    let devices = Devices::new();
    let bob_public = devices.bob.public_key();
    let both_sides = |name: &str| {
        [
            Handshake::initiator(&devices.alice, bob_public.clone(), config(name)),
            Handshake::responder(&devices.bob, config(name)),
        ]
    };

    for name in [
        "not-noise",
        "Noise_XX_25519_ChaChaPoly_BLAKE2s",
        "Noise_XKpsk3_25519_ChaChaPoly_BLAKE2s",
    ] {
        for result in both_sides(name) {
            assert!(
                matches!(result, Err(NoiseError::InvalidProtocolName { .. })),
                "{name}: {result:?}"
            );
        }
    }
    for result in both_sides("Noise_XK_448_ChaChaPoly_BLAKE2s") {
        assert!(
            matches!(result, Err(NoiseError::HandshakeSetup { .. })),
            "{result:?}"
        );
    }
}
