use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use orbynx_noise::{DEFAULT_PROTOCOL_NAME, DeviceIdentity, NoiseConfig, NoiseError};

fn generate() -> DeviceIdentity {
    DeviceIdentity::generate(NoiseConfig::default()).unwrap()
}

fn generate_with(protocol_name: &str) -> Result<DeviceIdentity, NoiseError> {
    DeviceIdentity::generate(NoiseConfig {
        protocol_name: protocol_name.to_owned(),
    })
}

fn restore(private_key: Vec<u8>) -> Result<DeviceIdentity, NoiseError> {
    DeviceIdentity::from_private_key(private_key, NoiseConfig::default())
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn generates_32_byte_nonzero_keys() {
    let identity = generate();

    assert_eq!(identity.private_key().len(), 32);
    assert_eq!(identity.public_key().len(), 32);
    assert_ne!(identity.private_key(), [0; 32]);
    assert_ne!(identity.public_key(), [0; 32]);
    assert_ne!(identity.private_key(), identity.public_key());
}

#[test]
fn getters_return_the_same_keys_every_time() {
    let identity = generate();

    assert_eq!(identity.private_key(), identity.private_key());
    assert_eq!(identity.public_key(), identity.public_key());
}

#[test]
fn each_identity_is_unique() {
    let (a, b) = (generate(), generate());

    assert_ne!(a.private_key(), b.private_key());
    assert_ne!(a.public_key(), b.public_key());
}

/// Uses Bob's X25519 key pair from RFC 7748, section 6.1.
#[test]
fn restores_the_public_key_of_a_saved_private_key() {
    let private_key = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let public_key = unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

    let identity = restore(private_key.clone()).unwrap();

    assert_eq!(identity.private_key(), private_key);
    assert_eq!(identity.public_key(), public_key);
}

#[test]
fn a_restored_identity_equals_the_generated_one() {
    let original = generate();

    let restored = restore(original.private_key()).unwrap();

    assert_eq!(restored.private_key(), original.private_key());
    assert_eq!(restored.public_key(), original.public_key());
}

#[test]
fn unusable_private_keys_are_rejected() {
    for key in [vec![], vec![1; 31], vec![1; 33], vec![0; 32]] {
        let result = restore(key.clone());
        assert!(
            matches!(result, Err(NoiseError::InvalidPrivateKey { .. })),
            "{key:?}: {result:?}"
        );
    }
}

#[test]
fn restoring_checks_the_protocol_name() {
    let restore_with = |protocol_name: &str| {
        let config = NoiseConfig {
            protocol_name: protocol_name.to_owned(),
        };
        DeviceIdentity::from_private_key(vec![1; 32], config).unwrap_err()
    };

    assert!(matches!(
        restore_with("not-noise"),
        NoiseError::InvalidProtocolName { .. }
    ));
    assert!(matches!(
        restore_with("Noise_XK_448_ChaChaPoly_BLAKE2s"),
        NoiseError::InvalidPrivateKey { .. }
    ));
}

/// Runs a real XK handshake, which only completes if each public key belongs to its private key.
#[test]
fn generated_keys_authenticate_a_handshake() {
    let (alice, bob) = (generate(), generate());
    let (alice_private, bob_private) = (alice.private_key(), bob.private_key());
    let bob_public = bob.public_key();
    let builder = || snow::Builder::new(DEFAULT_PROTOCOL_NAME.parse().unwrap());
    let mut initiator = builder()
        .local_private_key(&alice_private)
        .unwrap()
        .remote_public_key(&bob_public)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut responder = builder()
        .local_private_key(&bob_private)
        .unwrap()
        .build_responder()
        .unwrap();

    let (mut message, mut payload) = ([0; 1024], [0; 1024]);
    let len = initiator.write_message(&[], &mut message).unwrap();
    responder
        .read_message(&message[..len], &mut payload)
        .unwrap();
    let len = responder.write_message(&[], &mut message).unwrap();
    initiator
        .read_message(&message[..len], &mut payload)
        .unwrap();
    let len = initiator.write_message(&[], &mut message).unwrap();
    responder
        .read_message(&message[..len], &mut payload)
        .unwrap();

    assert!(initiator.is_handshake_finished() && responder.is_handshake_finished());
    assert_eq!(responder.get_remote_static().unwrap(), alice.public_key());
}

#[test]
fn malformed_protocol_names_are_rejected() {
    for name in ["", "not-noise", "Noise_XK_25519_ChaChaPoly_BLAH256"] {
        match generate_with(name) {
            Err(NoiseError::InvalidProtocolName { protocol_name, .. }) => {
                assert_eq!(protocol_name, name);
            }
            other => panic!("expected InvalidProtocolName for {name:?}, got {other:?}"),
        }
    }
}

/// Curve448 is a valid Noise name, but `snow` has no implementation of it.
#[test]
fn unsupported_curve_is_reported() {
    let error = generate_with("Noise_XK_448_ChaChaPoly_BLAKE2s").unwrap_err();

    assert!(matches!(error, NoiseError::KeyGeneration { .. }));
}

#[test]
fn debug_output_hides_the_private_key() {
    let identity = generate();
    let output = format!("{identity:?}");

    assert!(output.contains("[REDACTED]"));
    assert!(!output.contains(&format!("{:?}", identity.private_key())));
}

/// Looks at 32-byte heap blocks at the moment they are freed, while a thread has a `SECRET` set.
struct FreedMemoryWatcher;

thread_local! {
    static SECRET: Cell<Option<[u8; 32]>> = const { Cell::new(None) };
    static FREED_WIPED: Cell<usize> = const { Cell::new(0) };
    static FREED_WITH_SECRET: Cell<usize> = const { Cell::new(0) };
}

#[global_allocator]
static ALLOCATOR: FreedMemoryWatcher = FreedMemoryWatcher;

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for FreedMemoryWatcher {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 32
            && let Ok(Some(secret)) = SECRET.try_with(Cell::get)
        {
            // SAFETY: the block is 32 bytes and still allocated, and the only blocks freed while
            // `SECRET` is set are fully initialized keys.
            let bytes = unsafe { ptr.cast::<[u8; 32]>().read() };
            if bytes == secret {
                FREED_WITH_SECRET.set(FREED_WITH_SECRET.get() + 1);
            } else if bytes == [0; 32] {
                FREED_WIPED.set(FREED_WIPED.get() + 1);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[test]
fn dropping_an_identity_wipes_the_private_key() {
    let identity = generate();
    let unprotected_copy = identity.private_key();

    SECRET.set(Some(unprotected_copy.as_slice().try_into().unwrap()));
    drop(identity);
    let (wiped, leaked) = (FREED_WIPED.get(), FREED_WITH_SECRET.get());
    // Control: a plain Vec is not wiped, so the watcher must notice this one.
    drop(unprotected_copy);
    let leaked_by_control = FREED_WITH_SECRET.get() - leaked;
    SECRET.set(None);

    assert_eq!((wiped, leaked), (1, 0));
    assert_eq!(leaked_by_control, 1);
}
