# orbynx-shared

This document describes how to work in this repository. It applies to coding agents and human
contributors.

The repository holds the code that the Orbynx apps for macOS and Android share. The messages that the
devices exchange are in `proto`. `orbynx-noise` is a Rust library that provides the
[Noise protocol](https://noiseprotocol.org) to both apps. The library uses the following crates:

- `snow` implements the Noise protocol.
- `uniffi` generates the Kotlin and Swift bindings.
- `zeroize` wipes sensitive data from memory.
- `thiserror` derives the error types.
- `blake2` hashes the verification code and its key commitment.
- `getrandom` generates random numbers.

## Repository structure

| File | Purpose |
| --- | --- |
| `src/lib.rs` | Declares modules and re-exports the public API. |
| `src/config.rs` | Defines `NoiseConfig` and the default protocol name. |
| `src/error.rs` | Defines `NoiseError`, which the whole library shares. |
| `src/identity.rs` | Generates, restores, and holds the static key pair in `DeviceIdentity`. |
| `src/handshake.rs` | Performs the Noise XK handshake as the initiator or the responder. |
| `src/verification.rs` | Derives the six-digit verification code and protects it from forgery. |
| `src/session.rs` | Encrypts and decrypts messages in `NoiseSession` after the handshake. |
| `src/ffi.rs` | Defines the public UniFFI interface: the exported objects and functions. |
| `src/bin/uniffi-bindgen.rs` | Runs the UniFFI binding generator. The library doesn't ship it. |
| `proto/orbynx/v1` | Defines the messages as Protocol Buffers, with their rules. |
| `vectors` | Has an example of every message, and its bytes for the tests of both apps. |
| `xtask/src/main.rs` | Implements the `cargo apple`, `cargo android`, and `cargo proto` commands. |
| `.cargo/config.toml` | Defines the aliases for those commands. |
| `packages/apple` | The Swift package that the macOS app imports, with the libraries `OrbynxNoise` and `OrbynxProtocol`. |
| `packages/android` | The Gradle module of `orbynx-noise` that the Android app imports. |
| `packages/android-protocol` | The Gradle module of the messages that the Android app imports. |
| `README.md` | Explains how to build the packages and use them in the apps. |
| `docs/protocol.md` | Describes how the devices find each other, link, and talk. |
| `docs/images` | Has the banner of `README.md`. |
| `CONTRIBUTING.md` | Explains how to test and propose a change. |
| `SECURITY.md` | Explains what the library protects, and how to report a problem. |
| `LICENSE` | Has the MIT License, which applies to the whole repository. |
| `tests/identity_tests.rs` | Tests the identity module. |
| `tests/handshake_tests.rs` | Tests the handshake module. |
| `tests/verification_tests.rs` | Tests the verification module. |
| `tests/transport_tests.rs` | Tests the session module. |

Follow these rules to keep the public interface in one place:

- Define every exported object and function in `src/ffi.rs`. Each object wraps a `pub(crate)` type
  from another module and has the full documentation. If the wrapped type changes after you create
  it, the object also holds the lock that makes it safe to share between threads.
- Take byte arguments as `Vec<u8>` in exported functions. UniFFI turns `&[u8]` into a Kotlin
  `ByteBuffer` that must be direct, which is easy to get wrong.
- Keep the protocol logic in the other modules. Don't use locks or `#[uniffi::export]` in those
  modules.
- Define records, enums, and errors, such as `NoiseConfig`, in the module that owns them, and derive
  the UniFFI trait there.

## Check your changes

Before you finish a task, run the following commands and fix any problem that they report:

```bash
cargo fmt --all --check
cargo test
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --lib
```

If you change the public API, the dependencies, or the packages, also check that both packages build:

```bash
cargo apple
cargo android
```

If you change a `.proto` file, follow the steps under "Test the messages" in `README.md`, and run the
tests of both apps.

These commands generate files in `packages`, and Git ignores them. Don't edit or commit those files.
`README.md` lists the tools that the commands need.

## Tests

- Put tests in `tests/<module>_tests.rs`. Don't add `#[cfg(test)]` modules to files in `src/`.
- Test through the public API. Don't make an item public only to test it.

## Handle sensitive data

- Hold private keys and other secrets in `zeroize::Zeroizing`, or in a type that implements
  `ZeroizeOnDrop`.
- Move secrets instead of copying them. If a dependency or UniFFI makes a copy that you can't wipe,
  say so in the doc comment.
- Don't derive `Debug` on a type that holds a secret. Implement `Debug` by hand and redact the
  secret.
- Don't include secrets in error messages or logs.

## Keep devices compatible

Devices with different versions of the library must be able to connect. Don't change the following
items unless a task asks for it:

- The default protocol name.
- The handshake payloads and the labels in `src/verification.rs`. The key commitment stops an
  attacker from choosing a key that produces a matching code, so don't remove it.

Follow these rules when you change a `.proto` file:

- Never change the number or the type of a field, and never reuse a number. Add the number and the
  name of a removed field to a `reserved` statement.
- Start each enum with an `_UNSPECIFIED` value of 0.
- Don't start the name of a field with `clear` or `has`. Swift generates members with such names for
  other purposes, so it calls the field `clearNotifications_p`, for example.
- Mark a field `optional` only if the receiver must know whether it's missing.
- Don't use a hash of an encoded message to compare messages. Protobuf doesn't promise the same bytes
  after an update.

The name `orbynx-noise` in the labels of `src/verification.rs` is part of the protocol, too. It stays,
although the repository has a new name.

## Return errors

- Return `NoiseError` from every fallible public function. Don't expose `snow` error types.
- Don't call `unwrap`, `expect`, or `panic!` in library code. Tests can use them.

## Write documentation

Follow the [Google developer documentation style guide](https://developers.google.com/style) for
doc comments, code comments, and Markdown files. In particular, do the following:

- Use active voice and present tense.
- Address the reader as "you".
- Use common contractions, such as "don't" and "isn't".
- Use serial commas.
- Use sentence case for headings.
- Put code, filenames, and commands in code font.
- Introduce lists, tables, and code blocks with a complete sentence.
- Use numbered lists for sequences and bulleted lists for everything else.

For Rust doc comments, also do the following:

- Document every public item, including struct fields and enum variants.
- Start with a one-sentence summary. For functions, start with a present-tense verb, such as
  "Returns" or "Generates".
- Add an `# Errors` section to every function that returns `Result`, and list each error variant
  with the condition that causes it.
- Keep in mind that UniFFI copies these comments into the Kotlin and Swift bindings, so write them
  for app developers too.

If you change the repository structure, the commands, or a convention, update this file in the same
change.
