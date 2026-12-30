# Contribute to orbynx-shared

Thanks for your interest in Orbynx. Both apps depend on this repository, so a change here can stop a
phone and a Mac from understanding each other. This guide explains how to make one safely.

## Set up

[Install the tools](README.md#install-the-tools), and keep `orbynx-shared`, `orbynx-mac`, and
`orbynx-android` in the same folder. The tests of the library need only Rust.

## Check your change

Run the following commands before you propose a change:

```bash
cargo fmt --all --check
cargo test
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --lib
```

If you changed the public API, the dependencies, or the packages, also run `cargo apple` and
`cargo android`, and build both apps.

## Follow the conventions

[AGENTS.md](AGENTS.md) describes the conventions for code, tests, sensitive data, and documentation. These
matter most:

- Never write your own cryptographic primitive or handshake.
- Don't change the protocol name, the payloads of the handshake, or the labels in `src/verification.rs`.
  Devices with different versions could no longer connect.
- Never reuse the number of a field in a `.proto` file, and never change its type.
- Don't edit or commit generated files.

## Change a message

Follow [Test the messages](README.md#test-the-messages), and describe new rules in the `AGENTS.md` of
[`orbynx-mac`](https://github.com/Orbynx/orbynx-mac/blob/main/AGENTS.md) and
[`orbynx-android`](https://github.com/Orbynx/orbynx-android/blob/main/AGENTS.md). Open a pull request in
each repository, and link them to each other.

## Propose it

1. Create a branch.
2. Open a pull request that says what changed, why, and how you tested it. Say whether older versions of
   the apps still work with it.

Report security problems as [the security policy](SECURITY.md) describes, not in a public issue.

By contributing, you agree that your work is available under the [MIT License](LICENSE).
