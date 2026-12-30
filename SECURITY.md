# Security policy

This repository has the encryption and the messages of both Orbynx apps. This document explains how to
report a problem, and what the library does and leaves to the apps.

## Report a problem

Please don't open a public issue. Use
[a private report](https://github.com/Orbynx/orbynx-shared/security/advisories/new) instead, and include
the following:

- What an attacker can do, and what they need for it.
- The steps to reproduce it, or a test that shows it.
- Which of the apps it affects, if you know.

Don't include real keys or messages. Only the current state of `main` gets fixes.

## What the library does

- It runs the handshake `Noise_XK_25519_ChaChaPoly_BLAKE2s` with
  [`snow`](https://github.com/mcginty/snow). It has no cryptographic primitives of its own.
- It derives a six-digit code from the whole handshake, which people compare on both devices. The initiator
  commits to its key before it sees the responder's, so nobody in between can search for a key that gives the
  same code.
- It refuses changed, repeated, and reordered messages.
- It wipes private keys from memory after use, as far as its dependencies allow it, and never prints them.

## What the apps must do

- Keep the private key in secure storage, and restore it at each start.
- Check that the other device's public key is one that the user approved. A finished handshake proves which
  key a device has, not that it's trusted.
- Refuse public keys of low order. The library doesn't do that.
- Check the values in every message. Protocol Buffers check only the types.
- Close the connection after any error.

No one has audited this library.
