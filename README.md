<p align="center">
  <img src="docs/images/banner.webp" alt="Orbynx Shared: one protocol for both apps" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-9A7842?style=flat-square" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Rust-2024-1A1C22?style=flat-square&logo=rust&logoColor=white" alt="Rust, edition 2024">
  <img src="https://img.shields.io/badge/bindings-Swift%20%7C%20Kotlin-1A1C22?style=flat-square" alt="Bindings for Swift and Kotlin">
  <img src="https://img.shields.io/badge/Noise-XK%20%7C%2025519%20%7C%20ChaChaPoly%20%7C%20BLAKE2s-C2A06E?style=flat-square" alt="Noise XK, 25519, ChaChaPoly, BLAKE2s">
</p>

<p align="center">
  <a href="https://github.com/Orbynx/orbynx-mac">Mac app</a> ·
  <a href="https://github.com/Orbynx/orbynx-android">Android app</a> ·
  <b>Shared protocol</b>
</p>

# orbynx-shared

Orbynx links an Android phone with a Mac over the local network, without a cloud. For example, it sends
files between them in both directions, like AirDrop. This repository holds the code that both apps share:

- `orbynx-noise`, a Rust library that provides the [Noise protocol](https://noiseprotocol.org). The
  repository had the same name until December 2026.
- The messages that the devices exchange, as [Protocol Buffers](https://protobuf.dev) files in
  `proto`.

This document explains how to build both and use them in the apps. The following documents have more:

| Document | What's in it |
| --- | --- |
| [Protocol](docs/protocol.md) | How the devices find each other, link, and talk. |
| [Contributing](CONTRIBUTING.md) | How to test and propose a change. |
| [Security policy](SECURITY.md) | What the library does and doesn't do, and how to report a problem. |
| [AGENTS.md](AGENTS.md) | The structure and the conventions of this repository. |

The following diagram shows what the apps get from here:

```mermaid
flowchart LR
    rust["src<br/>Rust library"] -- "cargo apple" --> swift["packages/apple<br/>Swift package"]
    rust -- "cargo android" --> kotlin["packages/android<br/>Gradle module"]
    proto["proto<br/>messages"] -- "cargo proto" --> swift
    proto -- "cargo proto" --> messages["packages/android-protocol<br/>Gradle module"]
    swift --> mac["orbynx-mac"]
    kotlin --> android["orbynx-android"]
    messages --> android
```

## Set up a new computer

To build both apps on a computer that has none of the repositories, do the following:

1. Clone `orbynx-shared`, `orbynx-mac`, and `orbynx-android` into the same folder. The apps find the
   packages by their relative path, such as `../orbynx-shared/packages/apple`.
2. [Install the tools](#install-the-tools).
3. In `orbynx-shared`, generate the packages:

   ```bash
   cargo apple
   cargo android
   cargo proto
   ```

4. Open `orbynx-mac` in Xcode and `orbynx-android` in Android Studio, or run
   `scripts/install.sh` in `orbynx-mac` to build and install both apps.

If an app can't find `OrbynxNoise`, `OrbynxProtocol`, `uniffi.orbynx_noise`, or `com.orbynx.protocol`,
the packages are missing or out of date. Run the commands of step 3 again, and then sync the project.

## Build the packages

Each app imports packages that `cargo` commands generate. The following table lists the
commands:

| Command | Output |
| --- | --- |
| `cargo apple` | A Swift package in `packages/apple`, for Macs with Apple silicon and Intel processors. |
| `cargo android` | A Gradle module in `packages/android`, for `arm64-v8a`, `armeabi-v7a`, and `x86_64`. |
| `cargo proto` | The message types for both apps: `OrbynxProtocol` in the Swift package, and a Gradle module in `packages/android-protocol`. |

The macOS app needs `cargo apple` and `cargo proto`. The Android app needs `cargo android` and
`cargo proto`.

Git ignores the generated files, so run the commands after you clone the repository and each time
that you change the Rust code or the `.proto` files. `cargo apple` and `cargo android` always create
optimized builds.

### Install the tools

Before you run the commands for the first time, do the following:

1. Install the Rust targets:

   ```bash
   rustup target add aarch64-apple-darwin x86_64-apple-darwin aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
   ```

2. For `cargo apple`, install Xcode.
3. For `cargo android`, install the NDK. In Android Studio, go to **Settings > Languages &
   Frameworks > Android SDK > SDK Tools**, and select **NDK (Side by side)**.
4. For `cargo proto`, install the Protobuf compiler and its Swift generator with Homebrew:

   ```bash
   brew install protobuf swift-protobuf
   ```

`cargo android` uses the newest NDK in `~/Library/Android/sdk`. To use a different one, set
`ANDROID_HOME` or `ANDROID_NDK_HOME`.

`cargo proto` accepts only the versions of the Protobuf tools that match the libraries in the apps.
If Homebrew installs newer ones, update the versions in `xtask/src/main.rs`,
`packages/apple/Package.swift`, and `packages/android-protocol/build.gradle.kts` together.

### Test the messages

`cargo proto` also encodes the messages in `vectors/messages.txt` with `protoc`, and writes them to
`vectors/messages.hex`. The tests of both apps have a copy of that file, so each app proves that it
reads and writes the same bytes. When you add or change a message, do the following:

1. Change the `.proto` file, and describe the limits in a comment. For a new message, add a field to
   `PeerMessage` with the next free number.
2. Add the message to `vectors/messages.txt`, and run `cargo proto`.
3. Copy `vectors/messages.hex` into `PeerMessageVectors.swift` in `orbynx-mac` and
   `PeerMessageVectors.kt` in `orbynx-android`.
4. Build the message in `PeerMessageTests` and `PeerMessageTest`. They fail if a vector has no
   message.
5. Write the checks for the limits in both apps. Protobuf checks types, not values.
6. Install both apps, the phone first. A device that doesn't know a message ends the session.

## Use the library in the Android app

The following steps assume that `orbynx-android` and `orbynx-shared` are in the same folder:

1. Add the modules to the end of `settings.gradle.kts`:

   ```kotlin
   include(":orbynx-noise")
   project(":orbynx-noise").projectDir = file("../orbynx-shared/packages/android")
   include(":orbynx-protocol")
   project(":orbynx-protocol").projectDir = file("../orbynx-shared/packages/android-protocol")
   ```

2. Add the dependencies to `app/build.gradle.kts`:

   ```kotlin
   dependencies {
       implementation(project(":orbynx-noise"))
       implementation(project(":orbynx-protocol"))
   }
   ```

3. In the `defaultConfig` block of the same file, limit the app to the processors that the library
   supports. Otherwise, the app can install on a device where the library can't load:

   ```kotlin
   ndk {
       abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
   }
   ```

4. Sync the project in Android Studio.

The following example connects as the initiator. The `send` and `receive` functions stand for your
own transport:

```kotlin
import uniffi.orbynx_noise.*

val config = defaultNoiseConfig()
val identity = DeviceIdentity.generate(config)
val handshake = Handshake.initiator(identity, macPublicKey, config)

send(handshake.writeMessage())
handshake.readMessage(receive())
send(handshake.writeMessage())

// Show this code on both devices, and continue only if the codes match.
val code = handshake.verificationCode()

val session = NoiseSession(handshake)
send(session.encrypt("hello".toByteArray()))
val reply = session.decrypt(receive())
```

Keep the following in mind when you write Kotlin code:

- Errors are subclasses of `NoiseException`, such as `NoiseException.DecryptionFailed`.
- `DeviceIdentity`, `Handshake`, and `NoiseSession` hold native memory. Call `close()` when you
  finish with them, or use `use { }`.
- The native library doesn't load in local unit tests, which run on your computer. Test code that
  calls the library on a device or an emulator.

## Use the library in the macOS app

To add the Swift package to the app, do the following:

1. In Xcode, open the app's project and go to **File > Add Package Dependencies**.
2. Click **Add Local**, and select the `orbynx-shared/packages/apple` folder.
3. Add the `OrbynxNoise` and `OrbynxProtocol` libraries to the app's target.

The following example connects as the responder:

```swift
import OrbynxNoise

let config = defaultNoiseConfig()
let identity = try DeviceIdentity.generate(config: config)
let handshake = try Handshake.responder(identity: identity, config: config)

try handshake.readMessage(message: receive())
send(try handshake.writeMessage())
try handshake.readMessage(message: receive())

// Show this code on both devices, and continue only if the codes match.
let code = try handshake.verificationCode()

let session = try NoiseSession(handshake: handshake)
let request = try session.decrypt(ciphertext: receive())
send(try session.encrypt(plaintext: Data("hello".utf8)))
```

Errors are cases of `NoiseError`, such as `NoiseError.DecryptionFailed`.

## Keep the device's identity

The examples generate an identity to stay short. In an app, generate it only once and restore it
each time that the app starts. Otherwise, other devices no longer recognize the device.

Save the 32 bytes of the private key in the Keychain on macOS, or in storage that the Android
Keystore protects. The following examples restore the identity from those bytes:

```kotlin
val identity = DeviceIdentity.fromPrivateKey(savedPrivateKey, defaultNoiseConfig())
```

```swift
let identity = try DeviceIdentity.fromPrivateKey(privateKey: savedPrivateKey, config: defaultNoiseConfig())
```

A key pair from another X25519 library works too, such as Apple's CryptoKit, if you pass the raw
32-byte private key. If the key isn't usable, the constructor returns an `InvalidPrivateKey` error.
Don't replace the saved key without telling the user, because that changes the device's identity.

## Avoid name conflicts

Both apps already have their own type named `DeviceIdentity`. In files that use both types, do the
following:

- In Kotlin, rename the import: `import uniffi.orbynx_noise.DeviceIdentity as NoiseIdentity`.
- In Swift, write the module name: `OrbynxNoise.DeviceIdentity`.

## License

`orbynx-shared` is available under the [MIT License](LICENSE). The libraries that it uses have their own
licenses: `uniffi` is under the Mozilla Public License 2.0, and the other direct dependencies of the
library are under MIT or Apache 2.0.
