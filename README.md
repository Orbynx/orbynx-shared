# orbynx-noise

`orbynx-noise` provides the [Noise protocol](https://noiseprotocol.org) to the Orbynx apps for macOS
and Android. This document explains how to build the library and use it in the apps.

## Build the packages

Each app imports a package that a `cargo` command generates. The following table lists the
commands:

| Command | Output |
| --- | --- |
| `cargo apple` | A Swift package in `packages/apple`, for Macs with Apple silicon and Intel processors. |
| `cargo android` | A Gradle module in `packages/android`, for `arm64-v8a`, `armeabi-v7a`, and `x86_64`. |

Git ignores the generated files, so run the commands after you clone the repository and each time
that you change the Rust code. The commands always create optimized builds.

### Install the tools

Before you run the commands for the first time, do the following:

1. Install the Rust targets:

   ```bash
   rustup target add aarch64-apple-darwin x86_64-apple-darwin aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
   ```

2. For `cargo apple`, install Xcode.
3. For `cargo android`, install the NDK. In Android Studio, go to **Settings > Languages &
   Frameworks > Android SDK > SDK Tools**, and select **NDK (Side by side)**.

`cargo android` uses the newest NDK in `~/Library/Android/sdk`. To use a different one, set
`ANDROID_HOME` or `ANDROID_NDK_HOME`.

## Use the library in the Android app

The following steps assume that `orbynx-android` and `orbynx-noise` are in the same folder:

1. Add the module to the end of `settings.gradle.kts`:

   ```kotlin
   include(":orbynx-noise")
   project(":orbynx-noise").projectDir = file("../orbynx-noise/packages/android")
   ```

2. Add the dependency to `app/build.gradle.kts`:

   ```kotlin
   dependencies {
       implementation(project(":orbynx-noise"))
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
2. Click **Add Local**, and select the `orbynx-noise/packages/apple` folder.
3. Add the `OrbynxNoise` library to the app's target.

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
