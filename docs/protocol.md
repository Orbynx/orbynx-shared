# The Orbynx protocol

This document describes how a phone and a Mac find each other, link, and talk. It's an overview. The exact
rules, with their limits and test vectors, are in the following places:

- The [`.proto` files](../proto/orbynx/v1) define every message.
- [`AGENTS.md` of the Android app](https://github.com/Orbynx/orbynx-android/blob/main/AGENTS.md), section 4,
  defines the QR code, the frames, and the identity.
- [`AGENTS.md` of the Mac app](https://github.com/Orbynx/orbynx-mac/blob/main/AGENTS.md), under
  "Communication", defines how each message is used.

## Layers

| Layer | What it does |
| --- | --- |
| Discovery | The phone announces itself with Bonjour, and the Mac finds it. |
| TCP | Carries frames between the devices, on the local network only. |
| Noise | Encrypts the frames, and proves who is on the other side. |
| Protocol Buffers | Give each decrypted frame its meaning, as one `PeerMessage`. |

## Identity

Each installation of an app has one long-term X25519 key pair. The devices exchange the public key as its
32 raw bytes. Its fingerprint is the SHA-256 hash of those bytes, in lowercase hexadecimal.

An address or a name says nothing about who a device is. Only the key does.

## Frames

Each frame has a length and a payload:

```
frame = length (2 bytes, unsigned, big-endian) || payload (length bytes)
1 <= length <= 65535
```

For example, the payload `hello` becomes `00 05 68 65 6c 6c 6f`. A length of zero is an error and ends the
connection. Each Noise message is exactly one frame.

## Link two devices

The Mac shows a QR code with everything that the phone needs to reach it:

```
orbynx://pair?v=2&sid=<uuid>&host=<host>&port=<port>&pk=<key>&exp=<unix>
```

| Field | Meaning |
| --- | --- |
| `v` | The version of the format, which is `2`. |
| `sid` | The id of this attempt. It works once. |
| `host`, `port` | Where the Mac listens. |
| `pk` | The Mac's long-term public key, as base64url without padding. |
| `exp` | When the code expires, in Unix seconds. Codes last 120 seconds. |

The following diagram shows a complete run:

```mermaid
sequenceDiagram
    participant P as Phone (initiator)
    participant M as Mac (responder)
    M-->>P: QR code
    P->>M: Noise 1: e, es, and a commitment to the phone's key
    M->>P: Noise 2: e, ee
    P->>M: Noise 3: s, se, and the nonce of the commitment
    Note over P,M: Everything from here on is encrypted
    P->>M: pair_request
    M->>P: pair_details
    Note over P,M: Both show the same six digits
    P->>M: pair_confirm, after the phone's user confirmed
    Note over M: The Mac's user confirms, before or after that
    M->>P: pair_accept
    Note over P: Stores the Mac
    P->>M: pair_stored
    Note over M: Stores the phone
```

If a user says that the digits differ, the time runs out, or the connection ends, the attempt is over, and
linking needs a new code.

### The six digits

Someone who photographs the QR code could connect before the phone does. The digits show that, because they
come from a hash of the whole handshake, and differ if another device takes part.

Six digits alone would be easy to forge: an attacker could try keys until the digits match. So the first
message has a hash of the phone's public key and a random nonce, and the third message has the nonce. Nobody can
change their key after they learned the other side's.

## Connect again

1. The phone announces the service `_orbynx._tcp`. Its name is the first 16 characters of its fingerprint.
2. The Mac recognizes the name of a linked phone, and connects to it.
3. Both run the same Noise handshake. This time, the Mac is the initiator, and the phone is the responder.
4. Each side checks that the proven key is one that it stored.
5. Both send `hello`. If the phone doesn't know the Mac any more, it answers `not_linked`.

The Mac then sends a `ping` every 10 seconds, and the phone answers with `pong`. After 25 seconds without a
message, the session is over.

## Messages

After the handshake, each frame is one encrypted `PeerMessage` with exactly one field set. These are the
groups:

| Fields | Used for | Defined in |
| --- | --- | --- |
| `01`–`06` | Linking | `peer_message.proto`, `device.proto` |
| `10`–`13` | The session: greeting and heartbeat | `peer_message.proto`, `device.proto` |
| `14`–`16` | Topics, battery, and screen time | `reports.proto` |
| `17`–`1F` | Folders and downloads | `files.proto` |
| `20`–`28` | Notifications | `notifications.proto` |
| `29`–`2E` | Photos and albums | `photos.proto` |
| `2F`–`38` | SMS and contacts | `texts.proto` |
| `39`–`3F` | The phone's screen | `mirroring.proto` |
| `40`–`43` | Using the phone from the Mac | `control.proto` |
| `44`–`4A` | Calls | `calls.proto` |
| `4B`–`4C` | The clipboard | `clipboard.proto` |
| `4D`–`4E` | The state of the Mac | `computer.proto` |
| `4F`–`52` | Files that a device sends unasked | `offers.proto` |

The numbers are hexadecimal, as in the documents of the apps.

Three patterns come up again and again:

- **Topics:** the Mac subscribes to what it wants, such as `battery` or `notifications`. The phone then sends
  the current state and each change. It ignores topics that it doesn't know, so the apps don't have to be updated
  at the same time.
- **Requests:** a request has an `id`, and its answer has the same one. Each device counts its own.
- **Pages:** a long list comes in parts. Each has a cursor for the next one, and only the device that made the
  cursor knows what it means.

Files use the same connection as everything else, in small parts, so that other messages fit in between.

## Send files, like AirDrop

Either device can send files that the other one didn't ask for. The steps are the same from the Mac to the phone
and from the phone to the Mac:

1. The receiver shows that it can take files: the phone with `offer_ready`, and the Mac with the topic
   `TOPIC_PHONE_OFFERS`.
2. The sender describes the files with `offer_files`: how many, how large, and a title.
3. The receiver collects each one with `download_file`, by its number. So it saves at its own speed, and after a
   lost connection it goes on where it was.
4. The receiver ends it with `offer_ended`, once everything is saved or if it doesn't want the files. Only this
   counts as the end for the sender, who can take the offer back with `withdraw_offer`.

## Rules for every message

- A message is untrusted until its values are checked. Protocol Buffers check only the types.
- A missing field reads as zero or empty, never as an error, so the checks must cover that.
- A message outside the rules ends the session, and so does one that the receiver doesn't know.
- Logs never contain messages. Generated types print everything in them.
- The number of a field is never used again for something else.
