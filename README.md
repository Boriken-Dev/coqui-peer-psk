# coqui-peer-psk

[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](https://github.com/Boriken-Dev/coqui-peer-psk/blob/main/LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Boriken-Dev/coqui-peer-psk/test.yml)](https://github.com/Boriken-Dev/coqui-peer-psk/actions/workflows/test.yml)

**Two peers prove to each other that they hold one pre-shared key, by an HMAC over both nonces, with no new identity
and no encryption.** This is a method of [`coqui-peer`](https://github.com/Boriken-Dev/coqui-peer), which holds the peer
id and the sans-IO handshake trait. The proof is the one guatiao's `trusted` handshake makes, byte for byte, and the
crate computes it for callers that keep their own framing. See the
[documentation](https://boriken-dev.github.io/coqui-peer-psk/) and the
[wire protocol](https://github.com/Boriken-Dev/coqui-peer-psk/blob/main/PROTOCOL.md).

> **Status: unreleased.** The wire and the API may change at any commit. **This method authenticates a key and does not
> protect the channel.** It encrypts nothing: its output is `Plaintext`, and what follows the handshake travels as the
> caller sends it. Without a channel binding a relay can pass the three messages between two honest peers and own the
> connection, so use it under an encrypted transport, bound to it with `PskHandshake::bind`. **Random keys only
> (`PskKey::generate`), not a password of any length.** Anyone who watches a run, or sends one 18-byte message to a server,
> gets an HMAC to test guesses against, and so does anyone who sees the key's `PeerId`. For a secret a person types, use a
> PAKE: the PIN pairing of [`coqui-peer`](https://github.com/Boriken-Dev/coqui-peer) (`Pairing::pin`).

## Features

- **Three messages, message-framed**: the client sends a 16-byte nonce, the server answers with its own and its proof, the
  client checks that proof before it makes its own, and sends it.
- **Guatiao's proof**: `HMAC-SHA256(key, label || client_nonce || server_nonce)`, the whole 32 bytes, with the labels
  `guatiao-remote server` and `guatiao-remote client`. `server_proof`, `client_proof` and a constant-time `verify` are
  pure functions, tested against guatiao's recorded vectors.
- **A key that stays secret**: `PskKey` is never empty, is zeroed when dropped and never shows in `Debug`.
- **A profile, not a hard-coded limit**: how short a key may be is a named, editable `Profile`, and a key outside it is
  refused or reported as data.
- **The id is the key's, not a machine's**: every holder of a key has the id `sha256:` of an HMAC of it, never the key itself.
- **Purpose and channel binding**: an optional application label and a value from the caller's transport go into the proof, per
  connection. That is not guatiao's proof, and the two do not interoperate.
- **Sans-IO**: the caller owns the transport, over a stream or messages.

## Installation

```bash
cargo add --git https://github.com/Boriken-Dev/coqui-peer-psk --rev <commit> coqui-peer-psk
```

This crate names `coqui-peer` by git revision. A consumer that uses `coqui-peer` directly names the same revision, as
`Cargo.toml` here does, so both see one `PeerId` type.

There are no Cargo features. Rust 1.89 or later. A build depends on `coqui-peer`, `hmac`, `sha2`, `subtle`, `zeroize` and `getrandom`.

## Quick start

Prove one key over any message transport:

```rust
use std::sync::mpsc::{Receiver, Sender, channel};
use std::{io, thread};

use coqui_peer::{MessageTransport, Method, drive_messages};
use coqui_peer_psk::{Psk, PskKey};

struct Pipe(Sender<Vec<u8>>, Receiver<Vec<u8>>);

impl MessageTransport for Pipe {
    fn send(&mut self, message: &[u8]) -> io::Result<()> {
        self.0.send(message.to_vec()).map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
    fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.1.recv().map_err(|_| io::ErrorKind::UnexpectedEof.into())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Both ends are given the same random key, by whatever means the host keeps secrets.
    let key = PskKey::generate()?;
    let dialing = Psk::builder(key.clone()).build()?;
    let listening = Psk::builder(key.clone()).build()?;

    let ((to_server, at_server), (to_client, at_client)) = (channel(), channel());
    let serving = thread::spawn(move || {
        drive_messages(listening.respond(None).unwrap(), &mut Pipe(to_client, at_server)).unwrap()
    });
    let near = drive_messages(dialing.initiate()?, &mut Pipe(to_server, at_client))?;
    let far = serving.join().unwrap();
    assert_eq!(near.peer, key.peer_id());
    assert_eq!(far.peer, key.peer_id());
    Ok(())
}
```

## API overview

Everything is at the crate root.

| Item | Purpose |
| --- | --- |
| `PskKey` | the pre-shared key: never empty, zeroed on drop, never in `Debug`; makes the id |
| `Psk`, `PskBuilder`, `PskHandshake` | the `coqui_peer::Method`, in both roles |
| `Plaintext` | what a run yields: what was outside the profile, and whether it was bound; its type says nothing is encrypted |
| `Profile`, `OnOutside`, `Outside` | how short a key may be, and the report of a key outside |
| `server_proof`, `client_proof`, `proof`, `verify`, `Side` | guatiao's proofs as pure functions, and the constant-time check |
| `Error` | why a key, a profile or a run was refused |

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

### Releasing

There are no releases for now. Every `v*` tag needs the maintainer's explicit go-ahead.

## License

Mozilla Public License 2.0: [LICENSE](https://github.com/Boriken-Dev/coqui-peer-psk/blob/main/LICENSE).
