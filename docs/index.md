# coqui-peer-psk

Two peers prove to each other that they hold one pre-shared key, by an HMAC over both nonces, with no new identity and no
encryption. This is a method of [coqui-peer](https://boriken-dev.github.io/coqui-peer/), which holds the peer id and the
sans-IO handshake trait.

!!! warning "Unreleased"
    The wire and the API may change at any commit. There are no releases for now: depend on a git
    revision.

```bash
cargo add --git https://github.com/Boriken-Dev/coqui-peer-psk --rev <commit> coqui-peer-psk
```

## What it proves, and what it does not

The client sends a nonce; the server answers with its own and its proof, `HMAC-SHA256(key, label || client_nonce ||
server_nonce)`; the client checks that proof, then sends its own under the other label. A proof made in one run holds in
no other, and the client never makes a proof for a server that has not shown one.

!!! danger "Authenticates the key; does not protect the channel"
    The method adds no encryption and no session key. Without a channel binding, anything carrying the connection can
    forward the three messages between two honest peers and then own it. Give both ends a binding from their transport
    (`PskHandshake::bind`, such as a TLS exporter value) and a relay between two channels fails the proof, but nothing
    after the handshake is protected either way: use the method under an encrypted transport, bound to it. The output
    type, `Plaintext`, says so.

!!! danger "Random keys only, not a password of any length"
    A run on the wire, the answer a server gives anyone who sends it one 18-byte message, and the key's `PeerId` are each
    enough to test guesses at the key without contacting either peer again. Only a random key (`PskKey::generate`) is out
    of reach of that: a passphrase of 16 characters passes the default `Profile` and is not. `min_key_bytes` measures
    length, not entropy. For a secret a person types, use the PAKE PIN pairing of
    [coqui-peer](https://boriken-dev.github.io/coqui-peer/) (`Pairing::pin`).

!!! warning "A host that dials and listens with one key can be sent its own connection"
    If an attacker redirects a connection from host A to A's own listener, both proofs hold and both ends get the same id; a
    binding does not help, because both ends terminate the one channel. Name the server in the purpose (each server its own
    name, each client the server it means) or use a key for each direction. A `Psk` also refuses, in process, an offer
    carrying the nonce of one of its own client handshakes under way; it cannot see another process.

## One id for every holder

A pre-shared key has no public key, and everyone who holds it is the same peer. The id is `sha256:` and the hex
SHA-256 of an HMAC of a fixed label under the key: the same on both ends, never the key and not a hash of it. With a purpose it is derived with the purpose too, so one key used
for two purposes is two peers. A host that
needs to tell peers apart uses a key for each pair. The method has no public key material, so `Established::key` is
`None` and nothing here pairs peers.

## Guatiao's proof

Without a purpose or a binding, the proofs are byte for byte those of guatiao's `trusted` handshake, and
`server_proof`, `client_proof` and a constant-time `verify` compute them for a caller that keeps guatiao's frames. The
messages of this crate are its own (`PROTOCOL.md`). A purpose or a binding changes the proof, so a run that uses one is not
guatiao's.

## Profiles

How short a key may be is a named `Profile`, data a person edits. A key outside it is refused when the method is built,
or reported in the output for the host to judge.

The API reference is under
[Rust API](https://boriken-dev.github.io/coqui-peer-psk/rust/index.html) for `main`. The source, the
wire protocol (`PROTOCOL.md`), the API header (`AGENTS.md`) and the changelog are in the
[repository](https://github.com/Boriken-Dev/coqui-peer-psk).
