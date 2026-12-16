# The coqui-peer-psk wire, version 1

Two peers prove to each other that they hold one pre-shared key, by HMAC-SHA256 over a label and both nonces. Three
messages, message-framed: each is one message of the transport (over a stream, the four-byte big-endian length of
`coqui-peer`'s `drive_stream` goes in front of it). Nothing is encrypted. The initiator of a handshake is the **client**
and the responder is the **server**.

The proofs are those of the `trusted` level of guatiao's remote link (`docs/remote.md`, "The handshake"); the messages
are not guatiao's frames. A caller that keeps guatiao's frames computes the same proofs with `server_proof`, `client_proof`
and `verify`.

## Messages

Every message starts with the version byte `01` and a tag, and has exactly one length. A message that is longer than 50
bytes, has another version or tag, is cut short, or has bytes after its last field is refused. There are no variable
fields.

| # | From | Bytes | Length |
| --- | --- | --- | --- |
| 1 | client | `01 01`, `client_nonce` (16) | 18 |
| 2 | server | `01 02`, `server_nonce` (16), `server_proof` (32) | 50 |
| 3 | client | `01 03`, `client_proof` (32) | 34 |

A **nonce** is 16 bytes from the sender's random source, fresh for each handshake. A **proof** is the whole 32-byte
HMAC-SHA256 output.

## The proofs

With neither a purpose nor a binding, the proofs are guatiao's, byte for byte. That form has no domain separation of
its own, so **set a purpose unless the peer is guatiao**:

```
server_proof = HMAC-SHA256(key, "guatiao-remote server" || client_nonce || server_nonce)
client_proof = HMAC-SHA256(key, "guatiao-remote client" || client_nonce || server_nonce)
```

The labels are ASCII, 21 bytes each, with no length and no terminator. The two proofs cover the same nonces and differ by the
label, so neither can stand in for the other.

With a **purpose**, a **binding** or both (see below), the proofs are:

```
server_proof = HMAC-SHA256(key, "coqui-peer-psk v1 server" || client_nonce || server_nonce
                                || u32be(len(purpose)) || purpose || u32be(len(binding)) || binding)
client_proof = the same under "coqui-peer-psk v1 client"
```

This is **not guatiao's proof**: a run in which one end has a purpose or a binding and the other has none fails with
`Error::BadProof`, and so does a run against a guatiao peer. There is no flag on the wire and no negotiation; the two ends
agree out of band, as they agree on the key. The labels differ from guatiao's and the field lengths are prefixed, so no
input of one form is an input of the other, and a purpose cannot be taken for a binding or the reverse. A purpose or binding
of 4 GiB or more is refused (`Error::TooLong`).

### Purpose

A side may be given a **purpose**: an application label, such as `"example.org file sync"`, mixed into both proofs and never
sent. Both ends must hold the same bytes, so a proof made for one use fails for another that holds a different label.

### Channel binding

A side may be given a **binding**: bytes both ends can read from the transport they run on, such as a TLS exporter value or
Noise's handshake hash. It is mixed into both proofs and never sent. The empty string means none; a present binding of any
bytes, including four zero bytes, differs from none. A relay joining two channels, each end reading its own channel's value,
cannot pass the messages along: the values differ and no message it can build verifies. A binding binds the proof to a
channel, not the channel to anyone: it helps only when each end reads the value from the channel it terminates itself. A TLS
exporter value is such a value on TLS 1.3, or on TLS 1.2 only with the extended master secret (RFC 9266, RFC 7627); without it two
connections can share a value (the triple-handshake attack) and the binding proves nothing.

## Order of checks

- The server, on message 1: reads the client's nonce, draws its own, and sends message 2. It has checked nothing: any peer
  that sends 18 bytes is answered.
- The server, on message 1, also refuses a nonce that a client handshake of the same `Psk` in this process is still using
  (see "Reflection"). Nothing else is checked.
- The client, on message 2: refuses the server's nonce when it equals its own, then compares the server's proof with its
  own computation in constant time, and **only then makes its proof**. A proof that does not hold ends the run, and nothing
  more is sent.
- The server, on message 3: compares the client's proof in constant time. A proof that does not hold ends the run.

A handshake that returned an error is over: nothing it had queued leaves, `transmit` is `Error::State` and a later
`receive` is refused.

## Identity

A pre-shared key has no public key, so the id names the key:

```
id = "sha256:" || hex(SHA-256(HMAC-SHA256(key, "coqui-peer-psk v1 key id")))
```

With a purpose the id is `sha256:` and the hex SHA-256 of `HMAC-SHA256(key, "coqui-peer-psk v1 purpose id" || u32be(len(purpose))
|| purpose)`, so one key used for two purposes is two peers; with none it is the id above, which is what a guatiao-compatible run
reports. The binding is per connection and not in the id.

Every holder of the key and purpose has this id, on both ends of a run, so `Established::peer` is the same value on both sides. The id
does not contain the key and is not a hash of it, but a key that a person chose can be guessed against it, as against any
proof on the wire. `Established::key` is `None`: there is no public key material for a `TrustStore`, and the crate neither
pairs nor stores peers.

## Reflection

A host that both dials and listens with one key can be sent its own connection: A dials B, an attacker redirects the
connection to A's own listener, and both proofs hold, because both ends hold the key. Both ends get the same
`Established::peer`, and a binding does not help, since both ends terminate the one channel (the "Selfie" attack on TLS
pre-shared keys, RFC 9257). Three mitigations, strongest first:

1. **Name the server in the purpose**, set by each server to its own name and by each client to the name of the server it
   means (`"example.org file sync server-b"`). A redirected client then expects `server-b` and the listener proves
   `server-a`, and the run fails with `Error::BadProof` before the client proves anything.
2. **A key for each direction**: one key for A dialing and another for A listening.
3. **The in-process guard**: a `Psk` keeps the nonces of the client handshakes it has started and not ended, and its
   `respond` refuses (`Error::Malformed`) an offer that carries one. It sees only the same `Psk` (and its clones) in one
   process; a listener of another process or host is not covered, so it is a backstop for 1 and 2, not a replacement.

## What this does not do

- **Authenticates the holder of a key; does not protect the channel.** No encryption and no session key. Without a channel
  binding, whoever carries the three messages can forward them unchanged between two honest peers and then send or read
  anything on the connection as either side. With a binding the relay is refused, but everything after the handshake is still
  plaintext and unauthenticated: this method belongs under an encrypted transport and bound to it.
- **A host that dials and listens with one key can be made to dial itself** (see "Reflection").
- **Cannot tell holders of one key apart.** Everyone with the key is one peer. A key shared by many is as good as its
  least careful holder; a key for each pair of peers is the way to know which one is on the other end.
- **Random keys only, not a password of any length.** Anyone who sees one run, who sends one 18-byte message 1 to a server and
  keeps its answer, or who sees the key's id, can test guesses at the key without further contact. A random key
  (`PskKey::generate`) is out of reach of that; a passphrase of 16 characters passes the default profile and is not, since
  `min_key_bytes` measures length, not entropy. For a secret a person types, use a PAKE (`coqui-peer`'s PIN pairing).
- **The server answers anyone.** Message 1 is not authenticated, so a server computes one HMAC and sends 50 bytes for each. Bound
  connections and time in the host.
- **No server-chosen key.** A server holds one key, and the client does not name which: message 1 carries only a nonce. A
  host with several keys runs several methods on several endpoints.
- **The client finishes first.** It completes when it has sent message 3 and does not learn whether the server accepted it; a
  server that refuses it is seen as a closed connection.
- **Keys longer than the hash's block are hashed first** (HMAC's definition), so a key `K` of more than 64 bytes and the 32
  bytes `SHA-256(K)` make the same proofs.
- **No forward secrecy and no downgrade negotiation**: there is no key exchange, and a run has one proof form.
- **HMAC-SHA256 is the underlying crates'**; this protocol has had no outside review and no formal model.
