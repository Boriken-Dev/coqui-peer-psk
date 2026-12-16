# `coqui-peer-psk` — API header

Header-file-style reference for the `coqui-peer-psk` crate: every public item with its signature, contract and
gotchas, so the crate can be used without reading its source. It ships inside the package and is self-contained.
Development documentation lives with the source at <https://github.com/Boriken-Dev/coqui-peer-psk>.

No Cargo features. MSRV Rust 1.89. A build depends on `coqui-peer` (by git revision, `b3129d7`), `hmac` and `sha2` (with
`zeroize`), `subtle`, `zeroize` and `getrandom`. This crate is unreleased and has had no outside review: depend on a git
revision, name the same `coqui-peer` revision if you use it directly, and expect the wire and API to change at any commit.
This is the method named `psk` of `coqui-peer` (`PeerId`, the sans-IO `Handshake`); its API header ships in that crate.
`PROTOCOL.md` ships here and is the wire.

Imports: everything is at the crate root, including re-exports of `coqui-peer`'s `Established`, `MessageTransport`,
`Method`, `PeerId` and `Random`. No `unsafe` code (`#![forbid(unsafe_code)]`). No process-wide state. Nothing reads a file or
an environment variable: a key is given to the crate, and where it is kept is the host's.

## The method (`coqui_peer_psk::{Psk, PskBuilder, PskHandshake, Plaintext}`)

```rust
pub const METHOD: &str = "psk";
pub struct Psk;                                  // Clone (shares one configuration), Debug (key redacted)
impl Psk {
    pub fn builder(key: PskKey) -> PskBuilder;
    pub fn peer_id(&self) -> PeerId;             // the key's id
    pub fn profile(&self) -> &Profile;  pub fn purpose(&self) -> &[u8];
}
pub struct PskBuilder;                           // #[must_use], Debug (key redacted, no purpose)
impl PskBuilder {
    pub fn profile(self, Profile) -> Self;       // default: Profile::default()
    pub fn random(self, Random) -> Self;         // default: random(), the operating system's
    pub fn purpose(self, impl Into<Vec<u8>>) -> Self;    // default: none (empty); mixed into both proofs
    pub fn build(self) -> Result<Psk, Error>;    // OutsideProfile (a refusing profile); TooLong (purpose of 4 GiB or more)
}
impl Method for Psk {                            // name() == "psk"
    type Handshake = PskHandshake;
    fn initiate(&self) -> Result<PskHandshake, Error>;                  // the client; Random; message 1 is ready
    fn respond(&self, source: Option<SocketAddr>) -> Result<PskHandshake, Error>;  // the server; source unused
}
impl PskHandshake { pub fn bind(self, binding: &[u8]) -> Result<PskHandshake, Error>; }
impl Handshake for PskHandshake {                // Framing::Message; Output = Plaintext; Error = Error
    // transmit gives messages 1 (client, ready at once), 2, 3; receive takes exactly one message.
}
pub fn random() -> Random;                       // the operating system's generator
pub const MAX_HANDSHAKE_MESSAGE: usize = 50;     // the longest message: the server's answer
```

`finish` gives `Established { peer: key.peer_id(), key: None, session: Plaintext }`. The initiator is the client, the
responder is the server. **`peer` is the same value on both ends**: the id names the key, and every holder is one peer.
`key` is `None` because a pre-shared key has no public key material to give a `TrustStore`; the crate does not pair or store
peers. The method has no session key, and `Plaintext` is what says so.

```rust
#[non_exhaustive] pub struct Plaintext { pub outside: Vec<Outside>, pub bound: bool }   // Debug, Clone, Eq
```

`Plaintext` is the output type and says that nothing here is encrypted or bound to the connection: what follows the
handshake travels as the caller sends it. `outside` is empty unless the profile reports (`OnOutside::Report`). `bound` says
whether `bind` was given a non-empty value.

## The key (`coqui_peer_psk::PskKey`)

```rust
pub struct PskKey;                               // Clone, Debug = "PskKey(<redacted>)", ZeroizeOnDrop; no Zeroize (it would empty the key), PartialEq, Display or serde
impl PskKey {
    pub fn new(bytes: &[u8]) -> Result<PskKey, Error>;        // copies; EmptyKey
    pub fn from_vec(bytes: Vec<u8>) -> Result<PskKey, Error>; // takes it; EmptyKey
    pub fn generate() -> Result<PskKey, Error>;               // GENERATED_KEY_BYTES (32) from the operating system's generator
    pub fn generate_with(&Random) -> Result<PskKey, Error>;
    pub fn byte_len(&self) -> usize;  pub fn as_bytes(&self) -> &[u8];   // the secret itself
    pub fn peer_id(&self) -> PeerId;                          // the bare key's id
    pub fn peer_id_for(&self, purpose: &[u8]) -> Result<PeerId, Error>;   // peer_id when empty; TooLong
}
pub const GENERATED_KEY_BYTES: usize = 32;
```

Not every copy is wiped: the HMAC implementation leaves the key-xor-pad block (and the hash of a key over 64 bytes) in stack memory it
does not clear. A key is never empty (`Profile::check_key` refuses a key of no bytes whatever the profile says) and is zeroed when dropped, with every copy this crate made; a slice the
caller passed stays in the caller's memory. `peer_id` is `sha256:` and the hex SHA-256 of `HMAC-SHA256(key, "coqui-peer-psk v1
key id")`: the same for every holder, never the key and not a bare hash of it. `Psk::peer_id` and `Established::peer` use `peer_id_for(purpose)`: with a purpose the id is `sha256:` of `HMAC-SHA256(key,
"coqui-peer-psk v1 purpose id" || u32be(len) || purpose)`, so one key used for two purposes is two peers, and with none it is the
bare key's id (the guatiao-compatible form is unaffected). It names the key, not a machine: a PSK cannot
tell holders apart. Anyone who sees the id can still test guesses at a weak key. How a key is stored and delivered is the
host's (a secret provider, a file the host reads); `as_bytes` is for that.

## Profile (`coqui_peer_psk::{Profile, OnOutside, Outside}`)

```rust
#[non_exhaustive] pub struct Profile { pub name: String, pub min_key_bytes: usize, pub on_outside: OnOutside }  // Clone, Debug, Eq
impl Default for Profile { /* "default": 16 bytes; Refuse */ }
impl Profile { pub fn named(impl Into<String>) -> Profile;                       // the default under another name
               pub fn check_key(&self, &PskKey) -> Result<Option<Outside>, Error>; }
#[non_exhaustive] pub enum OnOutside { Refuse /* default */, Report }
#[non_exhaustive] pub struct Outside { pub profile: String, pub setting: &'static str, pub value: String, pub accepts: String }
pub const DEFAULT_MIN_KEY_BYTES: usize = 16;
```

How short a key may be is data a person edits (`profile.min_key_bytes = 8`), not a constant of the crate. The profile is applied
to this side's own key once, at `PskBuilder::build`: under `Refuse` a shorter key is `Error::OutsideProfile(Outside)` and no
method exists; under `Report` the method is built and every run's `Plaintext::outside` lists it. `setting` is `key_bytes`;
`Outside`'s `Display` reads `outside profile P: key_bytes is N; P accepts at least M`. `min_key_bytes` measures length, **not entropy**: a
16-character passphrase passes the default and is guessable offline. Random keys only (`PskKey::generate`); for a secret a person
types, use `coqui-peer`'s PAKE pairing (`Pairing::pin`).

## Guatiao's proofs (`coqui_peer_psk::{server_proof, client_proof, proof, verify, Side}`)

```rust
pub const NONCE_LEN: usize = 16;  pub const PROOF_LEN: usize = 32;
pub const SERVER_LABEL: &[u8] = b"guatiao-remote server";  pub const CLIENT_LABEL: &[u8] = b"guatiao-remote client";
#[non_exhaustive] pub enum Side { Server, Client }                        // Copy, Eq, Hash
pub fn server_proof(&PskKey, client_nonce: &[u8; 16], server_nonce: &[u8; 16]) -> [u8; 32];
pub fn client_proof(&PskKey, &[u8; 16], &[u8; 16]) -> [u8; 32];
pub fn proof(Side, &PskKey, &[u8; 16], &[u8; 16]) -> [u8; 32];
pub fn verify(Side, &PskKey, &[u8; 16], &[u8; 16], given: &[u8]) -> bool;  // constant time; another length is false
pub const BOUND_SERVER_LABEL / BOUND_CLIENT_LABEL / KEY_ID_LABEL: &[u8];   // "coqui-peer-psk v1 server" / "... client" / "... key id"
```

`HMAC-SHA256(key, label || client_nonce || server_nonce)`, the whole output: what guatiao's `trusted` handshake sends, checked
against its recorded vectors (`tests/vectors/guatiao_proofs.json`, from guatiao revision `f6e75501`). These take any non-empty key
and apply no profile. They are the proofs without a purpose or binding; the handshake's proofs equal them when neither is
set.

## Purpose and channel binding

**Set a purpose unless the peer is guatiao**: the guatiao-compatible form has no domain separation of its own.

`PskBuilder::purpose(bytes)` and `PskHandshake::bind(bytes)` mix an application label (`"example.org file sync"`) and a value both
ends read from their transport (a TLS exporter value, Noise's handshake hash; an exporter is a binding on TLS 1.3, or on TLS 1.2 only with the extended master
secret, RFC 9266 / RFC 7627) into both proofs, each as a length-prefixed field,
and never send them. Both ends must give the same bytes or the run fails with `Error::BadProof`; empty is none, and a present value is
never confused with none. **With either set the proofs are not guatiao's** (PROTOCOL.md has the encoding): a run that sets one does not
interoperate with a peer that does not, nor with guatiao's own handshake. The binding belongs to one handshake, so one `Psk`
serves many channels; `bind` is refused (`Error::State`) once this side has received its first message (the answer, for a
client), and a value of 4 GiB or more is `Error::TooLong`. `Plaintext::bound` says whether a run was bound, for a caller that
requires it. **Without a binding the method authenticates the key and does not protect the channel**: a relay can pass the three
messages between two honest peers and then own the connection. With one, a relay between two channels is refused (a
connection redirected to the dialer's own listener is not: see the gotchas), but nothing after the
handshake is encrypted, so use the method under an encrypted transport and bound to it.

## Errors (`coqui_peer_psk::Error`)

`Error` (non-exhaustive): `Malformed` (length, version, tag, place in the exchange, or the server repeating the client's nonce),
`BadProof` (the peer's proof does not hold: wrong key, or a different purpose or binding), `EmptyKey`, `State` (the handshake is over,
or `finish` too early), `Random`, `TooLong` (a purpose or binding of 4 GiB or more), `OutsideProfile(Outside)`. `Display` is one lowercase
clause and never quotes a key, a proof or a nonce. A handshake is over after an error: nothing queued leaves, and `transmit` is `State`.

## Gotchas

- The handshake authenticates the holder of a key and does not protect the channel: no encryption, no session key. Without a channel
  binding a relay can forward it between two honest peers and own the connection; with one it is refused, but later messages are
  still plaintext. Run it under an encrypted transport, bound to it.
- A weak key is guessable offline from one observed run, from the answer a server gives anyone who sends it message 1, or from the
  key's id. Random keys only, not a password of any length: `Profile::min_key_bytes` is length, not entropy.
- A server answers any message 1 with one HMAC and 50 bytes; bound connections and time in the host.
- **A host that dials and listens with one key can be made to dial itself** (a "Selfie" reflection: both proofs hold, both ends
  get the same id, and a binding does not help). Name the server in the purpose, set by each server to its own name and by each
  client to the server it means, or use a key for each direction. A `Psk` also refuses, in process, an offer carrying the nonce of
  one of its own client handshakes still under way (`Error::Malformed`); that does not see another process.
- The id names the key: everyone who holds it is one peer, on both ends, and `Established::key` is `None`.
- One key per method; message 1 names none, so a host with several keys serves them on separate endpoints.
- A purpose or a binding changes the proof: it is not guatiao-compatible, and a mismatch is `BadProof`, never a fallback.
- The client checks the server's proof before it makes its own; a bad proof is final and nothing more is sent.
- The initiator (client) finishes before it knows the server accepted its proof.
- `Error`, `OnOutside` and `Side` are `#[non_exhaustive]`: a `match` needs a `_` arm.
