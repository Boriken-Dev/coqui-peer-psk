# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **The pre-shared-key method of `coqui-peer`.** `Psk` implements `coqui_peer::Method`: a three-message, message-framed
  handshake in which the client sends a 16-byte nonce, the server answers with its nonce and its proof, and the client
  checks that proof, then sends its own. A proof is `HMAC-SHA256(key, label || client_nonce || server_nonce)` with
  guatiao's labels, the whole 32 bytes, compared in constant time; a proof that does not hold ends the run. The output is
  `Plaintext`, which says that the method encrypts nothing. `Established::key` is `None`: a pre-shared key has no public
  key material.
- **Guatiao's proofs as functions**: `server_proof`, `client_proof`, `proof` and a constant-time `verify`, tested against
  the `proofs` vectors of guatiao revision `f6e75501a038c5fcf9bb6dd2cbff12a38816c875`.
- **`PskKey`**: never empty, zeroed on drop, `Debug` prints `PskKey(<redacted>)`. `peer_id` is `sha256:` and the hex SHA-256 of
  `HMAC-SHA256(key, "coqui-peer-psk v1 key id")`, the same for every holder of the key.
- **`Profile`** names the fewest key bytes a side accepts (16 by default); `OnOutside` says whether a shorter key is
  refused at `PskBuilder::build` (`Error::OutsideProfile`) or reported in `Plaintext::outside`. The minimum measures length, not entropy: use random keys only.
- **Purpose and channel binding.** `PskBuilder::purpose(bytes)` and `PskHandshake::bind(bytes)` mix an application label and
  a value of the caller's transport into both proofs, each as a length-prefixed field, empty for none. With both empty the
  proofs are guatiao's. With either set they are not, under this crate's own labels, so a run that uses one does not
  interoperate with guatiao's. Two ends with different values fail with `Error::BadProof`; `Plaintext::bound` reports a
  binding.
- **Reflection guard.** A `Psk` refuses (`Error::Malformed`) an offer that carries the nonce of one of its own client
  handshakes still under way, so a connection redirected to the dialing host's own listener fails in process. Another
  process is not covered: name the server in the purpose, or use a key for each direction (`PROTOCOL.md`, "Reflection").
- **A key is never empty.** `PskKey` no longer implements `Zeroize` (calling it emptied the key; it still clears itself when
  dropped), and `Profile::check_key` returns `Error::EmptyKey` for a key of no bytes whatever `min_key_bytes` or `OnOutside` say.
- **The id follows the purpose.** `PskKey::peer_id_for(purpose)`, and so `Psk::peer_id` and `Established::peer`, derive the id
  from the key and the purpose when one is set, so one key used for two purposes is two peers. With no purpose the id is the
  key's `peer_id`, unchanged.
