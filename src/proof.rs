//! The proofs: HMAC-SHA256 over a label and both nonces, as guatiao's `trusted` handshake makes
//! them, and the same proofs with an application purpose and a channel binding.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::Error;
use crate::key::PskKey;

/// The length of each side's nonce.
pub const NONCE_LEN: usize = 16;
/// The length of a proof: the whole HMAC-SHA256 output.
pub const PROOF_LEN: usize = 32;
/// The label of the server's proof in guatiao's handshake.
pub const SERVER_LABEL: &[u8] = b"guatiao-remote server";
/// The label of the client's proof in guatiao's handshake.
pub const CLIENT_LABEL: &[u8] = b"guatiao-remote client";
/// The label of the server's proof when a purpose or a binding is given.
pub const BOUND_SERVER_LABEL: &[u8] = b"coqui-peer-psk v1 server";
/// The label of the client's proof when a purpose or a binding is given.
pub const BOUND_CLIENT_LABEL: &[u8] = b"coqui-peer-psk v1 client";
/// What the key's id is the hash of an HMAC of.
pub const KEY_ID_LABEL: &[u8] = b"coqui-peer-psk v1 key id";
/// What the key's id is the hash of an HMAC of when a purpose is given.
pub const PURPOSE_ID_LABEL: &[u8] = b"coqui-peer-psk v1 purpose id";

/// Whose proof: the one a server makes, or the one a client makes.
///
/// The initiator of a handshake is the client and the responder is the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Side {
    /// The side that answers a nonce, and proves itself first.
    Server,
    /// The side that sends the first nonce, and proves itself second.
    Client,
}

impl Side {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Server => SERVER_LABEL,
            Self::Client => CLIENT_LABEL,
        }
    }

    const fn bound_label(self) -> &'static [u8] {
        match self {
            Self::Server => BOUND_SERVER_LABEL,
            Self::Client => BOUND_CLIENT_LABEL,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How many client proofs this thread computed, so a test can tell that none was made before
    /// the server's proof held.
    pub(crate) static CLIENT_PROOFS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// HMAC-SHA256 of `key` over `parts`, joined.
pub(crate) fn mac(key: &PskKey, parts: &[&[u8]]) -> [u8; PROOF_LEN] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_bytes())
        .expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The proof `side` makes of holding `key`: `HMAC-SHA256(key, label || client_nonce ||
/// server_nonce)`, with guatiao's labels, byte for byte what its `trusted` handshake sends.
#[must_use]
pub fn proof(
    side: Side,
    key: &PskKey,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> [u8; PROOF_LEN] {
    #[cfg(test)]
    if side == Side::Client {
        CLIENT_PROOFS.with(|count| count.set(count.get() + 1));
    }
    mac(key, &[side.label(), client_nonce, server_nonce])
}

/// The server's proof, as guatiao's `trusted` WELCOME carries it.
#[must_use]
pub fn server_proof(
    key: &PskKey,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> [u8; PROOF_LEN] {
    proof(Side::Server, key, client_nonce, server_nonce)
}

/// The client's proof, as guatiao's `trusted` PROOF carries it.
#[must_use]
pub fn client_proof(
    key: &PskKey,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> [u8; PROOF_LEN] {
    proof(Side::Client, key, client_nonce, server_nonce)
}

/// Whether `given` is the proof `side` makes of holding `key`, compared in constant time. A
/// length other than [`PROOF_LEN`] is not a proof, and the length is not a secret.
#[must_use]
pub fn verify(
    side: Side,
    key: &PskKey,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    given: &[u8],
) -> bool {
    let expected = proof(side, key, client_nonce, server_nonce);
    expected.ct_eq(given).into()
}

/// A length that fits the four bytes a field has for it.
pub(crate) fn checked_len(length: usize) -> Result<u32, Error> {
    u32::try_from(length).map_err(|_| Error::TooLong)
}

/// The proof of a run: guatiao's when `purpose` and `binding` are both empty, and otherwise
/// `HMAC-SHA256(key, label || client_nonce || server_nonce || u32 length || purpose || u32 length ||
/// binding)` under this crate's labels.
pub(crate) fn run_proof(
    side: Side,
    key: &PskKey,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    purpose: &[u8],
    binding: &[u8],
) -> Result<[u8; PROOF_LEN], Error> {
    if purpose.is_empty() && binding.is_empty() {
        return Ok(proof(side, key, client_nonce, server_nonce));
    }
    #[cfg(test)]
    if side == Side::Client {
        CLIENT_PROOFS.with(|count| count.set(count.get() + 1));
    }
    let purpose_length = checked_len(purpose.len())?.to_be_bytes();
    let binding_length = checked_len(binding.len())?.to_be_bytes();
    Ok(mac(
        key,
        &[
            side.bound_label(),
            client_nonce,
            server_nonce,
            &purpose_length,
            purpose,
            &binding_length,
            binding,
        ],
    ))
}

/// [`run_proof`]'s counterpart: whether `given` is the proof of the run, in constant time.
pub(crate) fn verify_run(
    side: Side,
    key: &PskKey,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    purpose: &[u8],
    binding: &[u8],
    given: &[u8],
) -> Result<bool, Error> {
    let expected = run_proof(side, key, client_nonce, server_nonce, purpose, binding)?;
    Ok(expected.ct_eq(given).into())
}

#[cfg(test)]
mod tests {
    use super::checked_len;
    use crate::error::Error;

    #[test]
    fn a_length_over_four_gibibytes_is_refused() {
        assert_eq!(checked_len(0).unwrap(), 0);
        assert_eq!(checked_len(u32::MAX as usize).unwrap(), u32::MAX);
        if let Some(over) = (u32::MAX as usize).checked_add(1) {
            assert!(matches!(checked_len(over), Err(Error::TooLong)));
        }
    }
}
