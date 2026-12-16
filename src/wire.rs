//! The messages' byte layout: `PROTOCOL.md` describes it.

use alloc::vec::Vec;

use crate::error::Error;
use crate::proof::{NONCE_LEN, PROOF_LEN};

/// The first byte of every message.
pub(crate) const VERSION: u8 = 1;
/// The client's nonce.
pub(crate) const OFFER: u8 = 1;
/// The server's nonce and proof.
pub(crate) const ANSWER: u8 = 2;
/// The client's proof.
pub(crate) const CONFIRM: u8 = 3;

/// The longest message this crate reads: the server's answer. Every message has exactly one
/// length, and one longer than this is refused first. `coqui-peer`'s drivers read a frame of up to
/// 1 MiB before it reaches the handshake; a host that reads its own frames can cap them here.
pub const MAX_HANDSHAKE_MESSAGE: usize = 2 + NONCE_LEN + PROOF_LEN;

/// `01`, the tag, then `body` parts.
pub(crate) fn message(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_HANDSHAKE_MESSAGE);
    out.push(VERSION);
    out.push(tag);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// What follows the version and `tag`, which `message` must open with; nothing is read from a
/// message of another version, tag or size.
fn body(message: &[u8], tag: u8) -> Result<&[u8], Error> {
    if message.len() > MAX_HANDSHAKE_MESSAGE {
        return Err(Error::Malformed);
    }
    match message {
        [VERSION, found, rest @ ..] if *found == tag => Ok(rest),
        _ => Err(Error::Malformed),
    }
}

/// Message 1: the client's nonce.
pub(crate) fn read_offer(input: &[u8]) -> Result<[u8; NONCE_LEN], Error> {
    body(input, OFFER)?.try_into().map_err(|_| Error::Malformed)
}

/// Message 2: the server's nonce, then its proof.
pub(crate) fn read_answer(input: &[u8]) -> Result<([u8; NONCE_LEN], [u8; PROOF_LEN]), Error> {
    let body = body(input, ANSWER)?;
    let (nonce, proof) = body.split_at_checked(NONCE_LEN).ok_or(Error::Malformed)?;
    Ok((
        nonce.try_into().map_err(|_| Error::Malformed)?,
        proof.try_into().map_err(|_| Error::Malformed)?,
    ))
}

/// Message 3: the client's proof.
pub(crate) fn read_confirm(input: &[u8]) -> Result<[u8; PROOF_LEN], Error> {
    body(input, CONFIRM)?
        .try_into()
        .map_err(|_| Error::Malformed)
}
