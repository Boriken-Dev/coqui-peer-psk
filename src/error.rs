use core::fmt;

use crate::profile::Outside;

/// Why a handshake or a key failed.
///
/// `Display` is one lowercase clause and never quotes a key, a proof or a nonce.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A handshake message is not valid here: its length, its version or tag, or its place in the
    /// exchange, or the peer repeating this side's own nonce.
    Malformed,
    /// The peer's proof does not hold: the peer does not hold the key, or the two ends differ in
    /// their purpose or binding. The handshake is over.
    BadProof,
    /// The key has no bytes.
    EmptyKey,
    /// The handshake is over, or a step came out of its place: `finish` before the end.
    State,
    /// The random source failed.
    Random,
    /// A purpose or binding is 4 GiB or longer, more than the proof's length prefix holds.
    TooLong,
    /// The key is outside the [`Profile`](crate::Profile), which refuses it.
    OutsideProfile(Outside),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => "the message is not valid here",
            Self::BadProof => "the peer's proof does not hold",
            Self::EmptyKey => "a pre-shared key has no bytes",
            Self::State => "this step is out of its place in the handshake",
            Self::Random => "the random source failed",
            Self::TooLong => "a value is too long for the proof",
            Self::OutsideProfile(_) => "the key is outside the profile",
        })
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::OutsideProfile(outside) => Some(outside),
            _ => None,
        }
    }
}
