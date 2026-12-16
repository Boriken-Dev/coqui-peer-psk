use alloc::vec::Vec;
use core::fmt;

use coqui_peer::{PeerId, Random};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::Error;
use crate::proof::{self, KEY_ID_LABEL, PURPOSE_ID_LABEL, checked_len};

/// The length of a key [`PskKey::generate`] makes.
pub const GENERATED_KEY_BYTES: usize = 32;

/// A pre-shared key: the secret both peers hold. At least one byte, zeroed when dropped, and never
/// shown by `Debug`.
///
/// There is no `Display`, no `PartialEq` and no serialization: the only way to read the bytes is
/// [`as_bytes`](Self::as_bytes), for the caller that stores the key. How long a key must be is the
/// [`Profile`](crate::Profile)'s, not this type's. Bytes the caller passes by reference stay in the
/// caller's memory too.
///
/// ```
/// use coqui_peer_psk::PskKey;
///
/// let key = PskKey::generate()?;
/// assert_eq!(format!("{key:?}"), "PskKey(<redacted>)");
/// assert!(PskKey::new(b"").is_err());
/// # Ok::<(), coqui_peer_psk::Error>(())
/// ```
#[derive(Clone)]
pub struct PskKey(Zeroizing<Vec<u8>>);

impl PskKey {
    /// A key of `bytes`, copied.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyKey`] when there are none.
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_vec(bytes.to_vec())
    }

    /// A key that takes `bytes` without copying them.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyKey`] when there are none.
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self, Error> {
        let bytes = Zeroizing::new(bytes);
        if bytes.is_empty() {
            return Err(Error::EmptyKey);
        }
        Ok(Self(bytes))
    }

    /// A key of [`GENERATED_KEY_BYTES`] bytes from the operating system's generator.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when the generator fails.
    pub fn generate() -> Result<Self, Error> {
        Self::generate_with(&crate::random())
    }

    /// A key of [`GENERATED_KEY_BYTES`] bytes from `random`, which must be cryptographically
    /// secure.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when the generator fails.
    pub fn generate_with(random: &Random) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new(alloc::vec![0u8; GENERATED_KEY_BYTES]);
        random.fill(&mut bytes).map_err(|_| Error::Random)?;
        Self::from_vec(core::mem::take(&mut *bytes))
    }

    /// How many bytes the key has: never none.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.0.len()
    }

    /// The key's bytes: the secret itself. Keep them as the key is kept.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The id every holder of this key has: `sha256:` and the hex SHA-256 of
    /// `HMAC-SHA256(key, "coqui-peer-psk v1 key id")`. It names the key, not a machine, and it
    /// does not show the key; whoever sees it can still test guesses at a weak key, as they can
    /// with any proof seen on the wire.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        let tag = Zeroizing::new(proof::mac(self, &[KEY_ID_LABEL]));
        PeerId::of(&*tag)
    }

    /// The id of this key used for `purpose`. With no purpose it is [`peer_id`](Self::peer_id);
    /// with one it is `sha256:` and the hex SHA-256 of `HMAC-SHA256(key, "coqui-peer-psk v1
    /// purpose id" || u32 length || purpose)`, so one key used for two purposes is two peers, and
    /// the id a [`Psk`](crate::Psk) with a purpose reports is not the id of the bare key.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a purpose of 4 GiB or more.
    pub fn peer_id_for(&self, purpose: &[u8]) -> Result<PeerId, Error> {
        if purpose.is_empty() {
            return Ok(self.peer_id());
        }
        let length = checked_len(purpose.len())?.to_be_bytes();
        let tag = Zeroizing::new(proof::mac(self, &[PURPOSE_ID_LABEL, &length, purpose]));
        Ok(PeerId::of(&*tag))
    }
}

impl fmt::Debug for PskKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PskKey(<redacted>)")
    }
}

// The bytes are in a `Zeroizing`, which clears them on drop. There is no public `Zeroize`: it would
// empty the key, and a key is never empty.
impl ZeroizeOnDrop for PskKey {}

#[cfg(test)]
impl PskKey {
    /// A key with no bytes, which no public constructor makes.
    pub(crate) fn empty_for_test() -> Self {
        Self(Zeroizing::new(Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::PskKey;

    // The bytes are in a `Zeroizing`: a marker trait on the key alone would not say so.
    #[test]
    fn the_bytes_are_held_in_a_zeroizing_vector() {
        fn zeroizing(_: &Zeroizing<Vec<u8>>) {}
        let key = PskKey::new(b"k").unwrap();
        zeroizing(&key.0);
    }
}
