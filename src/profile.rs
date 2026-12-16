use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::error::Error;
use crate::key::PskKey;

/// What happens to a key that a [`Profile`] does not accept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum OnOutside {
    /// [`PskBuilder::build`](crate::PskBuilder::build) fails with [`Error::OutsideProfile`].
    #[default]
    Refuse,
    /// The method is built, and [`Plaintext::outside`](crate::Plaintext::outside) lists what was
    /// outside, for the host to judge.
    Report,
}

/// A value compared against a [`Profile`] and found outside it, as data.
///
/// `Display` reads `outside profile P: S is V; P accepts R`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Outside {
    /// The profile's name.
    pub profile: String,
    /// The setting of the profile: `key_bytes`.
    pub setting: &'static str,
    /// What the key has, as text: a byte count.
    pub value: String,
    /// What the profile accepts, as text: `at least N`.
    pub accepts: String,
}

impl fmt::Display for Outside {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "outside profile {}: {} is {}; {} accepts {}",
            self.profile, self.setting, self.value, self.profile, self.accepts
        )
    }
}

impl core::error::Error for Outside {}

/// Which keys a side accepts as its own: named data a person edits, and what happens to a key
/// outside it.
///
/// The default profile asks for 16 bytes. `min_key_bytes` measures length, **not entropy**: a
/// passphrase of 16 characters passes it and can be guessed offline from one run, or from the
/// key's id. Use random keys only ([`PskKey::generate`]); for a secret a person types, use
/// `coqui-peer`'s PAKE pairing. A key of any length except none is a profile away:
///
/// ```
/// use coqui_peer_psk::{Profile, PskKey};
///
/// let mut profile = Profile::named("short keys");
/// profile.min_key_bytes = 1;
/// assert!(profile.check_key(&PskKey::new(b"test-key")?)?.is_none());
/// # Ok::<(), coqui_peer_psk::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Profile {
    /// The name a report of a value outside the profile carries.
    pub name: String,
    /// The fewest bytes of key accepted. A key is never empty, whatever this says.
    pub min_key_bytes: usize,
    /// What a key outside the profile does.
    pub on_outside: OnOutside,
}

/// The fewest key bytes the default profile accepts.
pub const DEFAULT_MIN_KEY_BYTES: usize = 16;

impl Default for Profile {
    fn default() -> Self {
        Self {
            name: "default".to_owned(),
            min_key_bytes: DEFAULT_MIN_KEY_BYTES,
            on_outside: OnOutside::Refuse,
        }
    }
}

impl Profile {
    /// The default profile under another name.
    #[must_use]
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    /// Compares `key` with the profile: `None` when it is accepted, the value outside it as data
    /// when the profile reports, [`Error::OutsideProfile`] when it refuses.
    ///
    /// # Errors
    ///
    /// [`Error::OutsideProfile`] under [`OnOutside::Refuse`]. [`Error::EmptyKey`] for a key with no
    /// bytes, whatever the profile says.
    pub fn check_key(&self, key: &PskKey) -> Result<Option<Outside>, Error> {
        // A key with no bytes makes a proof anyone can compute: no profile admits it, however it is
        // edited.
        if key.byte_len() == 0 {
            return Err(Error::EmptyKey);
        }
        if key.byte_len() >= self.min_key_bytes {
            return Ok(None);
        }
        let outside = Outside {
            profile: self.name.clone(),
            setting: "key_bytes",
            value: key.byte_len().to_string(),
            accepts: alloc::format!("at least {}", self.min_key_bytes),
        };
        match self.on_outside {
            OnOutside::Refuse => Err(Error::OutsideProfile(outside)),
            OnOutside::Report => Ok(Some(outside)),
        }
    }

    pub(crate) fn outside(&self, key: &PskKey) -> Result<Vec<Outside>, Error> {
        Ok(self.check_key(key)?.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::{OnOutside, Profile};
    use crate::error::Error;
    use crate::key::PskKey;

    // No public constructor makes an empty key; this one is for the case the check exists for.
    #[test]
    fn no_profile_admits_a_key_with_no_bytes() {
        let empty = PskKey::empty_for_test();
        for on_outside in [OnOutside::Refuse, OnOutside::Report] {
            for min_key_bytes in [0, 1, 16] {
                let profile = Profile {
                    min_key_bytes,
                    on_outside,
                    ..Profile::default()
                };
                assert!(
                    matches!(profile.check_key(&empty), Err(Error::EmptyKey)),
                    "{on_outside:?} {min_key_bytes}"
                );
            }
        }
    }
}
