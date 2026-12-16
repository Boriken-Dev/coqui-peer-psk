use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use coqui_peer::{Established, Framing, Handshake, Method, Random};

use crate::error::Error;
use crate::key::PskKey;
use crate::profile::{Outside, Profile};
use crate::proof::{NONCE_LEN, Side, checked_len, run_proof, verify_run};
use crate::wire::{ANSWER, CONFIRM, OFFER, message, read_answer, read_confirm, read_offer};

/// The method name: the `<method>` of `coqui-peer-<method>`.
pub const METHOD: &str = "psk";

/// The operating system's generator as a [`Random`].
#[must_use]
pub fn random() -> Random {
    Random::from_fn(|out| getrandom::fill(out).map_err(|_| coqui_peer::Error::Random))
}

/// What a completed run of the pre-shared-key method yields: the proof that the peer holds the
/// key, and nothing that protects what follows.
///
/// This method encrypts nothing and adds no session key; [`Established::key`] is `None` because a
/// pre-shared key has no public key material to hand to a trust store. This type is what says that
/// nothing is protected: everything the caller sends after the handshake travels as it chooses to
/// send it. Without a [binding](PskHandshake::bind), a party carrying the connection can forward
/// both sides' messages unchanged and then speak for either, and with one it can still read and
/// change everything after them. Run it under an encrypted transport, bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Plaintext {
    /// What the key was outside the [`Profile`], when the profile reports and does not refuse.
    /// Empty otherwise.
    pub outside: Vec<Outside>,
    /// Whether the run was bound to a channel, with [`PskHandshake::bind`]. An empty binding is
    /// none. A caller that needs the run bound checks this.
    pub bound: bool,
}

struct Config {
    key: PskKey,
    profile: Profile,
    random: Random,
    purpose: Vec<u8>,
    outside: Vec<Outside>,
    id: coqui_peer::PeerId,
    /// The nonces of the client handshakes this method has started and not yet ended.
    outstanding: Mutex<Vec<[u8; NONCE_LEN]>>,
}

impl Config {
    fn outstanding(&self) -> MutexGuard<'_, Vec<[u8; NONCE_LEN]>> {
        self.outstanding
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// A client handshake's nonce in its method's list, until the handshake is dropped.
struct Pending {
    config: Arc<Config>,
    nonce: [u8; NONCE_LEN],
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut list = self.config.outstanding();
        if let Some(at) = list.iter().position(|nonce| *nonce == self.nonce) {
            list.swap_remove(at);
        }
    }
}

/// The pre-shared-key method: a [`PskKey`] and the [`Profile`] it was compared with. Cloning
/// shares it.
///
/// ```
/// use coqui_peer::{Handshake, Method};
/// use coqui_peer_psk::{Psk, PskKey};
///
/// # fn main() -> Result<(), coqui_peer_psk::Error> {
/// let key = PskKey::generate()?;
/// let (client, server) = (Psk::builder(key.clone()).build()?, Psk::builder(key.clone()).build()?);
///
/// let (mut dialing, mut listening) = (client.initiate()?, server.respond(None)?);
/// while !(dialing.is_complete() && listening.is_complete()) {
///     while let Some(message) = dialing.transmit()? {
///         listening.receive(&message)?;
///     }
///     while let Some(message) = listening.transmit()? {
///         dialing.receive(&message)?;
///     }
/// }
/// assert_eq!(dialing.finish()?.peer, key.peer_id());
/// assert_eq!(listening.finish()?.peer, key.peer_id());
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Psk(Arc<Config>);

/// Collects what a method of [`Psk`] needs; [`build`](PskBuilder::build) makes it.
#[must_use]
pub struct PskBuilder {
    key: PskKey,
    profile: Profile,
    random: Option<Random>,
    purpose: Vec<u8>,
}

impl PskBuilder {
    /// What the key is compared against; [`Profile::default`] otherwise.
    pub fn profile(mut self, profile: Profile) -> Self {
        self.profile = profile;
        self
    }

    /// Where nonces come from; the operating system by default. It must be cryptographically
    /// secure: a repeated nonce lets a recorded proof be replayed. A fixed source is for test
    /// vectors.
    pub fn random(mut self, random: Random) -> Self {
        self.random = Some(random);
        self
    }

    /// What this method is for: an application label, mixed into every proof and never sent, so
    /// a proof made for one use does not stand for another (`"example.org file sync"`). Both ends
    /// must give the same bytes, or the run fails with [`Error::BadProof`]. Empty, the default, is
    /// none. **A purpose changes the proof**: the run is no longer guatiao's handshake.
    pub fn purpose(mut self, purpose: impl Into<Vec<u8>>) -> Self {
        self.purpose = purpose.into();
        self
    }

    /// The method.
    ///
    /// # Errors
    ///
    /// [`Error::OutsideProfile`] when the key is outside a profile that refuses,
    /// [`Error::TooLong`] for a purpose of 4 GiB or more.
    pub fn build(self) -> Result<Psk, Error> {
        let id = self.key.peer_id_for(&self.purpose)?;
        let outside = self.profile.outside(&self.key)?;
        Ok(Psk(Arc::new(Config {
            key: self.key,
            profile: self.profile,
            random: self.random.unwrap_or_else(random),
            purpose: self.purpose,
            outside,
            id,
            outstanding: Mutex::new(Vec::new()),
        })))
    }
}

impl fmt::Debug for PskBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PskBuilder")
            .field("key", &self.key)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl Psk {
    /// A builder for the method that proves `key`.
    pub fn builder(key: PskKey) -> PskBuilder {
        PskBuilder {
            key,
            profile: Profile::default(),
            random: None,
            purpose: Vec::new(),
        }
    }

    /// The id both peers have: the key's [`peer_id_for`](PskKey::peer_id_for) the purpose, which is
    /// the key's [`peer_id`](PskKey::peer_id) when there is none.
    #[must_use]
    pub fn peer_id(&self) -> coqui_peer::PeerId {
        self.0.id
    }

    /// The purpose mixed into every proof; empty when there is none.
    #[must_use]
    pub fn purpose(&self) -> &[u8] {
        &self.0.purpose
    }

    /// The profile the key was compared against.
    #[must_use]
    pub fn profile(&self) -> &Profile {
        &self.0.profile
    }
}

impl fmt::Debug for Psk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Psk")
            .field("key", &self.0.key)
            .field("profile", &self.0.profile)
            .finish_non_exhaustive()
    }
}

impl Method for Psk {
    type Handshake = PskHandshake;

    fn name(&self) -> &'static str {
        METHOD
    }

    /// Starts a handshake as the client, the side that dials; its first message is ready to
    /// [`transmit`](Handshake::transmit).
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when the generator fails.
    fn initiate(&self) -> Result<PskHandshake, Error> {
        let client_nonce = nonce(&self.0.random)?;
        self.0.outstanding().push(client_nonce);
        let pending = Pending {
            config: self.0.clone(),
            nonce: client_nonce,
        };
        let mut handshake = PskHandshake::new(
            self.0.clone(),
            State::AwaitAnswer { client_nonce },
            Some(pending),
        );
        handshake
            .outbound
            .push_back(message(OFFER, &[&client_nonce]));
        Ok(handshake)
    }

    /// Starts a handshake as the server, the side that accepts. `source` is not used: whoever
    /// holds the key is admitted, wherever it dials from.
    ///
    /// # Errors
    ///
    /// None: this side has only to wait for a message.
    fn respond(&self, _source: Option<SocketAddr>) -> Result<PskHandshake, Error> {
        Ok(PskHandshake::new(self.0.clone(), State::AwaitOffer, None))
    }
}

fn nonce(random: &Random) -> Result<[u8; NONCE_LEN], Error> {
    let mut nonce = [0u8; NONCE_LEN];
    random.fill(&mut nonce).map_err(|_| Error::Random)?;
    Ok(nonce)
}

enum State {
    AwaitOffer,
    AwaitAnswer {
        client_nonce: [u8; NONCE_LEN],
    },
    AwaitConfirm {
        client_nonce: [u8; NONCE_LEN],
        server_nonce: [u8; NONCE_LEN],
    },
    Done,
    Failed,
}

/// One run of the [`Psk`] method, driven by the caller. `Output` is [`Plaintext`].
pub struct PskHandshake {
    config: Arc<Config>,
    state: State,
    binding: Vec<u8>,
    outbound: VecDeque<Vec<u8>>,
    result: Option<Plaintext>,
    /// Keeps a client's nonce in its method's list while the handshake lives.
    _pending: Option<Pending>,
}

impl PskHandshake {
    fn new(config: Arc<Config>, state: State, pending: Option<Pending>) -> Self {
        Self {
            _pending: pending,
            config,
            state,
            binding: Vec::new(),
            outbound: VecDeque::new(),
            result: None,
        }
    }

    /// Binds this run to `binding`, a value of the transport both ends can read: a TLS exporter
    /// value, or Noise's handshake hash, when each end terminates that channel itself.
    ///
    /// The value is mixed into both proofs and never sent, so two ends holding different values (a
    /// relay joining two channels) fail with [`Error::BadProof`]. Both ends must give the same
    /// bytes, and an empty binding is none. It belongs to this handshake, so one [`Psk`] serves
    /// many channels. **A binding changes the proof**: the run is no longer guatiao's handshake.
    /// Without one the handshake authenticates the key and nothing else: it does not protect the
    /// channel it ran on.
    ///
    /// # Errors
    ///
    /// [`Error::State`] once this side has received its first message, or the answer for a
    /// client: the proofs are fixed by then. [`Error::TooLong`] for 4 GiB or more.
    pub fn bind(mut self, binding: &[u8]) -> Result<Self, Error> {
        if !matches!(self.state, State::AwaitOffer | State::AwaitAnswer { .. }) {
            return Err(Error::State);
        }
        checked_len(binding.len())?;
        self.binding = binding.to_vec();
        Ok(self)
    }

    fn finish_with(&mut self) {
        self.result = Some(Plaintext {
            outside: self.config.outside.clone(),
            bound: !self.binding.is_empty(),
        });
        self.state = State::Done;
    }

    fn step(&mut self, input: &[u8]) -> Result<(), Error> {
        let config = self.config.clone();
        let (key, purpose, binding) = (&config.key, config.purpose.as_slice(), &self.binding);
        match core::mem::replace(&mut self.state, State::Failed) {
            State::AwaitOffer => {
                let client_nonce = read_offer(input)?;
                // An offer carrying the nonce of a client this method has under way came from that
                // client: the connection was sent back to its own host (a "Selfie" reflection).
                if config.outstanding().contains(&client_nonce) {
                    return Err(Error::Malformed);
                }
                let server_nonce = nonce(&config.random)?;
                let proof = run_proof(
                    Side::Server,
                    key,
                    &client_nonce,
                    &server_nonce,
                    purpose,
                    binding,
                )?;
                self.outbound
                    .push_back(message(ANSWER, &[&server_nonce, &proof]));
                self.state = State::AwaitConfirm {
                    client_nonce,
                    server_nonce,
                };
            }
            State::AwaitAnswer { client_nonce } => {
                let (server_nonce, given) = read_answer(input)?;
                // A server nonce equal to the client's is the client's own message sent back; a
                // distinct label would fail its proof, and this keeps the echo from being read as a
                // fresh nonce.
                if server_nonce == client_nonce {
                    return Err(Error::Malformed);
                }
                // The server proves first: no proof of this side's own is made before it holds.
                if !verify_run(
                    Side::Server,
                    key,
                    &client_nonce,
                    &server_nonce,
                    purpose,
                    binding,
                    &given,
                )? {
                    return Err(Error::BadProof);
                }
                let proof = run_proof(
                    Side::Client,
                    key,
                    &client_nonce,
                    &server_nonce,
                    purpose,
                    binding,
                )?;
                self.outbound.push_back(message(CONFIRM, &[&proof]));
                self.finish_with();
            }
            State::AwaitConfirm {
                client_nonce,
                server_nonce,
            } => {
                let given = read_confirm(input)?;
                if !verify_run(
                    Side::Client,
                    key,
                    &client_nonce,
                    &server_nonce,
                    purpose,
                    binding,
                    &given,
                )? {
                    return Err(Error::BadProof);
                }
                self.finish_with();
            }
            State::Done | State::Failed => return Err(Error::State),
        }
        Ok(())
    }
}

impl fmt::Debug for PskHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PskHandshake")
            .field("complete", &self.is_complete())
            .finish_non_exhaustive()
    }
}

impl Handshake for PskHandshake {
    type Output = Plaintext;
    type Error = Error;

    fn framing(&self) -> Framing {
        Framing::Message
    }

    fn receive(&mut self, input: &[u8]) -> Result<(), Error> {
        let result = self.step(input);
        if result.is_err() {
            // Nothing queued for a failed exchange leaves, and no result stays behind.
            self.outbound.clear();
            self.result = None;
        }
        result
    }

    fn transmit(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if matches!(self.state, State::Failed) {
            return Err(Error::State);
        }
        Ok(self.outbound.pop_front())
    }

    fn is_complete(&self) -> bool {
        matches!(self.state, State::Done) && self.outbound.is_empty()
    }

    fn finish(self) -> Result<Established<Plaintext>, Error> {
        if !self.is_complete() {
            return Err(Error::State);
        }
        let session = self.result.ok_or(Error::State)?;
        Ok(Established {
            peer: self.config.id,
            key: None,
            session,
        })
    }
}

#[cfg(test)]
mod tests {
    use coqui_peer::{Handshake, Method};

    use crate::error::Error;
    use crate::key::PskKey;
    use crate::profile::Profile;
    use crate::proof::CLIENT_PROOFS;

    use super::Psk;

    fn method(purpose: &[u8]) -> Psk {
        let profile = Profile {
            min_key_bytes: 1,
            ..Profile::default()
        };
        Psk::builder(PskKey::new(b"k").unwrap())
            .profile(profile)
            .purpose(purpose)
            .build()
            .unwrap()
    }

    fn answer(proof: &[u8; 32]) -> Vec<u8> {
        [&[1, 2][..], &[0x42; 16], proof].concat()
    }

    // The client's proof is never made, not merely never sent, before the server's holds.
    #[test]
    fn the_client_makes_no_proof_of_its_own_before_the_servers_holds() {
        for purpose in [&b""[..], &b"a purpose"[..]] {
            CLIENT_PROOFS.with(|count| count.set(0));
            let mut dialing = method(purpose).initiate().unwrap();
            assert!(matches!(
                dialing.receive(&answer(&[0; 32])),
                Err(Error::BadProof)
            ));
            assert_eq!(CLIENT_PROOFS.with(|count| count.get()), 0);
        }
    }

    #[test]
    fn the_client_makes_its_proof_once_the_servers_holds() {
        for purpose in [&b""[..], &b"a purpose"[..]] {
            CLIENT_PROOFS.with(|count| count.set(0));
            let (client, server) = (method(purpose), method(purpose));
            let mut dialing = client.initiate().unwrap();
            let mut listening = server.respond(None).unwrap();
            listening
                .receive(&dialing.transmit().unwrap().unwrap())
                .unwrap();
            dialing
                .receive(&listening.transmit().unwrap().unwrap())
                .unwrap();
            assert_eq!(CLIENT_PROOFS.with(|count| count.get()), 1);
        }
    }
}
