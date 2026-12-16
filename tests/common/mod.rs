//! What the test files share: keys, a fixed random source, an in-memory transport and a stepping
//! driver.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::io;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};

use coqui_peer::{Established, Handshake, MessageTransport, Method, Random};
use coqui_peer_psk::{Error, Plaintext, Profile, Psk, PskBuilder, PskHandshake, PskKey};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "odd hex");
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}

/// A key of `bytes`, whatever their number.
pub fn key(bytes: &[u8]) -> PskKey {
    PskKey::new(bytes).unwrap()
}

/// A random key of the default profile's length or more.
pub fn strong_key() -> PskKey {
    PskKey::generate().unwrap()
}

/// The profile that accepts a key of any length.
pub fn lenient() -> Profile {
    let mut profile = Profile::named("lenient");
    profile.min_key_bytes = 1;
    profile
}

/// A builder for `key` under the lenient profile.
pub fn builder(key: &PskKey) -> PskBuilder {
    Psk::builder(key.clone()).profile(lenient())
}

pub fn method(key: &PskKey) -> Psk {
    builder(key).build().unwrap()
}

/// A random source that hands out `values` in order, one per call, each of the length asked.
pub fn fixed(values: &[&[u8]]) -> Random {
    let queue: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(
        values.iter().map(|value| value.to_vec()).collect(),
    ));
    Random::from_fn(move |out| {
        let value = queue
            .lock()
            .unwrap()
            .pop_front()
            .expect("a fixed value is left");
        assert_eq!(
            value.len(),
            out.len(),
            "the fixed value has the length asked"
        );
        out.copy_from_slice(&value);
        Ok(())
    })
}

pub struct Pipe(pub Sender<Vec<u8>>, pub Receiver<Vec<u8>>);

impl MessageTransport for Pipe {
    fn send(&mut self, message: &[u8]) -> io::Result<()> {
        self.0
            .send(message.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.1
            .recv()
            .map_err(|_| io::ErrorKind::UnexpectedEof.into())
    }
}

/// Two ends of an in-memory message transport.
pub fn pipes() -> (Pipe, Pipe) {
    let ((to_server, at_server), (to_client, at_client)) = (channel(), channel());
    (Pipe(to_server, at_client), Pipe(to_client, at_server))
}

/// What each side of a run ended in.
#[derive(Debug)]
pub struct Run {
    pub dialer: Result<Established<Plaintext>, Error>,
    pub listener: Result<Established<Plaintext>, Error>,
    /// Every message that crossed, in order, as the receiver got it (after `tamper`).
    pub messages: Vec<Vec<u8>>,
}

/// Runs both sides in memory, message by message.
pub fn run(client: &Psk, server: &Psk) -> Run {
    run_handshakes(
        client.initiate().unwrap(),
        server.respond(None).unwrap(),
        |_, message| message,
    )
}

/// Like [`run`] with a hook that may change each message in flight: its arguments are the index of
/// the message (0 to 2) and the message. A side that stopped because the other failed reports
/// [`Error::State`] if it never finished.
pub fn run_handshakes(
    mut dialing: PskHandshake,
    mut listening: PskHandshake,
    mut tamper: impl FnMut(usize, Vec<u8>) -> Vec<u8>,
) -> Run {
    let mut messages = Vec::new();
    let mut dialer_error = None;
    let mut listener_error = None;
    'exchange: loop {
        let mut moved = false;
        while let Some(message) = dialing.transmit().ok().flatten() {
            moved = true;
            let message = tamper(messages.len(), message);
            messages.push(message.clone());
            if let Err(error) = listening.receive(&message) {
                listener_error = Some(error);
                break 'exchange;
            }
        }
        while let Some(message) = listening.transmit().ok().flatten() {
            moved = true;
            let message = tamper(messages.len(), message);
            messages.push(message.clone());
            if let Err(error) = dialing.receive(&message) {
                dialer_error = Some(error);
                break 'exchange;
            }
        }
        if !moved || (dialing.is_complete() && listening.is_complete()) {
            break;
        }
    }
    Run {
        dialer: dialer_error.map_or_else(|| dialing.finish(), Err),
        listener: listener_error.map_or_else(|| listening.finish(), Err),
        messages,
    }
}

/// A fresh server handshake, and the three messages a client would send it, for tests that feed
/// messages by hand.
pub fn server_of(key: &PskKey) -> PskHandshake {
    method(key).respond(None).unwrap()
}

/// The first message of a client of `key`.
pub fn offer(key: &PskKey) -> Vec<u8> {
    method(key)
        .initiate()
        .unwrap()
        .transmit()
        .unwrap()
        .expect("the client's first message is ready")
}
