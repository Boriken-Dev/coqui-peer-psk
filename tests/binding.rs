//! A purpose and a channel binding: both ends must agree, and a run with neither is guatiao's.

mod common;

use coqui_peer::{Handshake, Method};
use coqui_peer_psk::{Error, Psk};

use common::{builder, method, run_handshakes, strong_key};

fn with_purpose(key: &coqui_peer_psk::PskKey, purpose: &[u8]) -> Psk {
    builder(key).purpose(purpose).build().unwrap()
}

#[test]
fn the_same_purpose_on_both_ends_succeeds_and_another_is_refused() {
    let key = strong_key();
    let same = |a: &[u8], b: &[u8]| {
        run_handshakes(
            with_purpose(&key, a).initiate().unwrap(),
            with_purpose(&key, b).respond(None).unwrap(),
            |_, message| message,
        )
    };
    let result = same(b"example.org file sync", b"example.org file sync");
    assert!(result.dialer.is_ok() && result.listener.is_ok());

    let result = same(b"example.org file sync", b"example.org chat");
    assert!(matches!(result.dialer, Err(Error::BadProof)));
    // The client refused the server's proof first, so the server never saw message 3.
    assert_eq!(result.messages.len(), 2);

    // A purpose on one end only.
    let result = same(b"example.org file sync", b"");
    assert!(matches!(result.dialer, Err(Error::BadProof)));
    let result = same(b"", b"example.org file sync");
    assert!(matches!(result.dialer, Err(Error::BadProof)));
}

#[test]
fn a_purpose_that_is_a_prefix_of_another_is_another_purpose() {
    let key = strong_key();
    let result = run_handshakes(
        with_purpose(&key, b"ab").initiate().unwrap(),
        with_purpose(&key, b"abc").respond(None).unwrap(),
        |_, message| message,
    );
    assert!(matches!(result.dialer, Err(Error::BadProof)));
}

fn bound_run(a: Option<&[u8]>, b: Option<&[u8]>) -> common::Run {
    let key = strong_key();
    let bind = |handshake: coqui_peer_psk::PskHandshake, value: Option<&[u8]>| match value {
        Some(value) => handshake.bind(value).unwrap(),
        None => handshake,
    };
    run_handshakes(
        bind(method(&key).initiate().unwrap(), a),
        bind(method(&key).respond(None).unwrap(), b),
        |_, message| message,
    )
}

#[test]
fn the_same_binding_succeeds_and_reports_it() {
    let result = bound_run(Some(b"exporter value"), Some(b"exporter value"));
    assert!(result.dialer.as_ref().unwrap().session.bound);
    assert!(result.listener.as_ref().unwrap().session.bound);
}

#[test]
fn a_different_binding_is_refused_as_a_relay_between_two_channels_would_cause() {
    let result = bound_run(Some(b"channel one"), Some(b"channel two"));
    assert!(matches!(result.dialer, Err(Error::BadProof)));
    assert_eq!(result.messages.len(), 2);
}

#[test]
fn a_binding_on_one_end_only_is_refused() {
    assert!(matches!(
        bound_run(Some(b"channel"), None).dialer,
        Err(Error::BadProof)
    ));
    assert!(matches!(
        bound_run(None, Some(b"channel")).dialer,
        Err(Error::BadProof)
    ));
}

#[test]
fn an_empty_binding_is_none_and_a_present_one_is_never_taken_for_none() {
    let result = bound_run(Some(b""), None);
    assert!(result.dialer.as_ref().is_ok_and(|e| !e.session.bound));
    assert!(result.listener.is_ok());
    let result = bound_run(Some(&[0, 0, 0, 0]), None);
    assert!(matches!(result.dialer, Err(Error::BadProof)));
}

#[test]
fn a_binding_and_a_purpose_are_not_interchangeable() {
    // The same bytes as a purpose on one end and a binding on the other: the encodings differ.
    let key = strong_key();
    let result = run_handshakes(
        with_purpose(&key, b"same bytes").initiate().unwrap(),
        method(&key)
            .respond(None)
            .unwrap()
            .bind(b"same bytes")
            .unwrap(),
        |_, message| message,
    );
    assert!(matches!(result.dialer, Err(Error::BadProof)));
}

#[test]
fn the_binding_belongs_to_one_handshake_not_to_the_method() {
    let key = strong_key();
    let (client, server) = (method(&key), method(&key));
    let one = run_handshakes(
        client.initiate().unwrap().bind(b"one").unwrap(),
        server.respond(None).unwrap().bind(b"one").unwrap(),
        |_, message| message,
    );
    let two = run_handshakes(
        client.initiate().unwrap().bind(b"two").unwrap(),
        server.respond(None).unwrap().bind(b"two").unwrap(),
        |_, message| message,
    );
    let none = run_handshakes(
        client.initiate().unwrap(),
        server.respond(None).unwrap(),
        |_, message| message,
    );
    assert!(one.dialer.unwrap().session.bound);
    assert!(two.dialer.unwrap().session.bound);
    assert!(!none.dialer.unwrap().session.bound);
}

#[test]
fn bind_is_refused_once_the_first_message_has_been_received() {
    let key = strong_key();
    let mut dialing = method(&key).initiate().unwrap();
    let first = dialing.transmit().unwrap().unwrap();
    let mut listening = method(&key).respond(None).unwrap();
    listening.receive(&first).unwrap();
    assert!(matches!(listening.bind(b"late"), Err(Error::State)));

    let mut listening = method(&key).respond(None).unwrap();
    listening.receive(&first).unwrap();
    let answer = listening.transmit().unwrap().unwrap();
    dialing.receive(&answer).unwrap();
    assert!(matches!(dialing.bind(b"late"), Err(Error::State)));
}

#[test]
fn a_bound_run_that_fails_refuses_to_be_bound_afterwards() {
    let key = strong_key();
    let mut failed = method(&key).initiate().unwrap();
    let _ = failed.receive(&[]);
    assert!(matches!(failed.bind(b"x"), Err(Error::State)));
}

#[test]
fn a_purpose_is_readable_and_empty_by_default() {
    let key = strong_key();
    assert!(method(&key).purpose().is_empty());
    assert_eq!(with_purpose(&key, b"p").purpose(), b"p");
}
