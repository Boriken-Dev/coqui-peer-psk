//! A connection redirected to the dialing host's own listener (a "Selfie" reflection): both ends
//! hold the one key, so both proofs hold unless something names the server.

mod common;

use coqui_peer::{Handshake, Method};
use coqui_peer_psk::Error;

use common::{builder, fixed, run_handshakes, strong_key};

#[test]
fn a_method_refuses_an_offer_from_its_own_client() {
    let key = strong_key();
    let psk = builder(&key).build().unwrap();
    // The host dials, and the connection comes back to its own listener.
    let mut dialing = psk.initiate().unwrap();
    let mut listening = psk.respond(None).unwrap();
    let offer = dialing.transmit().unwrap().unwrap();
    assert!(matches!(listening.receive(&offer), Err(Error::Malformed)));
    assert!(matches!(listening.transmit(), Err(Error::State)));
}

#[test]
fn the_guard_covers_the_whole_run_and_ends_with_the_client() {
    let nonce = [0x33u8; 16];
    let key = strong_key();
    let psk = builder(&key)
        .random(fixed(&[&nonce, &nonce]))
        .build()
        .unwrap();
    let mut dialing = psk.initiate().unwrap();
    let offer = dialing.transmit().unwrap().unwrap();
    let mut listening = psk.respond(None).unwrap();
    assert!(matches!(listening.receive(&offer), Err(Error::Malformed)));
    // The client that sent it is gone, so the same bytes are an offer from elsewhere.
    drop(dialing);
    let mut listening = psk.respond(None).unwrap();
    listening.receive(&offer).unwrap();
}

#[test]
fn another_method_with_the_same_key_is_not_guarded_and_the_servers_name_refuses_it() {
    // The guard is in process: it cannot see a listener of another process. The server's name in
    // the purpose, set by each server and by each client for the server it means, does.
    let key = strong_key();
    let dialer = builder(&key).purpose(&b"server-b"[..]).build().unwrap();
    let own_listener = builder(&key).purpose(&b"server-a"[..]).build().unwrap();
    let result = run_handshakes(
        dialer.initiate().unwrap(),
        own_listener.respond(None).unwrap(),
        |_, message| message,
    );
    assert!(matches!(result.dialer, Err(Error::BadProof)));
    assert_eq!(result.messages.len(), 2, "the client proved nothing");

    // Without names, the reflection succeeds: that is the case the name is for.
    let (dialer, own_listener) = (
        builder(&key).build().unwrap(),
        builder(&key).build().unwrap(),
    );
    let result = run_handshakes(
        dialer.initiate().unwrap(),
        own_listener.respond(None).unwrap(),
        |_, message| message,
    );
    assert!(result.dialer.is_ok() && result.listener.is_ok());
}
