//! Mutual authentication, refusals in both roles, a proof that does not hold, replay and
//! reflection, and what the handshake does with a message that is not one.

mod common;

use std::net::{TcpListener, TcpStream};
use std::thread;

use coqui_peer::{Handshake, Method, drive_messages, drive_stream};
use coqui_peer_psk::{Error, MAX_HANDSHAKE_MESSAGE, Side, client_proof, server_proof};

use common::{builder, fixed, method, offer, pipes, run, run_handshakes, server_of, strong_key};

const NONCE_C: [u8; 16] = [0x41; 16];
const NONCE_S: [u8; 16] = [0x42; 16];

fn message(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![1, tag];
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

#[test]
fn two_peers_with_one_key_authenticate_each_other() {
    let key = strong_key();
    let result = run(&method(&key), &method(&key));
    let (dialer, listener) = (result.dialer.unwrap(), result.listener.unwrap());
    assert_eq!(dialer.peer, key.peer_id());
    assert_eq!(listener.peer, key.peer_id());
    assert!(dialer.key.is_none() && listener.key.is_none());
    assert!(!dialer.session.bound && dialer.session.outside.is_empty());
    let sizes: Vec<usize> = result.messages.iter().map(Vec::len).collect();
    assert_eq!(sizes, [18, 50, 34]);
    assert_eq!(*sizes.iter().max().unwrap(), MAX_HANDSHAKE_MESSAGE);
}

#[test]
fn the_method_is_named_psk_and_frames_messages() {
    let psk = method(&strong_key());
    assert_eq!(psk.name(), "psk");
    assert_eq!(
        psk.initiate().unwrap().framing(),
        coqui_peer::Framing::Message
    );
    assert_eq!(
        psk.respond(None).unwrap().framing(),
        coqui_peer::Framing::Message
    );
}

#[test]
fn it_runs_over_a_message_transport() {
    let key = strong_key();
    let (mut near, mut far) = pipes();
    let server = method(&key);
    let serving = thread::spawn(move || drive_messages(server.respond(None).unwrap(), &mut far));
    let client = drive_messages(method(&key).initiate().unwrap(), &mut near).unwrap();
    let server = serving.join().unwrap().unwrap();
    assert_eq!(client.peer, server.peer);
}

#[test]
fn it_runs_over_a_stream_with_length_prefixed_messages() {
    let key = strong_key();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = method(&key);
    let serving = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        drive_stream(server.respond(None).unwrap(), &mut stream)
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let client = drive_stream(method(&key).initiate().unwrap(), &mut stream).unwrap();
    assert_eq!(client.peer, serving.join().unwrap().unwrap().peer);
}

#[test]
fn a_wrong_key_is_refused_by_the_client_before_it_proves_itself() {
    let (right, wrong) = (strong_key(), strong_key());
    let result = run(&method(&wrong), &method(&right));
    assert!(matches!(result.dialer, Err(Error::BadProof)));
    // The server sent its proof (message 2), and the client sent nothing back.
    assert_eq!(result.messages.len(), 2);
    assert!(result.listener.is_err(), "the server never finished");
}

#[test]
fn a_wrong_key_is_refused_by_the_server() {
    // A client that holds the server's proof check can only fail at the server by presenting a
    // wrong proof of its own: make the client accept any server proof by giving the server the
    // client's key for message 2 only, then the server judges message 3.
    let (key, other) = (strong_key(), strong_key());
    let client = method(&key);
    let server = method(&other);
    let mut dialing = client.initiate().unwrap();
    let mut listening = server.respond(None).unwrap();
    let first = dialing.transmit().unwrap().unwrap();
    listening.receive(&first).unwrap();
    // Replace the server's answer by one the client's key makes, so the client goes on.
    let answer = listening.transmit().unwrap().unwrap();
    let mut forged = answer[..2 + 16].to_vec();
    let (c, s): ([u8; 16], [u8; 16]) = (
        first[2..].try_into().unwrap(),
        answer[2..18].try_into().unwrap(),
    );
    forged.extend_from_slice(&server_proof(&key, &c, &s));
    dialing.receive(&forged).unwrap();
    let confirm = dialing.transmit().unwrap().unwrap();
    assert!(matches!(listening.receive(&confirm), Err(Error::BadProof)));
    assert!(listening.finish().is_err());
}

#[test]
fn a_bad_proof_is_final_for_either_role() {
    let key = strong_key();
    let mut listening = server_of(&key);
    listening.receive(&offer(&key)).unwrap();
    let _ = listening.transmit().unwrap();
    let mut bad = message(3, &[&[0u8; 32]]);
    assert!(matches!(listening.receive(&bad), Err(Error::BadProof)));
    // A later message, even the right one, is refused, and nothing is sent.
    assert!(matches!(listening.transmit(), Err(Error::State)));
    bad = message(3, &[&client_proof(&key, &[0; 16], &[0; 16])]);
    assert!(matches!(listening.receive(&bad), Err(Error::State)));
    assert!(matches!(listening.finish(), Err(Error::State)));

    let mut dialing = method(&key).initiate().unwrap();
    let first = dialing.transmit().unwrap().unwrap();
    let answer = message(2, &[&NONCE_S, &[0u8; 32]]);
    assert_ne!(first[2..], NONCE_S);
    assert!(matches!(dialing.receive(&answer), Err(Error::BadProof)));
    assert!(matches!(dialing.transmit(), Err(Error::State)));
    assert!(matches!(dialing.receive(&answer), Err(Error::State)));
    assert!(matches!(dialing.finish(), Err(Error::State)));
}

#[test]
fn a_bad_proof_does_not_leave_a_queued_message_behind() {
    // The client's first message is still queued when the answer arrives: a refused answer clears
    // what was queued, and no message leaves after it.
    let key = strong_key();
    let mut dialing = method(&key).initiate().unwrap();
    let answer = message(2, &[&NONCE_S, &[0u8; 32]]);
    assert!(matches!(dialing.receive(&answer), Err(Error::BadProof)));
    assert!(matches!(dialing.transmit(), Err(Error::State)));
}

#[test]
fn every_flipped_bit_of_every_message_fails_the_run() {
    let key = strong_key();
    let clean = run(&method(&key), &method(&key));
    assert!(clean.dialer.is_ok() && clean.listener.is_ok());
    for (index, message) in clean.messages.iter().enumerate() {
        for byte in 0..message.len() {
            let result = run_handshakes(
                method(&key).initiate().unwrap(),
                method(&key).respond(None).unwrap(),
                |at, sent| {
                    let mut sent = sent;
                    if at == index {
                        sent[byte] ^= 0x01;
                    }
                    sent
                },
            );
            // A flip in the client's nonce (message 1) changes what the server proves over, so the
            // client refuses the answer; every other flip is refused where it lands.
            assert!(
                result.dialer.is_err() || result.listener.is_err(),
                "message {index}, byte {byte}"
            );
        }
    }
}

#[test]
fn a_recorded_run_does_not_replay_to_a_new_server() {
    let key = strong_key();
    let recorded = run(&method(&key), &method(&key)).messages;
    let mut fresh = server_of(&key);
    // Message 1 is accepted (it is only a nonce), the server answers with a new nonce, and the
    // recorded message 3 does not hold for it.
    fresh.receive(&recorded[0]).unwrap();
    let answer = fresh.transmit().unwrap().unwrap();
    assert_ne!(answer, recorded[1]);
    assert!(matches!(fresh.receive(&recorded[2]), Err(Error::BadProof)));
}

#[test]
fn a_recorded_answer_does_not_replay_to_a_new_client() {
    let key = strong_key();
    let recorded = run(&method(&key), &method(&key)).messages;
    let mut fresh = method(&key).initiate().unwrap();
    assert!(matches!(fresh.receive(&recorded[1]), Err(Error::BadProof)));
}

#[test]
fn a_recorded_answer_replays_only_to_the_client_that_sent_that_nonce() {
    // With a client nonce that repeats, the recorded answer holds: a client must draw a fresh
    // nonce, which is why the random source must be secure.
    let key = strong_key();
    let repeating = || builder(&key).random(fixed(&[&NONCE_C])).build().unwrap();
    let server = builder(&key).random(fixed(&[&NONCE_S])).build().unwrap();
    let recorded = run(&repeating(), &server).messages;
    let mut again = repeating().initiate().unwrap();
    assert_eq!(again.transmit().unwrap().unwrap(), recorded[0]);
    again.receive(&recorded[1]).unwrap();
    assert_eq!(again.transmit().unwrap().unwrap(), recorded[2]);
}

#[test]
fn a_clients_first_message_reflected_to_it_is_refused() {
    let key = strong_key();
    let mut dialing = method(&key).initiate().unwrap();
    let first = dialing.transmit().unwrap().unwrap();
    assert!(matches!(dialing.receive(&first), Err(Error::Malformed)));
}

#[test]
fn a_servers_answer_reflected_to_it_is_refused() {
    let key = strong_key();
    let mut listening = server_of(&key);
    listening.receive(&offer(&key)).unwrap();
    let answer = listening.transmit().unwrap().unwrap();
    assert!(matches!(listening.receive(&answer), Err(Error::Malformed)));
}

#[test]
fn the_servers_proof_does_not_stand_for_the_clients_or_the_other_way() {
    let key = strong_key();
    // The client's proof offered as the server's.
    let mut dialing = method(&key).initiate().unwrap();
    let first = dialing.transmit().unwrap().unwrap();
    let c: [u8; 16] = first[2..].try_into().unwrap();
    let answer = message(2, &[&NONCE_S, &client_proof(&key, &c, &NONCE_S)]);
    assert!(matches!(dialing.receive(&answer), Err(Error::BadProof)));

    // The server's proof offered as the client's.
    let mut listening = server_of(&key);
    listening.receive(&first).unwrap();
    let answer = listening.transmit().unwrap().unwrap();
    let s: [u8; 16] = answer[2..18].try_into().unwrap();
    let confirm = message(3, &[&server_proof(&key, &c, &s)]);
    assert!(matches!(listening.receive(&confirm), Err(Error::BadProof)));
}

#[test]
fn a_server_that_repeats_the_clients_nonce_is_refused() {
    let key = strong_key();
    let client = builder(&key).random(fixed(&[&NONCE_C])).build().unwrap();
    let mut dialing = client.initiate().unwrap();
    // Even a proof that would hold: the nonce is the client's own.
    let answer = message(2, &[&NONCE_C, &server_proof(&key, &NONCE_C, &NONCE_C)]);
    assert!(matches!(dialing.receive(&answer), Err(Error::Malformed)));
}

#[test]
fn a_message_that_is_not_a_message_is_refused() {
    let key = strong_key();
    let good_offer = offer(&key);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("one byte", vec![1]),
        ("a header only", vec![1, 1]),
        ("a short nonce", good_offer[..17].to_vec()),
        ("a long nonce", message(1, &[&[0u8; 17]])),
        ("trailing bytes", message(1, &[&NONCE_C, &[0]])),
        ("another version", [vec![2, 1], NONCE_C.to_vec()].concat()),
        ("version zero", [vec![0, 1], NONCE_C.to_vec()].concat()),
        ("another tag", message(4, &[&NONCE_C])),
        ("tag zero", message(0, &[&NONCE_C])),
        ("a server's message", message(2, &[&NONCE_C, &[0u8; 32]])),
        ("a client's proof", message(3, &[&[0u8; 32]])),
        ("larger than any", vec![1; MAX_HANDSHAKE_MESSAGE + 1]),
        ("a megabyte", vec![1; 1 << 20]),
    ];
    for (name, case) in cases {
        let mut listening = server_of(&key);
        assert!(
            matches!(listening.receive(&case), Err(Error::Malformed)),
            "message 1 as a server: {name}"
        );
        assert!(matches!(listening.transmit(), Err(Error::State)), "{name}");
    }
}

#[test]
fn an_answer_and_a_confirmation_that_are_not_messages_are_refused() {
    let key = strong_key();
    let good_answer = message(2, &[&NONCE_S, &[0u8; 32]]);
    let answers: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("a header only", vec![1, 2]),
        ("no proof", message(2, &[&NONCE_S])),
        (
            "a short proof",
            good_answer[..good_answer.len() - 1].to_vec(),
        ),
        ("trailing bytes", [good_answer.clone(), vec![0]].concat()),
        (
            "another version",
            [vec![9], good_answer[1..].to_vec()].concat(),
        ),
        ("another tag", message(1, &[&NONCE_S, &[0u8; 32]])),
        ("larger than any", vec![1; MAX_HANDSHAKE_MESSAGE + 1]),
    ];
    for (name, case) in answers {
        let mut dialing = method(&key).initiate().unwrap();
        assert!(
            matches!(dialing.receive(&case), Err(Error::Malformed)),
            "message 2: {name}"
        );
    }
    let confirms: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("no proof", vec![1, 3]),
        ("a short proof", message(3, &[&[0u8; 31]])),
        ("a long proof", message(3, &[&[0u8; 33]])),
        ("another tag", message(2, &[&[0u8; 32]])),
        ("larger than any", vec![1; MAX_HANDSHAKE_MESSAGE + 1]),
    ];
    for (name, case) in confirms {
        let mut listening = server_of(&key);
        listening.receive(&offer(&key)).unwrap();
        assert!(
            matches!(listening.receive(&case), Err(Error::Malformed)),
            "message 3: {name}"
        );
    }
}

#[test]
fn a_message_out_of_its_place_is_refused() {
    let key = strong_key();
    let mut dialing = method(&key).initiate().unwrap();
    // A client waits for an answer, not for another offer.
    assert!(matches!(
        dialing.receive(&offer(&key)),
        Err(Error::Malformed)
    ));

    let mut listening = server_of(&key);
    // A server waits for an offer, not for a confirmation.
    assert!(matches!(
        listening.receive(&message(3, &[&[0u8; 32]])),
        Err(Error::Malformed)
    ));
}

#[test]
fn finish_before_the_end_is_refused() {
    let key = strong_key();
    assert!(matches!(
        method(&key).initiate().unwrap().finish(),
        Err(Error::State)
    ));
    assert!(matches!(server_of(&key).finish(), Err(Error::State)));
    // The client's confirmation is queued: the client is complete once it is sent.
    let mut dialing = method(&key).initiate().unwrap();
    let first = dialing.transmit().unwrap().unwrap();
    let mut listening = server_of(&key);
    listening.receive(&first).unwrap();
    dialing
        .receive(&listening.transmit().unwrap().unwrap())
        .unwrap();
    assert!(!dialing.is_complete(), "message 3 is still queued");
    assert!(matches!(dialing.finish(), Err(Error::State)));
}

#[test]
fn a_server_answers_any_client_and_proves_only_to_its_own_key() {
    // Whoever sends message 1 gets an answer: the proof in it holds only for the key.
    let (key, stranger) = (strong_key(), strong_key());
    let mut listening = server_of(&key);
    let first = offer(&stranger);
    listening.receive(&first).unwrap();
    let answer = listening.transmit().unwrap().unwrap();
    let c: [u8; 16] = first[2..].try_into().unwrap();
    let s: [u8; 16] = answer[2..18].try_into().unwrap();
    assert!(coqui_peer_psk::verify(
        Side::Server,
        &key,
        &c,
        &s,
        &answer[18..]
    ));
    assert!(!coqui_peer_psk::verify(
        Side::Server,
        &stranger,
        &c,
        &s,
        &answer[18..]
    ));
}
