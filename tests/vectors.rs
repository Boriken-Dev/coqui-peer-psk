//! Recorded values read back: guatiao's proofs, byte for byte, and the exchanges of this crate's
//! wire from fixed nonces, written by Python's `hmac` and not by the code under test.

mod common;

use coqui_peer::{Handshake, Method};
use coqui_peer_psk::{Error, Psk, PskKey, Side, client_proof, proof, server_proof, verify};
use serde_json::Value;

use common::{builder, fixed, hex, key, lenient, run_handshakes, unhex};

fn read(file: &str) -> Value {
    let path = format!("{}/tests/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

#[test]
fn the_vectors_name_their_source_and_revision() {
    let vectors = read("guatiao_proofs.json");
    assert!(
        vectors["source"]
            .as_str()
            .unwrap()
            .contains("guatiao-source-remote/tests/vectors/remote.json")
    );
    assert_eq!(vectors["guatiao_revision"].as_str().unwrap().len(), 40);
}

#[test]
fn guatiaos_proofs_match_byte_for_byte() {
    let vectors = read("guatiao_proofs.json");
    let proofs = vectors["proofs"].as_array().unwrap();
    assert_eq!(proofs.len(), 3);
    for vector in proofs {
        let name = vector["name"].as_str().unwrap();
        let key = PskKey::new(&unhex(vector["key"].as_str().unwrap())).unwrap();
        let client: [u8; 16] = array(vector["client"].as_str().unwrap());
        let server: [u8; 16] = array(vector["server"].as_str().unwrap());
        let expected = unhex(vector["hex"].as_str().unwrap());
        let (side, made) = match vector["label"].as_str().unwrap() {
            "guatiao-remote server" => (Side::Server, server_proof(&key, &client, &server)),
            "guatiao-remote client" => (Side::Client, client_proof(&key, &client, &server)),
            other => panic!("{name}: a label this test does not know: {other}"),
        };
        assert_eq!(made.to_vec(), expected, "{name}");
        assert_eq!(
            proof(side, &key, &client, &server).to_vec(),
            expected,
            "{name}"
        );
        assert!(verify(side, &key, &client, &server, &expected), "{name}");
    }
}

#[test]
fn a_proof_does_not_verify_for_the_other_side_key_or_nonces() {
    let vectors = read("guatiao_proofs.json");
    let vector = &vectors["proofs"][0];
    let key = PskKey::new(&unhex(vector["key"].as_str().unwrap())).unwrap();
    let client: [u8; 16] = array(vector["client"].as_str().unwrap());
    let server: [u8; 16] = array(vector["server"].as_str().unwrap());
    let given = unhex(vector["hex"].as_str().unwrap());
    assert!(verify(Side::Server, &key, &client, &server, &given));
    assert!(!verify(Side::Client, &key, &client, &server, &given));
    assert!(!verify(Side::Server, &key, &server, &client, &given));
    assert!(!verify(
        Side::Server,
        &PskKey::new(b"other").unwrap(),
        &client,
        &server,
        &given
    ));
    assert!(!verify(Side::Server, &key, &client, &server, &given[..31]));
    assert!(!verify(Side::Server, &key, &client, &server, &[]));
    let mut longer = given.clone();
    longer.push(0);
    assert!(!verify(Side::Server, &key, &client, &server, &longer));
}

struct Recorded {
    key: PskKey,
    key_id: String,
    client_nonce: Vec<u8>,
    server_nonce: Vec<u8>,
    runs: Vec<Value>,
}

fn recorded() -> Recorded {
    let vectors = read("exchange.json");
    Recorded {
        key: key(&unhex(vectors["key"].as_str().unwrap())),
        key_id: vectors["key_id"].as_str().unwrap().to_owned(),
        client_nonce: unhex(vectors["client_nonce"].as_str().unwrap()),
        server_nonce: unhex(vectors["server_nonce"].as_str().unwrap()),
        runs: vectors["runs"].as_array().unwrap().clone(),
    }
}

fn methods(recorded: &Recorded, run: &Value) -> (Psk, Psk) {
    let purpose = unhex(run["purpose"].as_str().unwrap());
    let nonces = (&recorded.client_nonce[..], &recorded.server_nonce[..]);
    (
        builder(&recorded.key)
            .purpose(purpose.clone())
            .random(fixed(&[nonces.0]))
            .build()
            .unwrap(),
        builder(&recorded.key)
            .purpose(purpose)
            .random(fixed(&[nonces.1]))
            .build()
            .unwrap(),
    )
}

fn bound(run: &Value, handshake: coqui_peer_psk::PskHandshake) -> coqui_peer_psk::PskHandshake {
    handshake
        .bind(&unhex(run["binding"].as_str().unwrap()))
        .unwrap()
}

#[test]
fn the_recorded_exchanges_are_what_the_crate_sends() {
    let recorded = recorded();
    assert_eq!(recorded.runs.len(), 5);
    for run in &recorded.runs {
        let name = run["name"].as_str().unwrap();
        let (client, server) = methods(&recorded, run);
        let result = run_handshakes(
            bound(run, client.initiate().unwrap()),
            bound(run, server.respond(None).unwrap()),
            |_, message| message,
        );
        let expected: Vec<Vec<u8>> = run["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| unhex(message.as_str().unwrap()))
            .collect();
        assert_eq!(
            result.messages.iter().map(|m| hex(m)).collect::<Vec<_>>(),
            expected.iter().map(|m| hex(m)).collect::<Vec<_>>(),
            "{name}"
        );
        let (dialer, listener) = (result.dialer.unwrap(), result.listener.unwrap());
        assert_eq!(dialer.peer.to_string(), recorded.key_id, "{name}");
        assert_eq!(listener.peer.to_string(), recorded.key_id, "{name}");
        assert!(dialer.key.is_none() && listener.key.is_none(), "{name}");
    }
}

#[test]
fn the_recorded_messages_replay_into_either_role() {
    let recorded = recorded();
    for run in &recorded.runs {
        let name = run["name"].as_str().unwrap();
        let messages: Vec<Vec<u8>> = run["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| unhex(message.as_str().unwrap()))
            .collect();
        let (client, server) = methods(&recorded, run);

        // A client that sent message 1 takes the recorded message 2 and answers with message 3.
        let mut dialing = bound(run, client.initiate().unwrap());
        assert_eq!(dialing.transmit().unwrap().unwrap(), messages[0], "{name}");
        dialing.receive(&messages[1]).unwrap();
        assert_eq!(dialing.transmit().unwrap().unwrap(), messages[2], "{name}");
        assert!(dialing.is_complete(), "{name}");

        // A server takes the recorded message 1, answers as recorded and takes message 3.
        let mut listening = bound(run, server.respond(None).unwrap());
        listening.receive(&messages[0]).unwrap();
        assert_eq!(
            listening.transmit().unwrap().unwrap(),
            messages[1],
            "{name}"
        );
        listening.receive(&messages[2]).unwrap();
        assert!(listening.is_complete(), "{name}");
    }
}

#[test]
fn a_run_with_a_purpose_or_binding_is_not_guatiaos_and_fails_against_it() {
    let recorded = recorded();
    let plain = &recorded.runs[0];
    let with_purpose = &recorded.runs[1];
    assert_ne!(plain["messages"][1], with_purpose["messages"][1]);
    let (_, plain_server) = methods(&recorded, plain);
    let (client_with_purpose, _) = methods(&recorded, with_purpose);
    let result = run_handshakes(
        client_with_purpose.initiate().unwrap(),
        plain_server.respond(None).unwrap(),
        |_, message| message,
    );
    assert!(matches!(result.dialer, Err(Error::BadProof)));
}

#[test]
fn the_default_profile_refuses_the_vectors_eight_byte_key() {
    let recorded = recorded();
    let refused = Psk::builder(recorded.key.clone()).build();
    assert!(matches!(refused, Err(Error::OutsideProfile(_))));
    assert!(builder(&recorded.key).profile(lenient()).build().is_ok());
}
