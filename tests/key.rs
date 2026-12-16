//! The key: never empty, zeroed on drop, never shown; the id derived from it; and the profile that
//! says how short a key may be.

mod common;

use coqui_peer::{Handshake, Method, PeerId, Random};
use coqui_peer_psk::{
    DEFAULT_MIN_KEY_BYTES, Error, GENERATED_KEY_BYTES, OnOutside, Profile, Psk, PskKey, random,
};
use zeroize::ZeroizeOnDrop;

use common::{builder, hex, key, lenient, method, run, strong_key};

fn assert_zeroizes_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn an_empty_key_is_refused_by_every_way_to_make_one() {
    assert!(matches!(PskKey::new(b""), Err(Error::EmptyKey)));
    assert!(matches!(PskKey::from_vec(Vec::new()), Err(Error::EmptyKey)));
    let one = PskKey::new(b"k").unwrap();
    assert_eq!((one.byte_len(), one.as_bytes()), (1, &b"k"[..]));
}

#[test]
fn an_empty_key_is_refused_whatever_the_profile_says() {
    let mut profile = Profile::named("anything");
    profile.min_key_bytes = 0;
    assert!(matches!(PskKey::new(b""), Err(Error::EmptyKey)));
    assert!(profile.check_key(&key(b"k")).unwrap().is_none());
}

#[test]
fn a_generated_key_has_the_documented_length_and_differs_each_time() {
    let (a, b) = (PskKey::generate().unwrap(), PskKey::generate().unwrap());
    assert_eq!(a.byte_len(), GENERATED_KEY_BYTES);
    assert_ne!(a.as_bytes(), b.as_bytes());
    let fixed = PskKey::generate_with(&Random::from_fn(|out| {
        out.fill(7);
        Ok(())
    }))
    .unwrap();
    assert_eq!(fixed.as_bytes(), &[7u8; GENERATED_KEY_BYTES]);
    let failing = Random::from_fn(|_| Err(coqui_peer::Error::Random));
    assert!(matches!(
        PskKey::generate_with(&failing),
        Err(Error::Random)
    ));
    assert!(random().fill(&mut [0u8; 4]).is_ok());
}

#[test]
fn the_key_zeroes_on_drop() {
    assert_zeroizes_on_drop::<PskKey>();
}

#[test]
fn debug_shows_no_key_anywhere() {
    let secret = b"correct horse battery staple";
    let key = key(secret);
    let needles = [
        String::from_utf8(secret.to_vec()).unwrap(),
        hex(secret),
        format!("{:?}", secret.to_vec()),
        format!("{:?}", &secret[..]),
    ];
    let psk = builder(&key).purpose(&b"a label"[..]).build().unwrap();
    let mut dialing = psk.initiate().unwrap().bind(b"a binding").unwrap();
    let first = dialing.transmit().unwrap().unwrap();
    let other = builder(&key).purpose(&b"a label"[..]).build().unwrap();
    let mut listening = other.respond(None).unwrap();
    listening.receive(&first).unwrap();
    let shown = [
        format!("{key:?}"),
        format!("{key:#?}"),
        format!("{:?}", builder(&key)),
        format!("{psk:?}"),
        format!("{dialing:?}"),
        format!("{listening:?}"),
        format!("{:?}", Some(&key)),
        format!("{:?}", vec![key.clone()]),
    ];
    for text in &shown {
        for needle in &needles {
            assert!(!text.contains(needle.as_str()), "{text} shows the key");
        }
        assert!(
            !text.contains("a label") && !text.contains("a binding"),
            "{text}"
        );
    }
    assert_eq!(format!("{key:?}"), "PskKey(<redacted>)");
}

#[test]
fn errors_and_outputs_show_no_key() {
    let secret = key(b"short");
    let refused = Psk::builder(secret.clone()).build().unwrap_err();
    let outputs = [format!("{refused}"), format!("{refused:?}")];
    for text in outputs {
        assert!(!text.contains("short"), "{text}");
    }
    let run = run(&method(&secret), &method(&secret));
    let established = run.dialer.unwrap();
    assert!(!format!("{established:?}").contains(&hex(b"short")));
}

#[test]
fn the_peer_id_is_the_same_for_every_holder_and_differs_between_keys() {
    let (a, b) = (strong_key(), strong_key());
    assert_eq!(a.peer_id(), a.clone().peer_id());
    assert_eq!(a.peer_id(), PskKey::new(a.as_bytes()).unwrap().peer_id());
    assert_ne!(a.peer_id(), b.peer_id());
    assert_eq!(method(&a).peer_id(), a.peer_id());
    let text = a.peer_id().to_string();
    assert!(text.starts_with("sha256:") && text.len() == "sha256:".len() + 64);
    assert_eq!(text.parse::<PeerId>().unwrap(), a.peer_id());
}

#[test]
fn the_peer_id_is_not_derived_from_a_bare_hash_of_the_key() {
    let key = key(b"test-key");
    let bare = PeerId::of(key.as_bytes());
    assert_ne!(
        key.peer_id(),
        bare,
        "a hash of the key itself would be a guessable fingerprint"
    );
    assert_ne!(key.peer_id().as_bytes(), key.as_bytes());
}

#[test]
fn the_default_profile_asks_for_sixteen_bytes() {
    let profile = Profile::default();
    assert_eq!(profile.min_key_bytes, DEFAULT_MIN_KEY_BYTES);
    assert_eq!(DEFAULT_MIN_KEY_BYTES, 16);
    assert_eq!(profile.on_outside, OnOutside::Refuse);
    assert!(Psk::builder(key(&[1; 16])).build().is_ok());
    let refused = Psk::builder(key(&[1; 15])).build();
    let Err(Error::OutsideProfile(outside)) = refused else {
        panic!("a short key is refused: {refused:?}");
    };
    assert_eq!(outside.setting, "key_bytes");
    assert_eq!(
        (outside.value.as_str(), outside.profile.as_str()),
        ("15", "default")
    );
    assert_eq!(
        outside.to_string(),
        "outside profile default: key_bytes is 15; default accepts at least 16"
    );
}

#[test]
fn a_profile_is_data_the_caller_edits() {
    let mut profile = Profile::named("long keys only");
    profile.min_key_bytes = 32;
    assert!(matches!(
        Psk::builder(key(&[1; 31])).profile(profile.clone()).build(),
        Err(Error::OutsideProfile(_))
    ));
    assert!(
        Psk::builder(key(&[1; 32]))
            .profile(profile.clone())
            .build()
            .is_ok()
    );
    let psk = Psk::builder(key(&[1; 32]))
        .profile(profile.clone())
        .build()
        .unwrap();
    assert_eq!(psk.profile(), &profile);
    // The vectors' eight-byte key is a profile away.
    assert!(builder(&key(b"test-key")).build().is_ok());
    assert_eq!(lenient().min_key_bytes, 1);
}

#[test]
fn a_profile_that_reports_lists_the_key_in_the_output_instead_of_refusing() {
    let mut profile = Profile::named("report");
    profile.on_outside = OnOutside::Report;
    let short = key(b"short");
    let psk = Psk::builder(short.clone())
        .profile(profile)
        .build()
        .unwrap();
    let other = Psk::builder(short.clone())
        .profile(psk.profile().clone())
        .build()
        .unwrap();
    let result = run(&psk, &other);
    let outside = &result.dialer.unwrap().session.outside;
    assert_eq!(outside.len(), 1);
    assert_eq!(outside[0].profile, "report");
    assert_eq!(outside[0].value, "5");
    assert_eq!(result.listener.unwrap().session.outside, *outside);
}

#[test]
fn the_profile_is_applied_when_the_method_is_built_not_when_a_peer_arrives() {
    // A method with a refused key never exists, so no handshake can start and nothing is sent.
    assert!(Psk::builder(key(b"x")).build().is_err());
}

#[test]
fn a_purpose_of_any_length_that_fits_is_accepted() {
    let long = vec![7u8; 1 << 16];
    assert!(builder(&key(b"k")).purpose(long).build().is_ok());
}

#[test]
fn builder_methods_are_chained_and_the_random_source_is_used() {
    let psk = builder(&key(b"k"))
        .random(Random::from_fn(|out| {
            out.fill(9);
            Ok(())
        }))
        .build()
        .unwrap();
    let first = psk.initiate().unwrap().transmit().unwrap().unwrap();
    assert_eq!(first, [vec![1, 1], vec![9; 16]].concat());
    let failing = builder(&key(b"k"))
        .random(Random::from_fn(|_| Err(coqui_peer::Error::Random)))
        .build()
        .unwrap();
    assert!(matches!(failing.initiate(), Err(Error::Random)));
    let mut listening = failing.respond(None).unwrap();
    assert!(matches!(listening.receive(&first), Err(Error::Random)));
}

#[test]
fn the_id_follows_the_purpose_and_stays_the_keys_without_one() {
    let key = strong_key();
    assert_eq!(key.peer_id_for(b"").unwrap(), key.peer_id());
    let (a, b) = (
        key.peer_id_for(b"sync").unwrap(),
        key.peer_id_for(b"chat").unwrap(),
    );
    assert!(a != key.peer_id() && b != key.peer_id() && a != b);
    assert_eq!(a, key.peer_id_for(b"sync").unwrap());

    let with = |purpose: &[u8]| builder(&key).purpose(purpose).build().unwrap();
    assert_eq!(with(b"").peer_id(), key.peer_id());
    assert_eq!(with(b"sync").peer_id(), a);
    let result = run(&with(b"sync"), &with(b"sync"));
    assert_eq!(result.dialer.unwrap().peer, a);
    assert_eq!(result.listener.unwrap().peer, a);
    // A purpose of one byte more is another id, so a prefix is not the same peer.
    assert_ne!(key.peer_id_for(b"syn").unwrap(), a);
}
