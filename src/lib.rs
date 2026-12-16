#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]
#![warn(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

extern crate alloc;

mod error;
mod handshake;
mod key;
mod profile;
mod proof;
mod wire;

pub use coqui_peer::{Established, MessageTransport, Method, PeerId, Random};
pub use error::Error;
pub use handshake::{METHOD, Plaintext, Psk, PskBuilder, PskHandshake, random};
pub use key::{GENERATED_KEY_BYTES, PskKey};
pub use profile::{DEFAULT_MIN_KEY_BYTES, OnOutside, Outside, Profile};
pub use proof::{
    BOUND_CLIENT_LABEL, BOUND_SERVER_LABEL, CLIENT_LABEL, KEY_ID_LABEL, NONCE_LEN, PROOF_LEN,
    PURPOSE_ID_LABEL, SERVER_LABEL, Side, client_proof, proof, server_proof, verify,
};
pub use wire::MAX_HANDSHAKE_MESSAGE;
