//! Source-level guards for what no behavioural test can observe: a proof is compared in constant
//! time, and nothing compares a proof with `==`.

use std::fs;

fn source(name: &str) -> String {
    fs::read_to_string(format!("{}/src/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The code of `text` without line comments.
fn code(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn proofs_are_compared_with_the_constant_time_trait() {
    let proof = code(&source("proof.rs"));
    assert!(
        proof.contains("use subtle::ConstantTimeEq;"),
        "proof.rs compares with subtle's constant-time trait"
    );
    assert_eq!(
        proof.matches(".ct_eq(").count(),
        2,
        "both `verify` and `verify_run` end in one constant-time comparison"
    );
}

#[test]
fn no_source_compares_a_proof_or_a_mac_with_an_equality_operator() {
    for name in ["proof.rs", "handshake.rs", "wire.rs", "key.rs"] {
        for (number, line) in code(&source(name)).lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            let compares = lower.contains("==") || lower.contains("!=");
            let names_a_proof = ["proof", "given", "expected"]
                .iter()
                .any(|word| lower.contains(word));
            assert!(
                !(compares && names_a_proof),
                "{name}:{}: {line}",
                number + 1
            );
        }
    }
}
