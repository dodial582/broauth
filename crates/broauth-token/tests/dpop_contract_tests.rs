//! The Rust runner over the shared DPoP contract corpus.
//!
//! Three independent implementations verify DPoP proofs in this project -
//! this crate, `examples/protected-api/dpop-verifier.mjs`, and
//! `verify_dpop.py`. They will drift; two divergences were already found by
//! hand, one of them a violation of a normative RFC MUST. This suite, and the
//! Node and Python runners over the same file, make the next one fail a build
//! instead of waiting to be noticed.
//!
//! The corpus is `tests/fixtures/dpop-contract.json` at the repository root,
//! derived case-by-case from `docs/DPOP_VERIFIER_CONTRACT.md`. Read that
//! document first: it is the contract, this is one of three enforcements.
//!
//! Two expectations per case, and the difference between them IS the boundary:
//!
//!   * `expect` - what the Node and Python verifiers must do.
//!   * `rust_expect` (when present) - what this crate must do instead.
//!
//! Layer B cases carry `rust_expect: "accept"`. That is not a skip. This crate
//! is handed one string and no request, no replay store and no issuer, so it
//! *cannot* check `htm`, `htu`, `iat`, `jti` replay, `ath` or `cnf` - and the
//! suite asserts it accepts them, proving those checks really are the caller's
//! and that a Rust adopter who omits them has authenticated nobody. If this
//! crate ever starts rejecting one, this suite goes red: the boundary moved
//! and the contract document is now wrong.
use std::collections::BTreeSet;

use broauth_token::verify_dpop_proof;
use serde::Deserialize;

#[derive(Deserialize)]
struct Corpus {
    cases: Vec<Case>,
    key: KeyInfo,
}

#[derive(Deserialize)]
struct KeyInfo {
    jkt: String,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    layer: String,
    expect: String,
    #[serde(default)]
    rust_expect: Option<String>,
    requirement: String,
    proof: String,
    #[serde(default)]
    expect_jkt: Option<String>,
}

fn load() -> Corpus {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/dpop-contract.json"
    );
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("cannot read the shared corpus at {path}: {e}"));
    match serde_json::from_str(&raw) {
        Ok(c) => c,
        Err(e) => panic!("the shared corpus at {path} is not valid JSON: {e}"),
    }
}

#[test]
fn every_corpus_case_matches_this_implementation() {
    let corpus = load();
    let mut failures: Vec<String> = Vec::new();
    let mut consumed = 0usize;

    for case in &corpus.cases {
        let want = case.rust_expect.as_deref().unwrap_or(&case.expect);
        let got = verify_dpop_proof(&case.proof);
        consumed += 1;

        match (want, &got) {
            ("accept", Ok(v)) => {
                if let Some(expected) = &case.expect_jkt
                    && &v.jkt != expected
                {
                    failures.push(format!(
                        "{}: accepted but jkt was {}, corpus says {} ({})",
                        case.id, v.jkt, expected, case.requirement
                    ));
                }
            }
            ("reject", Err(_)) => {}
            ("accept", Err(e)) => failures.push(format!(
                "{}: this crate REJECTED ({e:?}) a proof the contract says it must accept.\n    \
                 requirement: {}\n    If this is a deliberate tightening, the corpus and \
                 docs/DPOP_VERIFIER_CONTRACT.md must change with it.",
                case.id, case.requirement
            )),
            ("reject", Ok(_)) => failures.push(format!(
                "{}: this crate ACCEPTED a proof the contract says it must reject.\n    \
                 requirement: {}\n    This is the divergence the shared corpus exists to catch.",
                case.id, case.requirement
            )),
            (other, _) => panic!("{}: unknown expectation {other:?}", case.id),
        }
    }

    assert_eq!(
        consumed,
        corpus.cases.len(),
        "the runner must consume every case, not a subset",
    );
    assert!(
        failures.is_empty(),
        "\n{} of {} corpus cases diverged:\n\n{}\n",
        failures.len(),
        corpus.cases.len(),
        failures.join("\n\n"),
    );
}

/// The corpus is only protection if this runner actually reads it. A file that
/// silently becomes empty, or loses its Layer A cases, would leave every test
/// above vacuously green - the same silent-no-op the policy-sandbox and
/// verifier guards exist to prevent.
#[test]
fn the_corpus_is_present_and_covers_both_layers() {
    let corpus = load();
    assert!(
        corpus.cases.len() >= 26,
        "expected at least 26 corpus cases, found {} - has the corpus been truncated?",
        corpus.cases.len(),
    );

    let layers: BTreeSet<&str> = corpus.cases.iter().map(|c| c.layer.as_str()).collect();
    assert!(
        layers.contains("A"),
        "no Layer A cases: stateless validation is unchecked"
    );
    assert!(
        layers.contains("B"),
        "no Layer B cases: the crate boundary is unpinned"
    );

    // Every Layer B case must state the boundary explicitly. One that forgets
    // `rust_expect` would silently assert this crate rejects it, which is the
    // opposite of the contract.
    for case in corpus.cases.iter().filter(|c| c.layer == "B") {
        assert_eq!(
            case.rust_expect.as_deref(),
            Some("accept"),
            "{}: a Layer B case must record that this crate accepts it - that IS the boundary",
            case.id,
        );
    }

    assert_eq!(
        corpus.key.jkt.len(),
        43,
        "the corpus key thumbprint looks wrong"
    );
}
