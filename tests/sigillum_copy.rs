//! `src/sigillum_core.rs` is a verbatim copy of Sigillum's core
//! (docs/EMBEDDING.md in Sigillum). These tests fail if the copy was edited
//! or if it does not meet Sigillum's conformance vectors.

#[path = "../src/sigillum_core.rs"]
#[allow(dead_code)]
mod sigillum_core;

use adsertio::json::{self, Value};
use sigillum_core::{canonicalise, hash, verify, CanonError, Scheme, Stamp};

#[test]
fn copy_is_a_released_sigillum_core() {
    let core = include_str!("../src/sigillum_core.rs");
    let stamp = hash(core.as_bytes(), Scheme::C1).unwrap().to_string();
    let listed = include_str!("sigillum/core-stamps.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .any(|l| l.split_whitespace().nth(1) == Some(stamp.as_str()));
    assert!(
        listed,
        "src/sigillum_core.rs is not a released copy: {stamp}"
    );
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn conformance_vectors() {
    let doc = json::parse(include_str!("sigillum/vectors.json")).unwrap();
    let cases = doc.get("cases").and_then(Value::as_array).unwrap();
    assert!(cases.len() >= 30);
    let field = |c: &Value, k: &str| c.get(k).and_then(Value::as_str).map(str::to_string);
    for c in cases {
        let name = field(c, "name").unwrap();
        let scheme = Scheme::from_name(&field(c, "scheme").unwrap()).unwrap();
        let input = match (field(c, "input"), field(c, "input_hex")) {
            (Some(t), None) => t.into_bytes(),
            (None, Some(h)) => unhex(&h),
            _ => panic!("{name}: input or input_hex"),
        };
        if let Some(err) = field(c, "error") {
            assert_eq!(err, "not-utf8", "{name}");
            assert!(
                matches!(
                    canonicalise(&input, scheme),
                    Err(CanonError::NotUtf8 { .. })
                ),
                "{name}"
            );
            continue;
        }
        if let Some(canonical) = field(c, "canonical") {
            assert_eq!(
                canonicalise(&input, scheme).unwrap(),
                canonical.as_bytes(),
                "{name}"
            );
        }
        let want = field(c, "stamp").unwrap();
        let stamp = Stamp::parse(&want).unwrap();
        assert_eq!(hash(&input, scheme).unwrap(), stamp, "{name}");
        assert_eq!(hash(&input, scheme).unwrap().to_string(), want, "{name}");
        assert!(verify(&input, &stamp).unwrap().matches, "{name}");
    }
}

#[test]
fn the_crate_uses_the_same_copy() {
    assert_eq!(
        adsertio::claim::c1_stamp("hello"),
        "sha256-c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
    );
}
