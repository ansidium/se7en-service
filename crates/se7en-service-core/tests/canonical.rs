use se7en_service_core::{ErrorCode, canonical_json, parse_canonical};
use serde_json::{Value, json};

#[test]
fn keyring_bytes_are_stable() {
    let keyring = json!({
        "version": 7,
        "schema": 1,
        "releaseKeys": [{"publicKey": "fixture", "keyId": "release-2026"}],
        "kind": "7launcher-maintenance-keyring-v1",
        "authenticodeSignerThumbprints": [],
    });
    let wire = br#"{"authenticodeSignerThumbprints":[],"kind":"7launcher-maintenance-keyring-v1","releaseKeys":[{"keyId":"release-2026","publicKey":"fixture"}],"schema":1,"version":7}"#;
    assert_eq!(canonical_json(&keyring).unwrap(), wire);
    assert_eq!(parse_canonical::<Value>(wire, wire.len()).unwrap(), keyring);
    assert_eq!(
        parse_canonical::<Value>(wire, wire.len() - 1)
            .unwrap_err()
            .code(),
        ErrorCode::ManifestTooLarge
    );
}

#[test]
fn reject_ambiguous_or_non_integer_json() {
    for s in [
        r#"{ "a":1}"#,
        r#"{"b":0,"a":1}"#,
        r#"{"a":1,"a":2}"#,
        "-0",
        "1.0",
        "1e2",
    ] {
        assert!(
            parse_canonical::<Value>(s.as_bytes(), s.len()).is_err(),
            "{s:?}"
        );
    }
}
