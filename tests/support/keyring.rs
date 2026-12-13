use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use seven_launcher_maintenance::{canonical_json, signing_message};

pub(super) const ROOT_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
pub(super) const RELEASE_SEED: [u8; 32] = [0x42; 32];

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn sign_document(mut payload: Value, seed: [u8; 32], domain: &[u8]) -> Vec<u8> {
    let signing_key = SigningKey::from_bytes(&seed);
    let payload_bytes = canonical_json(&payload).expect("test payload is canonicalizable");
    let signature = signing_key.sign(&signing_message(domain, &payload_bytes));
    payload
        .as_object_mut()
        .expect("test payload is an object")
        .insert(
            "signature".to_owned(),
            Value::String(hex(&signature.to_bytes())),
        );
    canonical_json(&payload).expect("signed test document is canonicalizable")
}

pub(super) fn keyring_payload(version: u64) -> Value {
    let release_key = SigningKey::from_bytes(&RELEASE_SEED).verifying_key();
    json!({
        "authenticodeSignerThumbprints": ["0123456789abcdef0123456789abcdef01234567"],
        "kind": "7launcher-maintenance-keyring-v1",
        "releaseKeys": [{"keyId": "release-2026", "publicKey": hex(&release_key.to_bytes())}],
        "schema": 1,
        "version": version
    })
}
