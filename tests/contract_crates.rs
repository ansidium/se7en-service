#![forbid(unsafe_code)]

#[path = "support/keyring.rs"]
mod fixture;

use ed25519_dalek::SigningKey;
use se7en_service_core::KEYRING_SIGNING_DOMAIN;
use se7en_service_protocol::{Request, RootKind, decode_request};
use se7en_service_trust::{KeyringAcceptance, verify_keyring_with_root};

#[test]
fn the_protocol_and_facade_share_one_request_type() {
    let bytes = br#"{"command":"RegisterRoot","path":"D:\\7Launcher\\7Apps","productId":"7apps","protocolMajor":1,"rootId":"library-d","rootKind":"library"}"#;
    let request: seven_launcher_maintenance::protocol::Request = decode_request(bytes).unwrap();
    assert!(matches!(
        request,
        Request::RegisterRoot {
            root_kind: RootKind::Library,
            ..
        }
    ));
}

#[test]
fn the_trust_crate_accepts_the_existing_contract_fixture() {
    let bytes = fixture::sign_document(
        fixture::keyring_payload(1),
        fixture::ROOT_SEED,
        KEYRING_SIGNING_DOMAIN,
    );
    let public = SigningKey::from_bytes(&fixture::ROOT_SEED)
        .verifying_key()
        .to_bytes();
    let _: seven_launcher_maintenance::VerifiedKeyring =
        verify_keyring_with_root(&bytes, KeyringAcceptance::default(), &public).unwrap();
    let other = SigningKey::from_bytes(&fixture::RELEASE_SEED)
        .verifying_key()
        .to_bytes();
    assert!(verify_keyring_with_root(&bytes, KeyringAcceptance::default(), &other).is_err());
}
