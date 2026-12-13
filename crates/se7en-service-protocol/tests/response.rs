use se7en_service_core::{ErrorCode, MAX_IPC_MESSAGE_BYTES};
use se7en_service_protocol::response::{
    CommitResponse, ErrorResponse, JobStatusResponse, PrepareResponse,
    RegistryScopeRegistrationResponse, RegistryScopeStatusResponse,
    RegistryScopeUnregistrationResponse, RegistrySetResponse, RootRegistrationResponse,
    RootStatusResponse, RootUnregistrationResponse, StatusResponse, decode_response,
    encode_response,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../../tests/golden/responses/", $name, ".json")).as_slice()
    };
}

fn check_wire<T: DeserializeOwned + Serialize>(expected: &[u8]) {
    let response: T = decode_response(expected).unwrap();
    assert_eq!(encode_response(&response).unwrap(), expected);

    // Future service versions may add fields without changing the protocol major.
    let mut extended: Value = serde_json::from_slice(expected).unwrap();
    extended["futureExtension"] = json!({"revision": 2});
    let _: T = decode_response(&serde_json::to_vec(&extended).unwrap()).unwrap();
}

#[test]
fn all_command_responses_preserve_the_original_wire_bytes() {
    check_wire::<StatusResponse>(fixture!("get_status"));
    check_wire::<RootStatusResponse>(fixture!("get_root_status"));
    check_wire::<RegistryScopeStatusResponse>(fixture!("get_registry_scope_status"));
    check_wire::<RootRegistrationResponse>(fixture!("register_root"));
    check_wire::<RootUnregistrationResponse>(fixture!("unregister_root"));
    check_wire::<RegistryScopeRegistrationResponse>(fixture!("register_registry_scope"));
    check_wire::<RegistryScopeUnregistrationResponse>(fixture!("unregister_registry_scope"));
    check_wire::<RegistrySetResponse>(fixture!("apply_registry_set"));
    check_wire::<PrepareResponse>(fixture!("prepare_file_set"));
    check_wire::<CommitResponse>(fixture!("commit_job"));
}

#[test]
fn job_states_preserve_omitted_fields_and_explicit_nulls() {
    check_wire::<JobStatusResponse>(fixture!("job_prepared"));
    check_wire::<JobStatusResponse>(fixture!("job_committing"));
    check_wire::<JobStatusResponse>(fixture!("job_committed"));
    check_wire::<JobStatusResponse>(fixture!("job_committed_cleanup_pending"));
    check_wire::<JobStatusResponse>(fixture!("job_failed"));
    check_wire::<JobStatusResponse>(fixture!("job_rolled_back"));
}

#[test]
fn error_responses_preserve_the_service_error_code_and_optional_status() {
    check_wire::<ErrorResponse>(fixture!("error_with_status"));
    check_wire::<ErrorResponse>(fixture!("error_without_status"));
    let error: ErrorResponse = decode_response(fixture!("error_with_status")).unwrap();
    assert!(!error.ok);
    assert_eq!(error.error, ErrorCode::RegistryScopeUnauthorized);
    assert_eq!(error.win32_status, Some(5));

    let mut old: Value = serde_json::from_slice(fixture!("error_without_status")).unwrap();
    old.as_object_mut().unwrap().remove("win32Status");
    let parsed: ErrorResponse = decode_response(&serde_json::to_vec(&old).unwrap()).unwrap();
    assert_eq!(parsed.error, ErrorCode::ProtocolInvalid);
    assert_eq!(parsed.win32_status, None);
}

#[test]
fn older_jobs_without_cleanup_status_retain_their_result() {
    let mut old: Value = serde_json::from_slice(fixture!("job_committed")).unwrap();
    old.as_object_mut().unwrap().remove("cleanupPending");
    let parsed: JobStatusResponse = decode_response(&serde_json::to_vec(&old).unwrap()).unwrap();
    assert_eq!(parsed.generation, Some(7));
    assert_eq!(parsed.state, "committed");
    assert_eq!(parsed.cleanup_pending, None);
}

#[test]
fn future_fields_inside_status_records_are_tolerated() {
    let mut root: Value = serde_json::from_slice(fixture!("get_root_status")).unwrap();
    root["registeredRoot"]["futureFlag"] = json!(true);
    let parsed: RootStatusResponse = decode_response(&serde_json::to_vec(&root).unwrap()).unwrap();
    assert_eq!(parsed.registered_root.root_id, "library-d");

    let mut scope: Value = serde_json::from_slice(fixture!("get_registry_scope_status")).unwrap();
    scope["registeredRegistryScope"]["futureField"] = json!([1, 2]);
    scope["registeredRegistryScope"]["allowedValues"][0]["futureField"] = json!(true);
    let parsed: RegistryScopeStatusResponse =
        decode_response(&serde_json::to_vec(&scope).unwrap()).unwrap();
    assert_eq!(parsed.registered_registry_scope.scope_id, "sample-language");
}

#[test]
fn incompatible_or_malformed_responses_are_rejected() {
    let original: Value = serde_json::from_slice(fixture!("get_status")).unwrap();
    for (field, invalid) in [
        ("protocolMajor", json!("1")),
        ("ok", json!(false)),
        ("ok", json!(1)),
        ("serviceVersion", Value::Null),
    ] {
        let mut changed = original.clone();
        changed[field] = invalid;
        assert!(decode_response::<StatusResponse>(&serde_json::to_vec(&changed).unwrap()).is_err());
    }
    let mut error: Value = serde_json::from_slice(fixture!("error_with_status")).unwrap();
    error["ok"] = json!(true);
    assert!(decode_response::<ErrorResponse>(&serde_json::to_vec(&error).unwrap()).is_err());
    for field in [
        "protocolMajor",
        "ok",
        "registeredRegistryScopeCount",
        "registeredRootCount",
    ] {
        let mut missing = original.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            decode_response::<StatusResponse>(&serde_json::to_vec(&missing).unwrap()).is_err(),
            "{field}"
        );
    }
    let duplicate = original.to_string().replacen('{', r#"{"ok":false,"#, 1);
    assert!(decode_response::<StatusResponse>(duplicate.as_bytes()).is_err());
    let mut incompatible = original;
    incompatible["protocolMajor"] = json!(2);
    let bytes = serde_json::to_vec(&incompatible).unwrap();
    assert_eq!(
        decode_response::<StatusResponse>(&bytes)
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolVersion
    );
    assert_eq!(
        decode_response::<StatusResponse>(b"{").unwrap_err().code(),
        ErrorCode::ProtocolInvalid
    );
}

#[test]
fn message_limit_is_inclusive_and_checked_before_json_parsing() {
    let mut status: Value = serde_json::from_slice(fixture!("get_status")).unwrap();
    status["futureField"] = json!("");
    let padding = MAX_IPC_MESSAGE_BYTES
        .checked_sub(serde_json::to_vec(&status).unwrap().len())
        .unwrap();
    status["futureField"] = json!("x".repeat(padding));
    let mut bytes = encode_response(&status).unwrap();
    assert_eq!(bytes.len(), MAX_IPC_MESSAGE_BYTES);
    let _: StatusResponse = decode_response(&bytes).unwrap();
    bytes.push(b'!');
    let error = decode_response::<StatusResponse>(&bytes).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ProtocolTooLarge);
    status["futureField"] = json!("x".repeat(MAX_IPC_MESSAGE_BYTES));
    assert_eq!(
        encode_response(&status).unwrap_err().code(),
        ErrorCode::ProtocolTooLarge
    );
}
