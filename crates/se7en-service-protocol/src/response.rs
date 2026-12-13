//! IPC v1 responses. Keep fields in wire-name order to preserve client stdout.
//! Response readers accept additional fields, including in nested records.
#![forbid(unsafe_code)]

use crate::{PROTOCOL_MAJOR, RootKind};
use se7en_service_core::{
    ErrorCode, MAX_IPC_MESSAGE_BYTES, MaintenanceError, Result as ServiceResult,
};
use se7en_service_registry_set::{
    AllowedRegistryValue, RegistryValueKind, registry_scopes::RegistryView,
};
use serde::de::DeserializeOwned;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::path::PathBuf;

fn check_size(bytes: &[u8]) -> ServiceResult<()> {
    if bytes.len() > MAX_IPC_MESSAGE_BYTES {
        return Err(MaintenanceError::new(
            ErrorCode::ProtocolTooLarge,
            "typed IPC response exceeds the message bound",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns a protocol error if the response cannot be encoded within the IPC bound.
pub fn encode_response(response: &impl Serialize) -> ServiceResult<Vec<u8>> {
    let bytes = serde_json::to_vec(response).map_err(|_| {
        MaintenanceError::new(
            ErrorCode::ProtocolInvalid,
            "typed IPC response cannot be encoded",
        )
    })?;
    check_size(&bytes)?;
    Ok(bytes)
}

/// # Errors
/// Rejects oversized messages, malformed JSON, incompatible protocol versions
/// and responses that do not match the requested type.
pub fn decode_response<T: DeserializeOwned>(bytes: &[u8]) -> ServiceResult<T> {
    check_size(bytes)?;
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| {
        MaintenanceError::new(ErrorCode::ProtocolInvalid, "IPC response is not JSON")
    })?;
    if value
        .get("protocolMajor")
        .and_then(serde_json::Value::as_u64)
        != Some(u64::from(PROTOCOL_MAJOR))
    {
        return Err(MaintenanceError::new(
            ErrorCode::ProtocolVersion,
            "shared service returned an incompatible protocol major",
        ));
    }
    // Decoding the original bytes lets serde reject duplicate fields in known records.
    serde_json::from_slice(bytes).map_err(|_| {
        MaintenanceError::new(
            ErrorCode::ProtocolInvalid,
            "IPC response has an invalid shape",
        )
    })
}

struct Flag<const EXPECTED: bool>;

impl<const EXPECTED: bool> Flag<EXPECTED> {
    fn serialize<S: Serializer>(value: &bool, serializer: S) -> Result<S::Ok, S::Error> {
        if *value != EXPECTED {
            return Err(serde::ser::Error::custom("unexpected response ok flag"));
        }
        serializer.serialize_bool(*value)
    }

    fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<bool, D::Error> {
        let value = bool::deserialize(input)?;
        if value != EXPECTED {
            return Err(serde::de::Error::custom("unexpected response ok flag"));
        }
        Ok(value)
    }
}

type Success = Flag<true>;
type Failure = Flag<false>;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusResponse {
    pub capabilities: Vec<String>,
    #[serde(with = "Success")]
    pub ok: bool,
    pub protocol_major: u16,
    pub registered_registry_scope_count: usize,
    pub registered_root_count: usize,
    pub service_version: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredRootInfo {
    pub path: PathBuf,
    pub product_id: String,
    pub root_id: String,
    pub root_kind: RootKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootStatusResponse {
    pub capabilities: Vec<String>,
    #[serde(with = "Success")]
    pub ok: bool,
    pub protocol_major: u16,
    pub registered_root: RegisteredRootInfo,
    pub service_version: String,
}

// The request-side type is deliberately strict. Only responses allow future fields.
fn allowed_values<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Vec<AllowedRegistryValue>, D::Error> {
    #[derive(Deserialize)]
    struct Entry {
        name: String,
        #[serde(rename = "type")]
        value_type: RegistryValueKind,
    }

    Ok(Vec::<Entry>::deserialize(input)?
        .into_iter()
        .map(|entry| AllowedRegistryValue {
            name: entry.name,
            value_type: entry.value_type,
        })
        .collect())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredRegistryScopeInfo {
    #[serde(deserialize_with = "allowed_values")]
    pub allowed_values: Vec<AllowedRegistryValue>,
    pub hive: String,
    pub product_id: String,
    pub scope_id: String,
    pub subkey: String,
    pub view: RegistryView,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryScopeStatusResponse {
    pub capabilities: Vec<String>,
    #[serde(with = "Success")]
    pub ok: bool,
    pub protocol_major: u16,
    pub registered_registry_scope: RegisteredRegistryScopeInfo,
    pub service_version: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootRegistrationResponse {
    #[serde(with = "Success")]
    pub ok: bool,
    pub protocol_major: u16,
    pub root_id: String,
}

pub type RootUnregistrationResponse = RootRegistrationResponse;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryScopeRegistrationResponse {
    #[serde(with = "Success")]
    pub ok: bool,
    pub protocol_major: u16,
    pub scope_id: String,
}

pub type RegistryScopeUnregistrationResponse = RegistryScopeRegistrationResponse;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySetResponse {
    pub applied_values: usize,
    pub generation: u64,
    #[serde(with = "Success")]
    pub ok: bool,
    pub protocol_major: u16,
    pub scope_id: String,
    pub state: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareResponse {
    pub job_id: String,
    #[serde(with = "Success")]
    pub ok: bool,
    pub protocol_major: u16,
    pub state: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobStatusResponse {
    pub cleanup_pending: Option<bool>,
    pub completed_operations: usize,
    #[serde(default, deserialize_with = "optional_error_code")]
    pub error: Option<ErrorCode>,
    pub generation: Option<u64>,
    pub job_id: String,
    #[serde(with = "Success")]
    pub ok: bool,
    pub protocol_major: u16,
    pub state: String,
    pub total_operations: usize,
}

pub type CommitResponse = JobStatusResponse;

impl Serialize for JobStatusResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.ok {
            return Err(serde::ser::Error::custom("unexpected response ok flag"));
        }
        let mut map = serializer.serialize_map(None)?;
        if let Some(pending) = self.cleanup_pending {
            map.serialize_entry("cleanupPending", &pending)?;
        }
        map.serialize_entry("completedOperations", &self.completed_operations)?;
        // Terminal responses include both fields, even when one is null.
        // A peer may supply the result without the optional cleanup flag.
        if self.cleanup_pending.is_some() || self.error.is_some() || self.generation.is_some() {
            map.serialize_entry("error", &self.error.map(ErrorCode::as_str))?;
            map.serialize_entry("generation", &self.generation)?;
        }
        map.serialize_entry("jobId", &self.job_id)?;
        map.serialize_entry("ok", &self.ok)?;
        map.serialize_entry("protocolMajor", &self.protocol_major)?;
        map.serialize_entry("state", &self.state)?;
        map.serialize_entry("totalOperations", &self.total_operations)?;
        map.end()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorResponse {
    pub detail: String,
    #[serde(serialize_with = "write_error_code", deserialize_with = "error_code")]
    pub error: ErrorCode,
    #[serde(with = "Failure")]
    pub ok: bool,
    pub protocol_major: u16,
    pub win32_status: Option<u32>,
}

fn write_error_code<S: Serializer>(code: &ErrorCode, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(code.as_str())
}

fn error_code<'de, D: Deserializer<'de>>(input: D) -> Result<ErrorCode, D::Error> {
    parse_code(&String::deserialize(input)?)
}

fn optional_error_code<'de, D: Deserializer<'de>>(input: D) -> Result<Option<ErrorCode>, D::Error> {
    Option::<String>::deserialize(input)?
        .as_deref()
        .map(parse_code)
        .transpose()
}

// ErrorCode lives in the core crate. Keep one spelling for every code via as_str().
fn parse_code<E: serde::de::Error>(text: &str) -> Result<ErrorCode, E> {
    use ErrorCode as Code;
    const CODES: &[Code] = &[
        Code::JsonInvalid,
        Code::JsonNonCanonical,
        Code::ManifestTooLarge,
        Code::TrustSignature,
        Code::TrustUnknownKey,
        Code::KeyringRollback,
        Code::KeyringConflict,
        Code::FileSetRollback,
        Code::GenerationConflict,
        Code::FileSetPath,
        Code::FileSetLimit,
        Code::FileSetHash,
        Code::RegistrySetRollback,
        Code::RegistrySetLimit,
        Code::RegistryScopeInvalid,
        Code::RegistryScopeNotFound,
        Code::RegistryScopeUnauthorized,
        Code::RegistryValueInvalid,
        Code::RegistryIo,
        Code::ProductMismatch,
        Code::ProtocolInvalid,
        Code::ProtocolVersion,
        Code::ProtocolTooLarge,
        Code::RootInvalid,
        Code::RootNotFound,
        Code::RootUnauthorized,
        Code::RootIdentity,
        Code::StagingInvalid,
        Code::InsufficientSpace,
        Code::ServiceBusy,
        Code::TransactionConflict,
        Code::TransactionIo,
        Code::TransactionState,
        Code::RecoveryIncomplete,
    ];
    CODES
        .iter()
        .copied()
        .find(|code| code.as_str() == text)
        .ok_or_else(|| E::custom("unknown service error code"))
}
