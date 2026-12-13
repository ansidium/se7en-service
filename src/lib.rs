#![deny(unsafe_code)]

//! Narrow, offline maintenance contract shared by the Windows service and its clients.

pub use se7en_service_file_set as file_set;
pub use se7en_service_protocol as protocol;
pub use se7en_service_registry_set as registry_set;
pub use se7en_service_registry_set::registry_scopes;
pub use se7en_service_transaction::roots;
pub mod service_log;
pub mod service_upgrade;
pub use se7en_service_transaction as transaction;
pub use se7en_service_trust as trust;
#[cfg(windows)]
pub mod windows;

pub use file_set::{
    FileEntry, FileSet, FileSetAcceptance, GenerationRecord, VerifiedFileSet, verify_file_set,
};
pub use registry_scopes::{RegisteredRegistryScope, RegistryScopeRegistry, RegistryView};
pub use registry_set::{
    AllowedRegistryValue, RegistrySet, RegistrySetAcceptance, RegistryValue, RegistryValueKind,
    VerifiedRegistrySet, verify_registry_set,
};
pub use roots::{DirectoryIdentity, RegisteredRoot, RootRegistry};
pub use transaction::{
    CommitResult, LocalTransactionPlatform, MutationBoundary, MutationEvent, MutationFaultInjector,
    MutationKind, PreparedJob, RecoveryResult, TargetSnapshot, TransactionPlatform,
    TransactionPolicy, commit_file_set, prepare_file_set, recover_incomplete,
    recover_incomplete_with_policy,
};
pub use trust::{
    Keyring, KeyringAcceptance, ReleaseKey, VerifiedKeyring, verify_keyring,
    verify_keyring_with_root,
};

pub use se7en_service_core::{
    ErrorCode, FILE_SET_SIGNING_DOMAIN, KEYRING_SIGNING_DOMAIN, MAX_DECLARED_PAYLOAD_BYTES,
    MAX_FILE_ENTRIES, MAX_IPC_MESSAGE_BYTES, MAX_JOB_ID_BYTES, MAX_MANIFEST_BYTES, MAX_PATH_BYTES,
    MAX_REGISTRY_BINARY_BYTES, MAX_REGISTRY_ENTRIES, MAX_REGISTRY_SET_BYTES,
    MAX_REGISTRY_STRING_BYTES, MAX_REGISTRY_VALUE_NAME_BYTES, MaintenanceError,
    OFFLINE_ROOT_PUBLIC_KEY, REGISTRY_SET_SIGNING_DOMAIN, Result, canonical_json, decode_lower_hex,
    parse_canonical, sha256, signing_message, valid_identifier, valid_job_identifier,
};
