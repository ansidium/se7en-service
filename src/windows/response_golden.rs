#![forbid(unsafe_code)]

// Freeze the JSON bytes sent by respond(), without connecting to a pipe or
// performing any filesystem or registry operation on behalf of a client.
use super::*;
use crate::{AllowedRegistryValue, RegistryValueKind, protocol::RootKind};

const JOB: &str = "game-sample-app-7-digest";
const SID: &str = "S-1-5-21-1000";

fn status_after_commit(outcome: Option<Result<CommitResult>>) -> Reply {
    // An empty channel with a live sender represents a commit in progress.
    let (sender, receiver) = mpsc::sync_channel(1);
    if let Some(result) = outcome {
        sender.send(result).unwrap();
    }
    let mut state = generation_tests::service_state_with_receiver(receiver);
    Reply::Job(job_status_response(&mut state, JOB).unwrap())
}

fn cases() -> [(&'static str, Reply); 18] {
    // The constructors validate fixed metadata in memory, without opening a path or key.
    let root = RegisteredRoot::from_canonical_identity(
        "library-d",
        "sample-app",
        RootKind::Library,
        r"\\?\D:\7Launcher\Игры",
        DirectoryIdentity {
            volume_serial: 42,
            file_id: [7; 16],
        },
        SID,
    )
    .unwrap();
    let scope = RegisteredRegistryScope::new(
        "sample-language",
        "sample-app",
        RegistryView::Registry32,
        r"SOFTWARE\ExampleVendor\SampleApp",
        vec![AllowedRegistryValue {
            name: "Language".to_owned(),
            value_type: RegistryValueKind::String,
        }],
        SID,
    )
    .unwrap();
    let committed = |cleanup_pending| {
        status_after_commit(Some(Ok(CommitResult {
            cleanup_pending,
            generation: 7,
            job_id: JOB.to_owned(),
        })))
    };
    let rejected = |code| status_after_commit(Some(Err(MaintenanceError::policy_rejection(code))));
    [
        ("get_status", status_response(1, 2)),
        (
            "get_root_status",
            root_status_response(root.root_id(), &root),
        ),
        (
            "get_registry_scope_status",
            scope_status_response(scope.scope_id(), &scope),
        ),
        ("register_root", root_change_response(root.root_id())),
        ("unregister_root", root_change_response("library-e")),
        (
            "register_registry_scope",
            scope_change_response(scope.scope_id()),
        ),
        (
            "unregister_registry_scope",
            scope_change_response("sample-video"),
        ),
        (
            "apply_registry_set",
            registry_set_response(scope.scope_id(), 7, 1),
        ),
        ("prepare_file_set", prepare_response(JOB)),
        (
            "commit_job",
            Reply::Job(active_job_response(JOB, "committing")),
        ),
        (
            "job_prepared",
            Reply::Job(active_job_response(JOB, "prepared")),
        ),
        ("job_committing", status_after_commit(None)),
        ("job_committed", committed(false)),
        ("job_committed_cleanup_pending", committed(true)),
        ("job_rolled_back", rejected(ErrorCode::TransactionIo)),
        ("job_failed", rejected(ErrorCode::RecoveryIncomplete)),
        (
            "error_with_status",
            maintenance_error_response(&MaintenanceError::with_platform_status(
                ErrorCode::RegistryScopeUnauthorized,
                "registry scope unavailable",
                5,
            )),
        ),
        (
            "error_without_status",
            maintenance_error_response(&MaintenanceError::new(
                ErrorCode::ProtocolInvalid,
                "request and authorization decision did not match",
            )),
        ),
    ]
}

fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/responses")
}

fn responses() -> Vec<(PathBuf, Vec<u8>)> {
    let dir = directory();
    cases()
        .into_iter()
        .map(|(name, mut value)| {
            if matches!(
                name,
                "get_status" | "get_root_status" | "get_registry_scope_status"
            ) {
                let version = match &mut value {
                    Reply::Status(v) => &mut v.service_version,
                    Reply::RootStatus(v) => &mut v.service_version,
                    Reply::ScopeStatus(v) => &mut v.service_version,
                    _ => panic!("missing service version in {name}"),
                };
                assert_eq!(version.as_str(), env!("CARGO_PKG_VERSION"), "{name}");
                *version = "<version>".into();
            }
            let bytes = response::encode_response(&value).unwrap();
            assert!(bytes.len() <= MAX_IPC_MESSAGE_BYTES, "{name}");
            (dir.join(format!("{name}.json")), bytes)
        })
        .collect()
}

#[test]
fn response_golden_bytes() {
    for (path, actual) in responses() {
        let expected =
            fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(actual, expected, "{}", path.display());
    }
}

#[test]
#[ignore = "one-time capture of reviewed v1 response fixtures"]
fn write_response_golden() {
    let fixtures = responses();
    for (path, _) in &fixtures {
        assert!(
            !path.try_exists().unwrap(),
            "refusing to overwrite {}",
            path.display()
        );
    }
    fs::create_dir_all(directory()).unwrap();
    for (path, bytes) in fixtures {
        File::create_new(path).unwrap().write_all(&bytes).unwrap();
    }
}
