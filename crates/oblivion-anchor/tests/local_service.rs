#![cfg(unix)]

mod common;

use common::ChildGuard;
use oblivion_anchor::{Error, UnixAnchorClient};
use oblivion_registry::{RegistryCatalogAnchor, RegistryCatalogState, RegistryVersionAnchor};
use oblivion_store::{CheckpointAnchor, Config, FileBackend, PathOram, TrustedCheckpoint};
use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Polls for `socket` and returns an error on timeout or early child exit.
fn wait_for_socket(service: &mut ChildGuard, socket: &Path, attempts: u32) -> Result<(), String> {
    for _ in 0..attempts {
        if socket.exists() {
            return Ok(());
        }
        if let Some(status) = service.try_wait().map_err(|error| error.to_string())? {
            return Err(format!("anchor service exited before readiness: {status}"));
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err("anchor service did not create its Unix socket".to_owned())
}

#[test]
fn startup_timeout_kills_and_reaps_guarded_child() {
    let socket = std::env::temp_dir().join(format!(
        "oblivion-anchor-never-ready-{}.sock",
        std::process::id()
    ));
    let mut service = ChildGuard(
        Command::new("sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let pid = service.id();
    let error = wait_for_socket(&mut service, &socket, 5).unwrap_err();
    assert!(
        error.contains("did not create"),
        "unexpected error: {error}"
    );
    assert!(
        Path::new(&format!("/proc/{pid}")).exists(),
        "child must still be running before the guard drops"
    );
    drop(service);
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "guard drop must kill and reap the timed-out child"
    );
}

#[test]
fn cli_service_runs_as_process_with_restricted_socket_and_persistent_registry_cas() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-service-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    let socket = root.join("anchor.sock");
    let database = root.join("anchor.sqlite");
    let key_file = root.join("master.key");
    std::fs::write(&key_file, [0x38; 32]).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut service = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_oblivion-anchor"))
            .args([
                "serve",
                socket.to_str().unwrap(),
                database.to_str().unwrap(),
                key_file.to_str().unwrap(),
                "0600",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let mut ready = false;
    for _ in 0..500 {
        if socket.exists() {
            ready = true;
            break;
        }
        if let Some(status) = service.try_wait().unwrap() {
            panic!("anchor service exited before readiness: {status}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(ready, "anchor service did not create its Unix socket");
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&database).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let mut registry = UnixAnchorClient::registry(&socket, "registry").unwrap();
    assert_eq!(registry.current_version().unwrap(), None);
    registry.compare_and_swap(None, 4).unwrap();
    assert_eq!(registry.current_version().unwrap(), Some(4));

    let mut catalog = UnixAnchorClient::catalog(&socket, "functions").unwrap();
    assert_eq!(catalog.current_catalog().unwrap(), None);
    let digest = [0x52; 32];
    catalog.compare_and_swap_catalog(None, 8, digest).unwrap();
    assert_eq!(
        catalog.current_catalog().unwrap(),
        Some(RegistryCatalogState::new(8, Some(digest)).unwrap())
    );

    service.kill().unwrap();
    service.wait().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_rejects_group_readable_master_key_before_binding_socket() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-key-mode-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    let socket = root.join("anchor.sock");
    let key_file = root.join("master.key");
    std::fs::write(&key_file, [0x38; 32]).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o640)).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_oblivion-anchor"))
        .args([
            "serve",
            socket.to_str().unwrap(),
            root.join("anchor.sqlite").to_str().unwrap(),
            key_file.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
    assert!(!socket.exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_opens_master_key_without_following_symlinks() {
    use std::os::unix::fs::symlink;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-key-link-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    let socket = root.join("anchor.sock");
    let target = root.join("target.key");
    let key_file = root.join("master.key");
    std::fs::write(&target, [0x38; 32]).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, &key_file).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_oblivion-anchor"))
        .args([
            "serve",
            socket.to_str().unwrap(),
            root.join("anchor.sqlite").to_str().unwrap(),
            key_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot open master key file"));
    assert!(!socket.exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_rejects_master_key_files_with_non_32_byte_lengths() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-key-length-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();

    for length in [0, 31, 33] {
        let socket = root.join(format!("anchor-{length}.sock"));
        let database = root.join(format!("anchor-{length}.sqlite"));
        let key_file = root.join(format!("master-{length}.key"));
        std::fs::write(&key_file, vec![0x38; length]).unwrap();
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_oblivion-anchor"))
            .args([
                "serve",
                socket.to_str().unwrap(),
                database.to_str().unwrap(),
                key_file.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "length {length}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("exactly 32 raw bytes"));
        assert!(!socket.exists());
    }

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_rejects_symlink_database_path_before_binding_socket() {
    use std::os::unix::fs::symlink;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-db-link-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    let socket = root.join("anchor.sock");
    let target = root.join("target.sqlite");
    let database = root.join("anchor.sqlite");
    let key_file = root.join("master.key");
    std::fs::write(&target, b"keep this target untouched").unwrap();
    std::fs::write(&key_file, [0x38; 32]).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, &database).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_oblivion-anchor"))
        .args([
            "serve",
            socket.to_str().unwrap(),
            database.to_str().unwrap(),
            key_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("database path must refer to a regular file"),
        "executable {:?}, status {:?}, unexpected stderr: {:?}",
        env!("CARGO_BIN_EXE_oblivion-anchor"),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!socket.exists());
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"keep this target untouched"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_service_restart_recovers_a_real_path_oram_checkpoint() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-oram-restart-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    let socket = root.join("anchor.sock");
    let database = root.join("anchor.sqlite");
    let key_file = root.join("master.key");
    let snapshot = root.join("snapshot-1");
    std::fs::write(&key_file, [0x39; 32]).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let spawn_service = || {
        ChildGuard(
            Command::new(env!("CARGO_BIN_EXE_oblivion-anchor"))
                .args([
                    "serve",
                    socket.to_str().unwrap(),
                    database.to_str().unwrap(),
                    key_file.to_str().unwrap(),
                    "0600",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let wait_until_ready = |service: &mut ChildGuard| {
        for _ in 0..500 {
            if socket.exists() {
                return;
            }
            if let Some(status) = service.try_wait().unwrap() {
                panic!("anchor service exited before readiness: {status}");
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("anchor service did not create its Unix socket");
    };

    let mut service = spawn_service();
    wait_until_ready(&mut service);
    let config = Config::new(8, 16).unwrap();
    let mut store = PathOram::new(
        config.clone(),
        FileBackend::create(root.join("working-store"), &config).unwrap(),
    )
    .unwrap();
    store.write(3, &[0xa7; 16]).unwrap();
    let mut anchor = UnixAnchorClient::checkpoint(&socket, "oram-state").unwrap();
    let checkpoint = store
        .checkpoint_anchored(&snapshot, "snapshot-1", &mut anchor)
        .unwrap();
    assert_eq!(checkpoint.generation(), 1);

    service.kill().unwrap();
    service.wait().unwrap();
    std::fs::remove_file(&socket).unwrap();
    let mut service = spawn_service();
    wait_until_ready(&mut service);
    let mut anchor = UnixAnchorClient::checkpoint(&socket, "oram-state").unwrap();
    let record = anchor.load().unwrap().unwrap();
    let trusted = TrustedCheckpoint::from_secret_bytes(record.secret_handle()).unwrap();
    assert_eq!(record.snapshot_id(), "snapshot-1");
    assert_eq!(trusted.generation(), 1);
    let backend = FileBackend::create(root.join("recovered-store"), &config).unwrap();
    let mut restored = PathOram::restore(&snapshot, &trusted, backend).unwrap();
    assert_eq!(restored.read(3).unwrap(), vec![0xa7; 16]);

    service.kill().unwrap();
    service.wait().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn invocation_writer_lock_child_process() {
    let Ok(socket) = std::env::var("OBLIVION_TEST_WRITER_LOCK_SOCKET") else {
        return;
    };
    let expected = std::env::var("OBLIVION_TEST_WRITER_LOCK_EXPECT")
        .expect("child lock expectation must be set");
    let result = UnixAnchorClient::invocation(socket, "state-a");
    if expected == "busy" {
        assert!(matches!(result, Err(Error::InvocationWriterAlreadyActive)));
    } else {
        assert!(result.is_ok());
    }
}

#[test]
fn invocation_writer_lock_excludes_another_process_for_same_slot() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-writer-lock-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    let socket = root.join("anchor.sock");
    let first = UnixAnchorClient::invocation(&socket, "state-a").unwrap();
    let lock_path = root.join("anchor.sock.state-a.writer-lock");
    assert_eq!(
        std::fs::metadata(lock_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let independent_slot = UnixAnchorClient::invocation(&socket, "state-b").unwrap();
    drop(independent_slot);

    let run_child = |expectation: &str| {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "invocation_writer_lock_child_process"])
            .env("OBLIVION_TEST_WRITER_LOCK_SOCKET", &socket)
            .env("OBLIVION_TEST_WRITER_LOCK_EXPECT", expectation)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    };

    assert!(run_child("busy"), "another process acquired the live slot");
    drop(first);
    assert!(run_child("available"), "released slot remained locked");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn invocation_writer_lock_rejects_a_symlink() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-writer-symlink-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    let socket = root.join("anchor.sock");
    let victim = root.join("victim");
    let lock_path = root.join("anchor.sock.state-a.writer-lock");
    std::fs::write(&victim, b"unchanged").unwrap();
    std::os::unix::fs::symlink(&victim, &lock_path).unwrap();
    assert!(UnixAnchorClient::invocation(&socket, "state-a").is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"unchanged");
    std::fs::remove_dir_all(root).unwrap();
}
