#![cfg(unix)]

mod common;

use common::ChildGuard;
use oblivion_anchor::UnixAnchorClient;
use oblivion_store::{
    CheckpointAnchor, MemoryBackend, RECURSIVE_DEFAULT_STASH_LIMIT, RecursiveOram,
    TrustedCheckpoint,
};
use std::{
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[test]
fn recursive_anchor_restart_restores_state() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-recursive-restart-{}-{nonce}",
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
    let mut store = RecursiveOram::new(
        8,
        16,
        RECURSIVE_DEFAULT_STASH_LIMIT,
        MemoryBackend::default(),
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
    let mut restored =
        RecursiveOram::restore(&snapshot, &trusted, MemoryBackend::default()).unwrap();
    assert_eq!(restored.read(3).unwrap(), vec![0xa7; 16]);

    service.kill().unwrap();
    service.wait().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
