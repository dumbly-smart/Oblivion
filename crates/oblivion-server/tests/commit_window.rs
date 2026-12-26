#![cfg(all(unix, feature = "test-failpoints"))]

use ed25519_dalek::SigningKey;
use oblivion_anchor::{UnixAnchorClient, serve_unix};
use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Envelope, PAYLOAD_BYTES};
use oblivion_server::invocation::sign_request;
use oblivion_store::CheckpointAnchor;
use rand::RngCore;
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener, process::ExitStatusExt},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const SLOT: &str = "server-state-v1";
const PUBLISH_EVENT: &[u8; 5] = b"OBPP\x01";

#[test]
fn killing_worker_after_publication_before_commit_preserves_prior_generation_and_retry() {
    let root = std::env::temp_dir().join(format!(
        "oblivion-commit-window-{}-{}",
        std::process::id(),
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = root.join("anchor.sock");
    let database = root.join("anchor.sqlite");
    let server_socket = socket.clone();
    let server_database = database.clone();
    let _anchor = std::thread::spawn(move || {
        serve_unix(
            server_socket,
            server_database,
            Zeroizing::new([0x93; 32]),
            0o600,
        )
        .unwrap();
    });
    wait_for_path(&socket);

    let state_dir = root.join("state");
    let key = SigningKey::from_bytes(&[0x6c; 32]);
    let mut first_request = stateful_request(1);
    let first_token = sign_request(&mut first_request, 0, [0x91; 16], &key);
    let mut retry_request = stateful_request(2);
    let retry_token = sign_request(&mut retry_request, 0, [0x92; 16], &key);

    let (mut first_worker, mut first_input, mut first_output, mut first_client) =
        start_worker(&root.join("first"), &state_dir, &socket, None);
    let first_response = send_request(
        &mut first_input,
        &mut first_output,
        &mut first_client,
        0,
        &first_request,
    );
    drop(first_input);
    assert!(first_worker.wait().unwrap().success());
    assert_eq!(first_response[0], 0);
    assert_eq!(
        u32::from_le_bytes(first_response[1..5].try_into().unwrap()),
        1
    );

    let mut checkpoint = UnixAnchorClient::checkpoint(&socket, SLOT).unwrap();
    let first_checkpoint = checkpoint.load().unwrap().unwrap();
    assert_eq!(first_checkpoint.generation(), 1);
    let first_snapshot_id = first_checkpoint.snapshot_id().to_owned();
    drop(first_checkpoint);
    drop(checkpoint);
    let first_receipt = UnixAnchorClient::invocation(&socket, SLOT)
        .unwrap()
        .load(&first_token)
        .unwrap()
        .unwrap();
    assert_eq!(first_receipt.response(), first_response);

    let barrier_path = root.join("after-publish.sock");
    let barrier_listener = UnixListener::bind(&barrier_path).unwrap();
    barrier_listener.set_nonblocking(true).unwrap();
    let (mut interrupted_worker, mut interrupted_input, interrupted_output, mut interrupted_client) =
        start_worker(
            &root.join("interrupted"),
            &state_dir,
            &socket,
            Some(&barrier_path),
        );
    interrupted_input
        .write_all(
            interrupted_client
                .send(0, &retry_request)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    interrupted_input.flush().unwrap();

    let started = Instant::now();
    let (mut barrier, _) = loop {
        match barrier_listener.accept() {
            Ok(connection) => break connection,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "worker did not reach post-publish barrier"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("post-publish barrier accept failed: {error}"),
        }
    };
    barrier
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut event = [0; PUBLISH_EVENT.len()];
    barrier.read_exact(&mut event).unwrap();
    assert_eq!(&event, PUBLISH_EVENT);

    // The failpoint blocks inside DurableState::finish before the witness
    // commit call. Killing the worker here proves this is an orphan, not a
    // request whose commit merely has an unknown reply.
    interrupted_worker.kill().unwrap();
    let status = interrupted_worker.wait().unwrap();
    assert_eq!(status.signal(), Some(9));
    drop(interrupted_input);
    drop(interrupted_output);
    drop(interrupted_client);
    drop(barrier);

    let mut checkpoint = UnixAnchorClient::checkpoint(&socket, SLOT).unwrap();
    let after_kill = checkpoint.load().unwrap().unwrap();
    assert_eq!(after_kill.generation(), 1);
    assert_eq!(after_kill.snapshot_id(), first_snapshot_id);
    drop(after_kill);
    drop(checkpoint);
    let invocation_anchor = UnixAnchorClient::invocation(&socket, SLOT).unwrap();
    assert_eq!(
        invocation_anchor
            .load(&first_token)
            .unwrap()
            .unwrap()
            .response(),
        first_response
    );
    assert!(invocation_anchor.load(&retry_token).unwrap().is_none());
    drop(invocation_anchor);
    assert_eq!(
        snapshot_count(&state_dir),
        2,
        "published retry snapshot is orphaned"
    );

    let (mut retry_worker, mut retry_input, mut retry_output, mut retry_client) =
        start_worker(&root.join("retry"), &state_dir, &socket, None);
    assert_eq!(
        snapshot_count(&state_dir),
        1,
        "startup prunes the unanchored snapshot"
    );
    let replay = send_request(
        &mut retry_input,
        &mut retry_output,
        &mut retry_client,
        0,
        &first_request,
    );
    assert_eq!(replay, first_response);
    let retried = send_request(
        &mut retry_input,
        &mut retry_output,
        &mut retry_client,
        1,
        &retry_request,
    );
    assert_eq!(retried[0], 0);
    assert_eq!(u32::from_le_bytes(retried[1..5].try_into().unwrap()), 2);
    drop(retry_input);
    assert!(retry_worker.wait().unwrap().success());

    let invocation_anchor = UnixAnchorClient::invocation(&socket, SLOT).unwrap();
    assert_eq!(
        invocation_anchor
            .load(&retry_token)
            .unwrap()
            .unwrap()
            .response(),
        retried
    );
    drop(invocation_anchor);
    let mut checkpoint = UnixAnchorClient::checkpoint(&socket, SLOT).unwrap();
    assert_eq!(checkpoint.load().unwrap().unwrap().generation(), 2);
    drop(checkpoint);

    let (mut replay_worker, mut replay_input, mut replay_output, mut replay_client) =
        start_worker(&root.join("replay"), &state_dir, &socket, None);
    let replayed_retry = send_request(
        &mut replay_input,
        &mut replay_output,
        &mut replay_client,
        0,
        &retry_request,
    );
    assert_eq!(replayed_retry, retried);
    drop(replay_input);
    assert!(replay_worker.wait().unwrap().success());
    let mut checkpoint = UnixAnchorClient::checkpoint(&socket, SLOT).unwrap();
    assert_eq!(checkpoint.load().unwrap().unwrap().generation(), 2);
    assert_eq!(snapshot_count(&state_dir), 1);
    let _ = fs::remove_dir_all(root);
}

fn stateful_request(invocation_byte: u8) -> [u8; PAYLOAD_BYTES] {
    let mut payload = [0; PAYLOAD_BYTES];
    payload[0] = 1;
    payload[1..5].copy_from_slice(&4u32.to_be_bytes());
    payload[5] = 10;
    payload[6] = invocation_byte;
    payload
}

fn start_worker(
    output_dir: &Path,
    state_dir: &Path,
    socket: &Path,
    barrier: Option<&Path>,
) -> (Child, ChildStdin, ChildStdout, Endpoint) {
    fs::create_dir(output_dir).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_oblivion-server"));
    command
        .args(["executor-worker", output_dir.to_str().unwrap()])
        .env("OBLIVION_ANCHOR_SOCKET", socket)
        .env("OBLIVION_ANCHOR_STATE_DIR", state_dir)
        .env("OBLIVION_EXECUTION_DEADLINE_MS", "250")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(path) = barrier {
        command.env("OBLIVION_TEST_PAUSE_AFTER_SNAPSHOT_PUBLISH", path);
    }
    let mut child = command.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    let mut ready = [0; 1];
    output.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [1]);
    (child, input, output, client)
}

fn send_request(
    input: &mut ChildStdin,
    output: &mut ChildStdout,
    client: &mut Endpoint,
    epoch: u64,
    payload: &[u8; PAYLOAD_BYTES],
) -> [u8; PAYLOAD_BYTES] {
    input
        .write_all(client.send(epoch, payload).unwrap().as_bytes())
        .unwrap();
    input.flush().unwrap();
    let mut bytes = [0; ENVELOPE_BYTES];
    output.read_exact(&mut bytes).unwrap();
    client
        .receive(&Envelope::from_bytes(&bytes).unwrap())
        .unwrap()
}

fn wait_for_path(path: &Path) {
    let started = Instant::now();
    while !path.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "anchor socket did not appear"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn snapshot_count(state_dir: &Path) -> usize {
    fs::read_dir(state_dir.join("snapshots"))
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "snapshot")
        })
        .count()
}
