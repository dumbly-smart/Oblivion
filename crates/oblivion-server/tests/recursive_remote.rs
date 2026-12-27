//! A recursive-ORAM worker process, the real `oblivion-anchor-remote` witness process
//! and a shared snapshot directory, with both processes killed by SIGKILL.
//!
//! This evidence is limited to processes on one host. It says nothing about power loss,
//! kernel or filesystem failure, or separate hosts. The witness receives the snapshot
//! key and is trusted with snapshot confidentiality.
#![cfg(unix)]

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use ed25519_dalek::SigningKey;
use oblivion_anchor::{
    Error as AnchorError, SignedInvocationId, TlsInvocationAnchor, mtls_client_config_from_pem,
};
use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Envelope, PAYLOAD_BYTES};
use oblivion_server::invocation::sign_request;
use oblivion_store::{
    CheckpointAnchor, Error as StoreError, MemoryBackend, PathOram, RecursiveOram,
    TrustedCheckpoint,
};
use rand::RngCore;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};

const SLOT: &str = "recursive-worker";
const SIGKILL: i32 = 9;

/// Kills and reaps a child process even if an assertion panics.
struct ChildGuard(Child);

impl ChildGuard {
    fn sigkill(mut self) {
        self.0.kill().unwrap();
        assert_eq!(self.0.wait().unwrap().signal(), Some(SIGKILL));
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn test_temp_root(prefix: &str) -> PathBuf {
    let base = std::env::var_os("OBLIVION_TEST_TEMP_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    fs::create_dir_all(&base).unwrap();
    let root = base.join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    root
}

/// Builds the witness binary and returns its path. Cargo provides
/// `CARGO_BIN_EXE_*` only for the package under test, so a build is the only way to be
/// sure that the binary matches the source. It is a no-op after a workspace build.
fn witness_binary() -> PathBuf {
    let profile_dir = Path::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .parent()
        .unwrap();
    let profile = match profile_dir.file_name().unwrap().to_str().unwrap() {
        "debug" => "dev",
        other => other,
    };
    let mut command = Command::new(env!("CARGO"));
    // Build scripts track some of the package variables that Cargo sets for a test, so
    // leaving them in place would force needless rebuilds.
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|name| {
            name.starts_with("CARGO_PKG_") || name.starts_with("CARGO_MANIFEST_")
        }) {
            command.env_remove(name);
        }
    }
    let output = command
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", "--locked", "--offline", "--message-format=json"])
        .args(["-p", "oblivion-anchor", "--bin", "oblivion-anchor-remote"])
        .args(["--profile", profile, "--target-dir"])
        .arg(profile_dir.parent().unwrap())
        .stderr(Stdio::inherit())
        .output()
        .unwrap();
    assert!(output.status.success(), "witness build failed");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find_map(|message| message["executable"].as_str().map(PathBuf::from))
        .expect("Cargo reported the witness executable")
}

struct Fixture {
    root: PathBuf,
    witness_binary: PathBuf,
    address: SocketAddr,
    shared_root: PathBuf,
    shared_slot: PathBuf,
}

// Certificate helpers copied from crates/oblivion-anchor/tests/remote_mtls.rs, with PEM
// files because both processes read their identities from disk.

fn signed_identity(
    host: &str,
    eku: ExtendedKeyUsagePurpose,
    issuer: &Issuer<'_, &KeyPair>,
) -> (Certificate, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![host.to_owned()]).unwrap();
    params.extended_key_usages = vec![eku];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let cert = params.signed_by(&key, issuer).unwrap();
    (cert, key)
}

impl Fixture {
    fn new() -> Self {
        let witness_binary = witness_binary();
        let root = test_temp_root("oblivion-recursive-remote");

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec!["recursive-remote-root".into()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);
        let (server, server_key) =
            signed_identity("localhost", ExtendedKeyUsagePurpose::ServerAuth, &issuer);
        let (client, client_key) = signed_identity(
            "oblivion-worker",
            ExtendedKeyUsagePurpose::ClientAuth,
            &issuer,
        );

        let write_secret = |name: &str, bytes: &[u8]| {
            let path = root.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        };
        fs::write(root.join("ca.pem"), ca.pem()).unwrap();
        fs::write(root.join("server.pem"), server.pem()).unwrap();
        fs::write(root.join("client.pem"), client.pem()).unwrap();
        write_secret("server.key", server_key.serialize_pem().as_bytes());
        write_secret("client.key", client_key.serialize_pem().as_bytes());
        write_secret("master.key", &[0x5a; 32]);
        let fingerprint: String = Sha256::digest(client.der().as_ref())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        fs::write(
            root.join("policy.json"),
            format!(
                "{{\"version\":1,\"clients\":[{{\"certificate_sha256\":\"{fingerprint}\",\"slots\":[\"{SLOT}\"]}}]}}"
            ),
        )
        .unwrap();

        let shared_root = root.join("shared-snapshots");
        let shared_slot = shared_root.join(format!("slot-{SLOT}"));
        fs::create_dir_all(&shared_slot).unwrap();
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        Self {
            root,
            witness_binary,
            address,
            shared_root,
            shared_slot,
        }
    }

    /// Starts the witness process. Every start uses the same address and database.
    fn start_witness(&self) -> ChildGuard {
        let mut child = ChildGuard(
            Command::new(&self.witness_binary)
                .arg("serve")
                .arg(self.address.to_string())
                .args(
                    [
                        "witness.sqlite",
                        "master.key",
                        "server.pem",
                        "server.key",
                        "ca.pem",
                        "policy.json",
                    ]
                    .map(|name| self.root.join(name)),
                )
                .env_remove("OBLIVION_ANCHOR_RATE_TOKENS")
                .env_remove("OBLIVION_ANCHOR_RATE_INTERVAL_MS")
                .env_remove("OBLIVION_ANCHOR_RATE_BURST")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(self.address).is_err() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "witness exited before it listened"
            );
            assert!(Instant::now() < deadline, "witness never listened");
            thread::sleep(Duration::from_millis(20));
        }
        child
    }

    /// A witness client that holds the writer lease until it is dropped.
    fn client(&self) -> Result<TlsInvocationAnchor, AnchorError> {
        let tls = mtls_client_config_from_pem(
            self.root.join("ca.pem"),
            self.root.join("client.pem"),
            self.root.join("client.key"),
        )
        .unwrap();
        TlsInvocationAnchor::new(self.address, "localhost", SLOT, tls, PAYLOAD_BYTES)
    }

    /// Starts a recursive worker whose private state directory is new, so that any
    /// restored state comes from the shared directory. Returns before readiness.
    fn spawn_worker(&self, name: &str) -> Worker {
        self.spawn_worker_with(name, &[])
    }

    fn spawn_worker_with(&self, name: &str, extra_settings: &[(&str, &Path)]) -> Worker {
        let output_dir = self.root.join(name);
        fs::create_dir(&output_dir).unwrap();
        let state_dir = self.root.join(format!("{name}-state"));
        assert!(!state_dir.exists());
        let stderr_path = output_dir.join("worker-stderr.log");
        let mut command = Command::new(env!("CARGO_BIN_EXE_oblivion-server"));
        command.args(["executor-worker", output_dir.to_str().unwrap()]);
        for (setting, _) in std::env::vars_os() {
            if setting
                .to_str()
                .is_some_and(|setting| setting.starts_with("OBLIVION_"))
            {
                command.env_remove(setting);
            }
        }
        let mut child = ChildGuard(
            command
                .env("OBLIVION_ORAM_STORE", "recursive")
                .env("OBLIVION_ANCHOR_STATE_DIR", state_dir)
                .env("OBLIVION_SHARED_SNAPSHOT_DIR", &self.shared_root)
                .env("OBLIVION_EXECUTION_DEADLINE_MS", "250")
                .env(
                    "OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS",
                    self.address.to_string(),
                )
                .env("OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME", "localhost")
                .env("OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT", SLOT)
                .env(
                    "OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM",
                    self.root.join("ca.pem"),
                )
                .env(
                    "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM",
                    self.root.join("client.pem"),
                )
                .env(
                    "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM",
                    self.root.join("client.key"),
                )
                .envs(extra_settings.iter().copied())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(fs::File::create(&stderr_path).unwrap())
                .spawn()
                .unwrap(),
        );
        let mut input = child.0.stdin.take().unwrap();
        let output = child.0.stdout.take().unwrap();
        let client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
        Worker {
            child,
            input,
            output,
            client,
            stderr_path,
            epoch: 0,
        }
    }

    fn snapshots(&self) -> usize {
        fs::read_dir(&self.shared_slot).unwrap().count()
    }

    fn snapshot_path(&self, snapshot_id: &str) -> PathBuf {
        self.shared_slot.join(format!("{snapshot_id}.snapshot"))
    }

    /// Restores the shared snapshot that the witness names, checks that only the
    /// recursive store accepts it, and returns its generation and counter.
    fn anchored_state(&self, anchor: &mut TlsInvocationAnchor) -> (u64, u32) {
        let record = CheckpointAnchor::load(anchor).unwrap().unwrap();
        let trusted = TrustedCheckpoint::from_secret_bytes(record.secret_handle()).unwrap();
        let path = self.snapshot_path(record.snapshot_id());
        assert!(matches!(
            PathOram::restore(&path, &trusted, MemoryBackend::default()),
            Err(StoreError::Authentication)
        ));
        let mut store = RecursiveOram::restore(&path, &trusted, MemoryBackend::default()).unwrap();
        let block = store.read(0).unwrap();
        (
            record.generation(),
            u32::from_le_bytes(block[..4].try_into().unwrap()),
        )
    }
}

struct Worker {
    child: ChildGuard,
    input: ChildStdin,
    output: ChildStdout,
    client: Endpoint,
    stderr_path: PathBuf,
    epoch: u64,
}

impl Worker {
    fn stderr(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap()
    }

    /// Waits for readiness, then sends one dummy request: the first execution can be
    /// slower than the test deadline.
    fn ready(mut self) -> Self {
        let mut ready = [0; 1];
        if let Err(error) = self.output.read_exact(&mut ready) {
            panic!("worker was not ready: {error}; {}", self.stderr());
        }
        assert_eq!(ready, [1]);
        self.send(&[0; PAYLOAD_BYTES]);
        self
    }

    fn send(&mut self, payload: &[u8; PAYLOAD_BYTES]) -> [u8; PAYLOAD_BYTES] {
        self.submit(payload);
        self.receive()
    }

    fn submit(&mut self, payload: &[u8; PAYLOAD_BYTES]) {
        let request = self.client.send(self.epoch, payload).unwrap();
        self.epoch += 1;
        self.input.write_all(request.as_bytes()).unwrap();
        self.input.flush().unwrap();
    }

    fn receive(&mut self) -> [u8; PAYLOAD_BYTES] {
        let mut response = [0; ENVELOPE_BYTES];
        if let Err(error) = self.output.read_exact(&mut response) {
            panic!("worker did not respond: {error}; {}", self.stderr());
        }
        self.client
            .receive(&Envelope::from_bytes(&response).unwrap())
            .unwrap()
    }

    fn finish(mut self) {
        drop(self.input);
        let status = self.child.0.wait().unwrap();
        assert!(
            status.success(),
            "{}",
            fs::read_to_string(&self.stderr_path).unwrap()
        );
    }

    /// Asserts that the worker exits unsuccessfully without writing another byte: neither
    /// readiness nor a response.
    fn assert_refused(mut self, expected: &str) {
        let mut byte = [0; 1];
        assert_eq!(self.output.read(&mut byte).unwrap(), 0);
        assert!(!self.child.0.wait().unwrap().success());
        let stderr = self.stderr();
        assert!(
            stderr.contains(expected),
            "unexpected worker error: {stderr}"
        );
    }
}

/// A signed request that increments the stateful function's counter, and its token.
fn counter_request(invocation_id: [u8; 16]) -> ([u8; PAYLOAD_BYTES], SignedInvocationId) {
    let mut payload = [0; PAYLOAD_BYTES];
    payload[0] = 1;
    payload[1..5].copy_from_slice(&4u32.to_be_bytes());
    let key = SigningKey::from_bytes(&[0x77; 32]);
    let token = sign_request(&mut payload, 0, invocation_id, &key);
    (payload, token)
}

#[track_caller]
fn assert_counter(response: &[u8; PAYLOAD_BYTES], expected: u32) {
    assert_eq!(response[0], 0);
    assert_eq!(
        u32::from_le_bytes(response[1..5].try_into().unwrap()),
        expected
    );
}

/// Takes about 35 seconds: a killed worker cannot release its 30-second writer lease.
#[test]
fn recursive_worker_state_survives_worker_and_witness_kill() {
    let fixture = Fixture::new();
    let (first_payload, first_token) = counter_request([0x51; 16]);
    let (second_payload, second_token) = counter_request([0x52; 16]);
    let (third_payload, third_token) = counter_request([0x53; 16]);

    let witness = fixture.start_witness();
    let mut worker = fixture.spawn_worker("first-run").ready();
    let first_response = worker.send(&first_payload);
    let second_response = worker.send(&second_payload);
    assert_counter(&first_response, 1);
    assert_counter(&second_response, 2);
    assert_eq!(fixture.snapshots(), 2);

    // The worker holds the lease and has answered both requests. Neither process gets a
    // chance to shut down cleanly.
    worker.child.sigkill();
    witness.sigkill();
    let witness = fixture.start_witness();

    // The restarted witness still enforces the killed worker's lease.
    assert!(matches!(
        fixture.client(),
        Err(AnchorError::WriterLeaseAlreadyActive)
    ));
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut anchor = loop {
        match fixture.client() {
            Ok(anchor) => break anchor,
            Err(AnchorError::WriterLeaseAlreadyActive) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(250));
            }
            Err(error) => panic!("writer lease did not expire: {error}"),
        }
    };
    let first_receipt = anchor.load(&first_token).unwrap().unwrap();
    let second_receipt = anchor.load(&second_token).unwrap().unwrap();
    assert_eq!(first_receipt.response(), first_response);
    assert_eq!(first_receipt.generation(), 1);
    assert_eq!(second_receipt.response(), second_response);
    assert_eq!(second_receipt.generation(), 2);
    assert_eq!(fixture.anchored_state(&mut anchor), (2, 2));
    drop(anchor);

    // Untrusted shared storage serves the older snapshot under the anchored name.
    let current = fixture.snapshot_path(second_receipt.snapshot_id());
    let current_bytes = fs::read(&current).unwrap();
    fs::copy(fixture.snapshot_path(first_receipt.snapshot_id()), &current).unwrap();
    fixture
        .spawn_worker("rolled-back-run")
        .assert_refused("Error: Authentication");
    fs::write(&current, current_bytes).unwrap();

    let mut worker = fixture.spawn_worker("second-run").ready();
    assert_eq!(worker.send(&first_payload), first_response);
    assert_eq!(fixture.snapshots(), 2, "a replay creates no snapshot");
    let third_response = worker.send(&third_payload);
    assert_counter(&third_response, 3);
    worker.finish();

    assert_eq!(fixture.snapshots(), 3, "shared snapshots are append-only");
    let mut anchor = fixture.client().unwrap();
    let third_receipt = anchor.load(&third_token).unwrap().unwrap();
    assert_eq!(third_receipt.response(), third_response);
    assert_eq!(third_receipt.generation(), 3);
    assert_eq!(fixture.anchored_state(&mut anchor), (3, 3));
    drop(anchor);
    witness.sigkill();
    let _ = fs::remove_dir_all(&fixture.root);
}

/// The witness is killed and restarted while a worker is paused after it published a
/// shared snapshot and before it sent the anchor commit.
///
/// The witness keeps the writer lease and its fencing token in SQLite, so the restart
/// changes neither. That leaves one correct outcome on each side of the lease expiry:
/// within the lease the released worker must commit exactly the published snapshot, and
/// after it the worker must fail with `WriterLeaseLost` and acknowledge nothing.
#[cfg(feature = "test-failpoints")]
mod commit_window {
    use super::*;
    use oblivion_anchor::AnchorDatabase;
    use std::{
        collections::BTreeSet,
        os::unix::net::{UnixListener, UnixStream},
    };
    use zeroize::Zeroizing;

    const PAUSE_SETTING: &str = "OBLIVION_TEST_PAUSE_AFTER_SNAPSHOT_PUBLISH";
    const PUBLISH_EVENT: &[u8; 5] = b"OBPP\x01";

    /// Waits for the worker to report that it is paused. Writing 1 releases it.
    fn accept_pause(listener: &UnixListener, worker: &Worker) -> UnixStream {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut pause = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "worker never paused: {}",
                        worker.stderr()
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("pause accept failed: {error}"),
            }
        };
        pause
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut event = [0; PUBLISH_EVENT.len()];
        pause.read_exact(&mut event).unwrap();
        assert_eq!(&event, PUBLISH_EVENT);
        pause
    }

    fn snapshot_ids(fixture: &Fixture) -> BTreeSet<String> {
        fs::read_dir(&fixture.shared_slot)
            .unwrap()
            .map(|entry| {
                let name = entry.unwrap().file_name().into_string().unwrap();
                name.strip_suffix(".snapshot").unwrap().to_owned()
            })
            .collect()
    }

    struct PausedCommit {
        fixture: Fixture,
        first_token: SignedInvocationId,
        first_response: [u8; PAYLOAD_BYTES],
        second_payload: [u8; PAYLOAD_BYTES],
        second_token: SignedInvocationId,
        /// Published by the paused worker, and not named by the witness.
        published_id: String,
    }

    /// Commits generation 1, pauses the same worker in the commit window of generation 2,
    /// kills the witness, and checks that its database still ends at generation 1. The
    /// witness is down on return.
    fn pause_and_kill_witness() -> (PausedCommit, Worker, UnixStream) {
        let fixture = Fixture::new();
        let (first_payload, first_token) = counter_request([0x61; 16]);
        let (second_payload, second_token) = counter_request([0x62; 16]);
        let pause_path = fixture.root.join("p.sock");
        let listener = UnixListener::bind(&pause_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let witness = fixture.start_witness();
        let mut worker = fixture
            .spawn_worker_with("paused-run", &[(PAUSE_SETTING, &pause_path)])
            .ready();
        worker.submit(&first_payload);
        accept_pause(&listener, &worker).write_all(&[1]).unwrap();
        let first_response = worker.receive();
        assert_counter(&first_response, 1);
        let before = snapshot_ids(&fixture);
        assert_eq!(before.len(), 1);

        worker.submit(&second_payload);
        let pause = accept_pause(&listener, &worker);
        let after = snapshot_ids(&fixture);
        assert_eq!(after.len(), 2, "the second snapshot is published");
        let published_id = after.difference(&before).next().unwrap().clone();
        witness.sigkill();

        let mut database = AnchorDatabase::open(
            fixture.root.join("witness.sqlite"),
            Zeroizing::new([0x5a; 32]),
        )
        .unwrap();
        let checkpoint = database
            .checkpoint_anchor(SLOT)
            .unwrap()
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.generation(), 1);
        assert!(before.contains(checkpoint.snapshot_id()));
        assert!(
            database
                .load_invocation_receipt(SLOT, &second_token)
                .unwrap()
                .is_none(),
            "the worker is paused before the commit"
        );
        let paused = PausedCommit {
            fixture,
            first_token,
            first_response,
            second_payload,
            second_token,
            published_id,
        };
        (paused, worker, pause)
    }

    impl PausedCommit {
        /// Checks that the first receipt is unchanged, and that the second receipt, the
        /// anchored checkpoint and the restored counter describe one generation-2 state.
        /// Returns the snapshot ID of that state.
        fn assert_advanced_once(&self, second_response: &[u8; PAYLOAD_BYTES]) -> String {
            let mut anchor = self.fixture.client().unwrap();
            let first = anchor.load(&self.first_token).unwrap().unwrap();
            assert_eq!(first.generation(), 1);
            assert_eq!(first.response(), self.first_response);
            let second = anchor.load(&self.second_token).unwrap().unwrap();
            assert_eq!(second.generation(), 2);
            assert_eq!(second.response(), second_response);
            let checkpoint = CheckpointAnchor::load(&mut anchor).unwrap().unwrap();
            assert_eq!(checkpoint.snapshot_id(), second.snapshot_id());
            assert_eq!(self.fixture.anchored_state(&mut anchor), (2, 2));
            second.snapshot_id().to_owned()
        }
    }

    #[test]
    fn paused_recursive_commit_succeeds_after_witness_restart_within_its_lease() {
        let (paused, mut worker, mut pause) = pause_and_kill_witness();
        let fixture = &paused.fixture;
        let witness = fixture.start_witness();
        assert!(matches!(
            fixture.client(),
            Err(AnchorError::WriterLeaseAlreadyActive)
        ));

        pause.write_all(&[1]).unwrap();
        let second_response = worker.receive();
        assert_counter(&second_response, 2);
        worker.finish();
        assert_eq!(
            paused.assert_advanced_once(&second_response),
            paused.published_id,
            "the witness names the snapshot published before the pause"
        );

        let mut retry = fixture.spawn_worker("retry-run").ready();
        assert_eq!(retry.send(&paused.second_payload), second_response);
        retry.finish();
        assert_eq!(fixture.snapshots(), 2, "a retry creates no snapshot");
        assert_eq!(
            paused.assert_advanced_once(&second_response),
            paused.published_id
        );
        witness.sigkill();
        let _ = fs::remove_dir_all(&fixture.root);
    }

    /// Takes about 35 seconds: the witness stays down for the whole 30-second lease.
    #[test]
    fn paused_recursive_commit_is_refused_after_its_lease_expires_during_witness_downtime() {
        let (paused, worker, mut pause) = pause_and_kill_witness();
        let fixture = &paused.fixture;
        // No renewal can succeed while the witness is down, so after this wait both the
        // witness and the worker's own renewal thread treat the lease as expired.
        thread::sleep(Duration::from_secs(32));
        let witness = fixture.start_witness();

        // The client retries on a new worker, which takes the lease and commits.
        let mut retry = fixture.spawn_worker("retry-run").ready();
        let second_response = retry.send(&paused.second_payload);
        assert_counter(&second_response, 2);

        pause.write_all(&[1]).unwrap();
        worker.assert_refused("Error: WriterLeaseLost");
        assert_eq!(retry.send(&paused.second_payload), second_response);
        retry.finish();

        assert_ne!(
            paused.assert_advanced_once(&second_response),
            paused.published_id,
            "the refused snapshot is never anchored"
        );
        assert_eq!(fixture.snapshots(), 3, "shared snapshots are append-only");
        witness.sigkill();
        let _ = fs::remove_dir_all(&fixture.root);
    }
}
