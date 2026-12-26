//! SIGKILL the real `oblivion-anchor-remote` witness process at the two
//! instrumented points around the final SQLite COMMIT of an invocation receipt.
//!
//! This evidence is limited to a local witness process killed by SIGKILL. It
//! says nothing about power loss, kernel or filesystem failure, or separate
//! hosts.
#![cfg(all(unix, feature = "test-failpoints"))]

use std::{
    fs,
    io::Read,
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, net::UnixListener, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{Signer, SigningKey};
use oblivion_anchor::{
    ClientAuthorizationPolicy, MAX_INVOCATION_RESPONSE_BYTES, SignedInvocationId,
    TlsInvocationAnchor, mtls_client_config,
};
use oblivion_store::CheckpointAnchorRecord;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use sha2::{Digest, Sha256};

const SLOT: &str = "runtime-slot";
const RESPONSE_CAPACITY: usize = 64;
const PAUSE_BEFORE: u8 = 0;
const PAUSE_AFTER: u8 = 1;

#[derive(Clone, Copy)]
enum KillPoint {
    BeforeCommit,
    AfterCommit,
}

impl KillPoint {
    fn env_name(self) -> &'static str {
        match self {
            Self::BeforeCommit => "before_commit",
            Self::AfterCommit => "after_commit",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::BeforeCommit => PAUSE_BEFORE,
            Self::AfterCommit => PAUSE_AFTER,
        }
    }
}

struct Paths {
    root: PathBuf,
    db: PathBuf,
    master_key: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    ca: PathBuf,
    policy: PathBuf,
    pause_socket: PathBuf,
}

/// Kills and reaps the witness child even if an assertion panics.
struct WitnessProcess(Child);

impl Drop for WitnessProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn unique_root(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-witness-kill-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&root).expect("test directory");
    root
}

fn handle(generation: u64) -> [u8; 88] {
    let mut bytes = [0; 88];
    bytes[..8].copy_from_slice(b"OBLTRST1");
    bytes[8..16].copy_from_slice(&generation.to_le_bytes());
    bytes[16..24].copy_from_slice(&48_u64.to_le_bytes());
    bytes[24..56].fill(generation as u8);
    bytes[56..].fill(0xA5);
    bytes
}

fn signed_invocation(seed: u8, id: [u8; 16], digest: [u8; 32]) -> SignedInvocationId {
    let signing_key = SigningKey::from_bytes(&[seed; 32]);
    let signature = signing_key
        .sign(&SignedInvocationId::signing_message(&id, &digest))
        .to_bytes();
    SignedInvocationId::new(
        signing_key.verifying_key().to_bytes(),
        id,
        digest,
        signature,
    )
}

struct Identities {
    ca_pem: String,
    ca_der: CertificateDer<'static>,
    server_pem: String,
    server_key_pem: String,
    client_der: CertificateDer<'static>,
    client_key: PrivateKeyDer<'static>,
}

fn identities() -> Identities {
    let root_key = KeyPair::generate().expect("root key");
    let mut root_params =
        CertificateParams::new(vec!["witness-kill-root".to_owned()]).expect("root params");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = root_params
        .self_signed(&root_key)
        .expect("root certificate");
    let issuer = Issuer::from_params(&root_params, &root_key);

    let server_key = KeyPair::generate().expect("server key");
    let mut server_params =
        CertificateParams::new(vec!["localhost".to_owned()]).expect("server params");
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let server = server_params
        .signed_by(&server_key, &issuer)
        .expect("server certificate");

    let client_key = KeyPair::generate().expect("client key");
    let mut client_params =
        CertificateParams::new(vec!["oblivion-client".to_owned()]).expect("client params");
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let client = client_params
        .signed_by(&client_key, &issuer)
        .expect("client certificate");

    Identities {
        ca_pem: root.pem(),
        ca_der: root.der().clone(),
        server_pem: server.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_der: client.der().clone(),
        client_key: PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
    }
}

fn write_files(root: &Path, identities: &Identities) -> Paths {
    let paths = Paths {
        root: root.to_owned(),
        db: root.join("anchor.sqlite"),
        master_key: root.join("master.key"),
        server_cert: root.join("server.pem"),
        server_key: root.join("server.key"),
        ca: root.join("ca.pem"),
        policy: root.join("policy.json"),
        pause_socket: root.join("pause.sock"),
    };
    fs::write(&paths.ca, &identities.ca_pem).expect("CA PEM");
    fs::write(&paths.server_cert, &identities.server_pem).expect("server PEM");
    fs::write(&paths.server_key, &identities.server_key_pem).expect("server key PEM");
    fs::set_permissions(&paths.server_key, fs::Permissions::from_mode(0o600))
        .expect("server key mode");
    fs::write(&paths.master_key, [0x5a_u8; 32]).expect("master key");
    fs::set_permissions(&paths.master_key, fs::Permissions::from_mode(0o600))
        .expect("master key mode");
    let fingerprint: String = Sha256::digest(identities.client_der.as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let policy = format!(
        "{{\"version\":1,\"clients\":[{{\"certificate_sha256\":\"{fingerprint}\",\"slots\":[\"{SLOT}\"]}}]}}"
    );
    fs::write(&paths.policy, policy).expect("policy");
    ClientAuthorizationPolicy::from_file(&paths.policy).expect("policy parses");
    paths
}

fn free_address() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve port");
    listener.local_addr().expect("reserved address")
}

fn spawn_witness(
    paths: &Paths,
    address: SocketAddr,
    failpoint: Option<KillPoint>,
) -> WitnessProcess {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oblivion-anchor-remote"));
    command
        .arg("serve")
        .arg(address.to_string())
        .arg(&paths.db)
        .arg(&paths.master_key)
        .arg(&paths.server_cert)
        .arg(&paths.server_key)
        .arg(&paths.ca)
        .arg(&paths.policy)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .env_remove("OBLIVION_TEST_WITNESS_PAUSE_SOCKET")
        .env_remove("OBLIVION_TEST_WITNESS_PAUSE_POINT");
    if let Some(point) = failpoint {
        command
            .env("OBLIVION_TEST_WITNESS_PAUSE_SOCKET", &paths.pause_socket)
            .env("OBLIVION_TEST_WITNESS_PAUSE_POINT", point.env_name());
    }
    WitnessProcess(command.spawn().expect("spawn witness process"))
}

fn wait_for_port(address: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(address).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "witness never listened");
        thread::sleep(Duration::from_millis(20));
    }
}

fn accept_failpoint(listener: &UnixListener) -> UnixStream {
    listener
        .set_nonblocking(true)
        .expect("nonblocking pause listener");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .expect("blocking pause stream");
                stream
                    .set_read_timeout(Some(Duration::from_secs(15)))
                    .expect("pause read timeout");
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "witness never reached the failpoint"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("pause listener failed: {error}"),
        }
    }
}

fn assert_integrity_ok(db: &Path) {
    let connection =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open witness database read-only");
    let result: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .expect("integrity_check");
    assert_eq!(result, "ok");
}

fn run_kill_scenario(point: KillPoint) {
    let root = unique_root(point.env_name());
    let identities = identities();
    let paths = write_files(&root, &identities);
    let address = free_address();
    let client_config = mtls_client_config(
        root_store(identities.ca_der.clone()),
        vec![identities.client_der.clone()],
        identities.client_key.clone_key(),
    )
    .expect("client TLS config");

    let generation_one_invocation = signed_invocation(21, [0x61; 16], [0x71; 32]);
    let generation_two_invocation = signed_invocation(21, [0x62; 16], [0x72; 32]);
    let first_response = [0x11_u8; RESPONSE_CAPACITY];
    let second_response = [0x22_u8; RESPONSE_CAPACITY];

    // Generation 1 is committed by an unarmed witness. Dropping the client
    // releases its lease while the witness is still alive.
    {
        let _unarmed = spawn_witness(&paths, address, None);
        wait_for_port(address);
        let first = TlsInvocationAnchor::new(
            address,
            "localhost",
            SLOT,
            client_config.clone(),
            RESPONSE_CAPACITY,
        )
        .expect("first writer");
        let receipt = first
            .commit(
                &generation_one_invocation,
                None,
                CheckpointAnchorRecord::new("snapshot-gen-1", &handle(1)).unwrap(),
                &first_response,
            )
            .expect("generation 1 commit");
        assert_eq!(receipt.generation(), 1);
    }

    // The armed witness handles generation 2. The worker thread keeps the
    // client, and its lease, alive across the kill and the restart.
    let pause_listener = UnixListener::bind(&paths.pause_socket).expect("pause socket");
    let mut armed = spawn_witness(&paths, address, Some(point));
    wait_for_port(address);
    let anchor = TlsInvocationAnchor::new(
        address,
        "localhost",
        SLOT,
        client_config.clone(),
        RESPONSE_CAPACITY,
    )
    .expect("second writer");
    let worker = thread::spawn(move || {
        let worker_invocation = signed_invocation(21, [0x62; 16], [0x72; 32]);
        let result = anchor.commit(
            &worker_invocation,
            Some(1),
            CheckpointAnchorRecord::new("snapshot-gen-2", &handle(2)).unwrap(),
            &second_response,
        );
        (anchor, result)
    });

    let mut stream = accept_failpoint(&pause_listener);
    let mut marker = [0_u8; 5];
    stream.read_exact(&mut marker).expect("failpoint marker");
    assert_eq!(&marker, &[b'O', b'B', b'W', b'C', point.code()]);
    let WitnessProcess(child) = &mut armed;
    child.kill().expect("SIGKILL witness");
    child.wait().expect("reap witness");
    drop(stream);

    let (anchor, result) = worker.join().expect("commit worker");
    assert!(
        matches!(result, Err(oblivion_anchor::Error::CommitIndeterminate)),
        "client must see an indeterminate commit, got {:?}",
        result.as_ref().err()
    );
    drop(pause_listener);
    let _ = fs::remove_file(&paths.pause_socket);
    assert_integrity_ok(&paths.db);

    // Restart without the failpoint on the same database and address.
    let _restarted = spawn_witness(&paths, address, None);
    wait_for_port(address);
    assert_integrity_ok(&paths.db);

    match point {
        KillPoint::BeforeCommit => {
            // Generation 2 never committed, so no receipt exists.
            assert!(matches!(
                anchor.confirm(&generation_two_invocation, &second_response),
                Err(oblivion_anchor::Error::Conflict)
            ));
            let retry = anchor
                .commit(
                    &generation_two_invocation,
                    Some(1),
                    CheckpointAnchorRecord::new("snapshot-gen-2", &handle(2)).unwrap(),
                    &second_response,
                )
                .expect("one retry advances to generation 2");
            assert_eq!(retry.generation(), 2);
            assert_eq!(retry.response(), second_response);
        }
        KillPoint::AfterCommit => {
            // The killed commit is durable, so confirming it returns the exact receipt.
            let receipt = anchor
                .confirm(&generation_two_invocation, &second_response)
                .expect("exact receipt after kill");
            assert_eq!(receipt.generation(), 2);
            assert_eq!(receipt.response(), second_response);
            // A repeated commit returns the original receipt and does not advance.
            let repeat = anchor
                .commit(
                    &generation_two_invocation,
                    Some(2),
                    CheckpointAnchorRecord::new("snapshot-gen-3", &handle(3)).unwrap(),
                    &second_response,
                )
                .expect("repeated commit replays the receipt");
            assert_eq!(repeat.generation(), 2);
            assert_eq!(repeat.snapshot_id(), "snapshot-gen-2");
        }
    }

    // Replays keep the first stored response. A different response does not
    // replace it. This is the code's contract; the plan's "rejected" wording
    // did not match it.
    let different = [0x33_u8; RESPONSE_CAPACITY];
    let replay = anchor
        .commit(
            &generation_two_invocation,
            Some(2),
            CheckpointAnchorRecord::new("snapshot-gen-x", &handle(9)).unwrap(),
            &different,
        )
        .expect("replay of stored receipt");
    assert_eq!(replay.generation(), 2);
    assert_eq!(replay.response(), second_response);

    drop(anchor);
    assert_integrity_ok(&paths.db);
    let _ = fs::remove_dir_all(&paths.root);
}

fn root_store(root: CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(root).expect("valid root");
    roots
}

#[test]
fn kill_before_commit_leaves_previous_generation() {
    run_kill_scenario(KillPoint::BeforeCommit);
}

#[test]
fn kill_after_commit_preserves_exact_receipt() {
    run_kill_scenario(KillPoint::AfterCommit);
}

#[allow(dead_code)]
const _RESPONSE_LIMIT_CHECK: () = assert!(RESPONSE_CAPACITY <= MAX_INVOCATION_RESPONSE_BYTES);
