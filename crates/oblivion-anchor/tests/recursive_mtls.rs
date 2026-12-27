use std::{
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    sync::{Arc, mpsc},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use oblivion_anchor::{
    AnchorDatabase, ClientAuthorizationPolicy, TlsCheckpointAnchor, mtls_client_config,
    mtls_server_config, serve_mtls_with_shutdown,
};
use oblivion_store::{
    CheckpointAnchor, Config, MemoryBackend, PathOram, RECURSIVE_DEFAULT_STASH_LIMIT,
    RecursiveOram, TrustedCheckpoint,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const BLOCKS: usize = 300;
const BLOCK_BYTES: usize = 16;

// Helper code copied from tests/remote_mtls.rs.

fn test_root(label: &str) -> (rcgen::Certificate, KeyPair, CertificateParams) {
    let key = KeyPair::generate().expect("root key");
    let mut params = CertificateParams::new(vec![label.to_owned()]).expect("root params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = params.self_signed(&key).expect("root certificate");
    (cert, key, params)
}

fn signed_identity(
    host: &str,
    eku: ExtendedKeyUsagePurpose,
    issuer_params: &CertificateParams,
    issuer_key: &KeyPair,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().expect("leaf key");
    let mut params = CertificateParams::new(vec![host.to_owned()]).expect("leaf params");
    params.extended_key_usages = vec![eku];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let issuer = Issuer::from_params(issuer_params, issuer_key);
    let cert = params.signed_by(&key, &issuer).expect("leaf certificate");
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
}

fn identity_pair(
    root_name: &str,
) -> (
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
    CertificateDer<'static>,
) {
    let (root_cert, root_key, root_params) = test_root(root_name);
    let (server_cert, server_key) = signed_identity(
        "localhost",
        ExtendedKeyUsagePurpose::ServerAuth,
        &root_params,
        &root_key,
    );
    let (client_cert, client_key) = signed_identity(
        "oblivion-client",
        ExtendedKeyUsagePurpose::ClientAuth,
        &root_params,
        &root_key,
    );
    (
        server_cert,
        server_key,
        client_cert,
        client_key,
        root_cert.der().clone(),
    )
}

fn root_store(root: CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(root).expect("valid root");
    roots
}

fn authorization_policy_for(
    certificate: &CertificateDer<'_>,
    slots: &[&str],
) -> ClientAuthorizationPolicy {
    let fingerprint: [u8; 32] = Sha256::digest(certificate.as_ref()).into();
    let fingerprint: String = fingerprint
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let slots = slots
        .iter()
        .map(|slot| format!("\"{slot}\""))
        .collect::<Vec<_>>()
        .join(",");
    let json = format!(
        "{{\"version\":1,\"clients\":[{{\"certificate_sha256\":\"{fingerprint}\",\"slots\":[{slots}]}}]}}"
    );
    ClientAuthorizationPolicy::from_json(json.as_bytes()).expect("valid client ACL")
}

struct RunningWitness {
    address: SocketAddr,
    shutdown: mpsc::Sender<()>,
    thread: thread::JoinHandle<Result<(), oblivion_anchor::Error>>,
}

fn start_witness(
    path: PathBuf,
    config: Arc<rustls::ServerConfig>,
    authorization: ClientAuthorizationPolicy,
) -> RunningWitness {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind witness");
    let address = listener.local_addr().expect("witness address");
    let database = AnchorDatabase::open(&path, Zeroizing::new([0x5a; 32])).expect("open database");
    let (shutdown, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        serve_mtls_with_shutdown(listener, database, config, authorization, receiver)
    });
    RunningWitness {
        address,
        shutdown,
        thread,
    }
}

fn checkpoint_client(
    address: SocketAddr,
    slot: &str,
    config: Arc<rustls::ClientConfig>,
) -> TlsCheckpointAnchor {
    TlsCheckpointAnchor::new(address, "localhost", slot, config)
        .expect("valid checkpoint TLS anchor client")
}

// Test-specific code.

fn temp_root() -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "oblivion-anchor-recursive-mtls-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir(&root).expect("test data directory");
    root
}

fn value(byte: u8) -> [u8; BLOCK_BYTES] {
    [byte; BLOCK_BYTES]
}

fn assert_model(store: &mut RecursiveOram<MemoryBackend>, model: &[[u8; BLOCK_BYTES]]) {
    assert_eq!(model.len(), BLOCKS);
    for (address, expected) in model.iter().enumerate() {
        assert_eq!(
            store.read(address).expect("read block"),
            expected.to_vec(),
            "block {address}"
        );
    }
}

#[test]
fn remote_checkpoint_anchor_recovers_recursive_oram_and_rejects_stale_writer() {
    let root_dir = temp_root();
    let database = root_dir.join("anchor.sqlite");
    let checkpoint_one = root_dir.join("recursive-one.bin");
    let checkpoint_two = root_dir.join("recursive-two.bin");
    let stale_checkpoint = root_dir.join("recursive-stale.bin");
    let (server_cert, server_key, client_cert, client_key, root_cert) =
        identity_pair("recursive-checkpoint-root");
    let server_config =
        mtls_server_config(vec![server_cert], server_key, root_store(root_cert.clone()))
            .expect("server TLS config");
    let authorization = authorization_policy_for(&client_cert, &["recursive-main"]);
    let client_config = mtls_client_config(
        root_store(root_cert.clone()),
        vec![client_cert.clone()],
        client_key.clone_key(),
    )
    .expect("client TLS config");
    let witness = start_witness(
        database.clone(),
        server_config.clone(),
        authorization.clone(),
    );

    // Writes on the first, second and last blocks, plus a later overwrite.
    let mut model = vec![[0; BLOCK_BYTES]; BLOCKS];
    let mut store = RecursiveOram::new(
        BLOCKS,
        BLOCK_BYTES,
        RECURSIVE_DEFAULT_STASH_LIMIT,
        MemoryBackend::default(),
    )
    .expect("recursive ORAM");
    for (address, byte) in [(0, 0x10), (3, 0x13), (150, 0x96), (299, 0xef)] {
        store.write(address, &value(byte)).expect("initial write");
        model[address] = value(byte);
    }

    let mut anchor = checkpoint_client(witness.address, "recursive-main", client_config.clone());
    let first = store
        .checkpoint_anchored(&checkpoint_one, "snapshot-one", &mut anchor)
        .expect("initial remote checkpoint");
    assert_eq!(first.generation(), 1);
    let first_handle = anchor
        .load()
        .expect("load anchored checkpoint")
        .expect("persisted checkpoint")
        .secret_handle()
        .to_vec();
    drop(anchor);
    let _ = witness.shutdown.send(());
    witness
        .thread
        .join()
        .expect("witness thread")
        .expect("witness");

    let restarted = start_witness(database.clone(), server_config, authorization);
    let mut recovered_anchor = checkpoint_client(
        restarted.address,
        "recursive-main",
        mtls_client_config(root_store(root_cert), vec![client_cert], client_key)
            .expect("client TLS config after restart"),
    );
    let record = recovered_anchor
        .load()
        .expect("load after witness restart")
        .expect("persisted checkpoint");
    assert_eq!(record.snapshot_id(), "snapshot-one");
    assert_eq!(record.generation(), 1);
    let trusted = TrustedCheckpoint::from_secret_bytes(record.secret_handle())
        .expect("trusted checkpoint handle");
    let mut restored = RecursiveOram::restore(&checkpoint_one, &trusted, MemoryBackend::default())
        .expect("restore recursive ORAM through the witness handle");
    assert_model(&mut restored, &model);

    // Advance the anchor with a second generation.
    restored.write(3, &value(0x39)).expect("updated write");
    restored.write(4, &value(0x44)).expect("second write");
    model[3] = value(0x39);
    model[4] = value(0x44);
    restored
        .checkpoint_anchored(&checkpoint_two, "snapshot-two", &mut recovered_anchor)
        .expect("advance remote checkpoint");

    // A second restore of the old snapshot succeeds locally. Its writer is stale: the
    // anchor holds generation 2, so its checkpoint is refused before any bucket is read.
    let first_trusted =
        TrustedCheckpoint::from_secret_bytes(&first_handle).expect("first checkpoint handle");
    let mut stale =
        RecursiveOram::restore(&checkpoint_one, &first_trusted, MemoryBackend::default())
            .expect("restore of the old snapshot");
    assert!(matches!(
        stale.checkpoint_anchored(&stale_checkpoint, "snapshot-stale", &mut recovered_anchor),
        Err(oblivion_store::Error::AnchorConflict)
    ));

    let current = recovered_anchor
        .load()
        .expect("load current checkpoint")
        .expect("current checkpoint");
    assert_eq!(current.snapshot_id(), "snapshot-two");
    assert_eq!(current.generation(), 2);
    let trusted = TrustedCheckpoint::from_secret_bytes(current.secret_handle())
        .expect("current checkpoint handle");
    let mut final_restore =
        RecursiveOram::restore(&checkpoint_two, &trusted, MemoryBackend::default())
            .expect("restore current recursive ORAM");
    assert_model(&mut final_restore, &model);

    // A PathOram snapshot with a valid handle is refused by the recursive restore.
    let mut path_store = PathOram::new(
        Config::new(8, BLOCK_BYTES).expect("config"),
        MemoryBackend::default(),
    )
    .expect("PathOram");
    let path_snapshot = root_dir.join("path-store.bin");
    let path_handle = path_store
        .checkpoint(&path_snapshot)
        .expect("PathOram checkpoint");
    assert!(matches!(
        RecursiveOram::restore(&path_snapshot, &path_handle, MemoryBackend::default()),
        Err(oblivion_store::Error::Authentication)
    ));

    let _ = restarted.shutdown.send(());
    restarted
        .thread
        .join()
        .expect("restarted witness thread")
        .expect("restarted witness");
    let _ = std::fs::remove_dir_all(root_dir);
}
