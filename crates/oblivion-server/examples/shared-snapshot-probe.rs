//! Operator probe for the shared snapshot recovery path.
//!
//! This validates one host and one filesystem mount at a time. It is not a
//! cross-host, crash-durability, or network-filesystem certification tool.

use ed25519_dalek::SigningKey;
use oblivion_anchor::{
    AnchorDatabase, ClientAuthorizationPolicy, TlsInvocationAnchor, mtls_client_config_from_pem,
    mtls_server_config_from_pem, serve_mtls_with_shutdown,
};
use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Envelope, PAYLOAD_BYTES};
use oblivion_server::invocation::sign_request;
use oblivion_store::{CheckpointAnchor, MemoryBackend, PathOram, TrustedCheckpoint};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const SCHEMA_VERSION: u32 = 1;
const SLOT: &str = "probe-state-v1";

fn main() {
    if let Err(error) = run() {
        eprintln!("shared snapshot probe failed: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let (shared_arg, private_arg, report_arg) = arguments()?;
    let mut report = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&report_arg)?;
    let run_id = format!("probe-{}-{}", std::process::id(), random_suffix());
    let mut evidence = json!({
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "source": Value::Null,
        "host": Value::Null,
        "mount": Value::Null,
        "topology": "same_host",
        "witness_restart_kind": "same_database_and_key_process_restart",
        "started_utc": unix_seconds(),
        "actions": [],
        "outcome": "running",
        "failure_code": Value::Null,
    });
    write_report(&mut report, &evidence)?;
    let outcome = (|| -> Result<(), Box<dyn std::error::Error>> {
        let shared_root = checked_root(&shared_arg)?;
        let private_root = checked_root(&private_arg)?;
        if overlaps(&shared_root, &private_root) {
            return Err("shared and private roots must not overlap".into());
        }
        evidence["source"] = source_evidence()?;
        evidence["host"] = host_evidence()?;
        evidence["mount"] = mount_evidence(&shared_root)?;
        let slot_dir = shared_root.join(format!("slot-{SLOT}"));
        if slot_dir.exists() || fs::symlink_metadata(&slot_dir).is_ok() {
            return Err("probe slot already exists; refusing to mutate preexisting data".into());
        }
        fs::create_dir(&slot_dir)?;
        fs::set_permissions(&slot_dir, fs::Permissions::from_mode(0o700))?;
        let private_run = private_root.join(evidence["run_id"].as_str().ok_or("run id missing")?);
        fs::create_dir(&private_run)?;
        fs::set_permissions(&private_run, fs::Permissions::from_mode(0o700))?;
        execute_probe(&shared_root, &private_run, &mut evidence)
    })();
    match outcome {
        Ok(()) => evidence["outcome"] = json!("passed"),
        Err(error) => {
            evidence["outcome"] = json!("failed");
            evidence["failure_code"] = json!(safe_failure_code(&error.to_string()));
        }
    }
    write_report(&mut report, &evidence)?;
    if evidence["outcome"] != "passed" {
        return Err("probe failed; redacted evidence was written".into());
    }
    println!("shared snapshot recovery probe passed; evidence written");
    Ok(())
}

fn arguments() -> Result<(PathBuf, PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let mut shared = None;
    let mut private = None;
    let mut report = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing argument value")?;
        match flag.to_str() {
            Some("--shared-root") if shared.is_none() => shared = Some(PathBuf::from(value)),
            Some("--private-root") if private.is_none() => private = Some(PathBuf::from(value)),
            Some("--report") if report.is_none() => report = Some(PathBuf::from(value)),
            _ => return Err(
                "usage: shared-snapshot-probe --shared-root DIR --private-root DIR --report FILE"
                    .into(),
            ),
        }
    }
    Ok((
        shared.ok_or("missing --shared-root")?,
        private.ok_or("missing --private-root")?,
        report.ok_or("missing --report")?,
    ))
}

fn checked_root(path: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if !path.is_absolute() {
        return Err("root paths must be absolute".into());
    }
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(match component {
            Component::RootDir => Path::new("/"),
            Component::Normal(part) => Path::new(part),
            Component::CurDir => Path::new("."),
            Component::ParentDir => return Err("root path must not contain '..'".into()),
            Component::Prefix(_) => return Err("unsupported root path prefix".into()),
        });
        if fs::symlink_metadata(&prefix).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err("root path must not traverse symlinks".into());
        }
    }
    let canonical = fs::canonicalize(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err("root must be an existing real directory".into());
    }
    Ok(canonical)
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn execute_probe(
    shared_root: &Path,
    private_run: &Path,
    evidence: &mut Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(vec!["oblivion-probe-root".into()])?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let server_key = KeyPair::generate()?;
    let mut server_params = CertificateParams::new(vec!["localhost".into()])?;
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let server_cert = server_params.signed_by(&server_key, &issuer)?;
    let client_key = KeyPair::generate()?;
    let mut client_params = CertificateParams::new(vec!["oblivion-probe-worker".into()])?;
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let client_cert = client_params.signed_by(&client_key, &issuer)?;

    let ca_path = private_run.join("ca.pem");
    let server_cert_path = private_run.join("witness-cert.pem");
    let server_key_path = private_run.join("witness-key.pem");
    let client_cert_path = private_run.join("worker-cert.pem");
    let client_key_path = private_run.join("worker-key.pem");
    fs::write(&ca_path, ca.pem())?;
    fs::write(&server_cert_path, server_cert.pem())?;
    fs::write(&server_key_path, server_key.serialize_pem())?;
    fs::write(&client_cert_path, client_cert.pem())?;
    fs::write(&client_key_path, client_key.serialize_pem())?;
    fs::set_permissions(&server_key_path, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&client_key_path, fs::Permissions::from_mode(0o600))?;

    let fingerprint = Sha256::digest(client_cert.der().as_ref())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let authorization = ClientAuthorizationPolicy::from_json(format!(
        "{{\"version\":1,\"clients\":[{{\"certificate_sha256\":\"{fingerprint}\",\"slots\":[\"{SLOT}\"]}}]}}"
    ).as_bytes())?;
    let database_path = private_run.join("witness.sqlite");
    let anchor_key = [0x6d; 32];
    let start_witness = || -> Result<_, Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let tls = mtls_server_config_from_pem(&server_cert_path, &server_key_path, &ca_path)?;
        let database = AnchorDatabase::open(&database_path, Zeroizing::new(anchor_key))?;
        let policy = authorization.clone();
        let (shutdown, receiver) = mpsc::channel();
        Ok(WitnessGuard {
            address,
            shutdown: Some(shutdown),
            thread: Some(thread::spawn(move || {
                serve_mtls_with_shutdown(listener, database, tls, policy, receiver)
                    .map_err(|error| error.to_string())
            })),
        })
    };
    let server_bin = env::var_os("OBLIVION_SERVER_BIN")
        .ok_or("OBLIVION_SERVER_BIN must name the built oblivion-server executable")?;
    let signing_key = SigningKey::from_bytes(&[0x79; 32]);
    let mut payload = [0; PAYLOAD_BYTES];
    payload[0] = 1;
    payload[1..5].copy_from_slice(&4u32.to_be_bytes());
    payload[9..13].copy_from_slice(&0u32.to_le_bytes());
    let first_token = sign_request(&mut payload, 0, [0x42; 16], &signing_key);
    let warmup = [0; PAYLOAD_BYTES];
    let mut next_payload = payload;
    let next_token = sign_request(&mut next_payload, 0, [0x43; 16], &signing_key);

    let mut witness_a = start_witness()?;
    let a_addr = witness_a.address;
    let started = Instant::now();
    let first = run_worker(
        &server_bin,
        private_run,
        shared_root,
        "worker-a1",
        "a1",
        a_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &[(0, warmup), (1, payload)],
    )?[1];
    let first_receipt = invocation_client(a_addr, &ca_path, &client_cert_path, &client_key_path)?
        .load(&first_token)?
        .ok_or("first receipt missing")?;
    if first[0] != 0
        || u32::from_le_bytes(first[1..5].try_into()?) != 1
        || first_receipt.generation() != 1
    {
        return Err("first invocation assertions failed".into());
    }
    let first_snapshot = first_receipt.snapshot_id().to_owned();
    let objects1 = object_evidence(&shared_root.join(format!("slot-{SLOT}")))?;
    append_action(
        evidence,
        json!({"name":"worker_a_commit","elapsed_us":started.elapsed().as_micros(),"worker":"a1","ready":true,"exit_code":0,"generation":1,"assertions":{"counter_is_1":true,"generation_is_1":true,"one_snapshot":objects1.len()==1},"objects":objects1}),
    );
    drop(first_receipt);
    witness_a.stop()?;

    let mut witness_b = start_witness()?;
    let b_addr = witness_b.address;
    let started = Instant::now();
    let replay = run_worker(
        &server_bin,
        private_run,
        shared_root,
        "worker-b1",
        "b1",
        b_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &[(0, warmup), (1, payload)],
    )?[1];
    let inspect = invocation_client(b_addr, &ca_path, &client_cert_path, &client_key_path)?;
    let replay_receipt = inspect
        .load(&first_token)?
        .ok_or("replayed receipt missing")?;
    if replay != first
        || replay_receipt.generation() != 1
        || replay_receipt.snapshot_id() != first_snapshot
    {
        return Err("replay assertions failed".into());
    }
    drop(replay_receipt);
    drop(inspect);
    let objects2 = object_evidence(&shared_root.join(format!("slot-{SLOT}")))?;
    let object_set_unchanged = json!(objects2) == evidence["actions"][0]["objects"];
    if !object_set_unchanged {
        return Err("snapshot object set changed during replay".into());
    }
    append_action(
        evidence,
        json!({"name":"witness_restart_and_b_replay","elapsed_us":started.elapsed().as_micros(),"worker":"b1","ready":true,"exit_code":0,"generation":1,"assertions":{"response_identical":true,"generation_unchanged":true,"object_set_unchanged":object_set_unchanged},"objects":objects2}),
    );
    if snapshot_counter(
        b_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &shared_root.join(format!("slot-{SLOT}")),
    )? != 1
    {
        return Err("restored ORAM state did not contain counter 1".into());
    }

    let started = Instant::now();
    let second = run_worker(
        &server_bin,
        private_run,
        shared_root,
        "worker-b2",
        "b2",
        b_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &[(0, warmup), (1, next_payload)],
    )?[1];
    let inspect = invocation_client(b_addr, &ca_path, &client_cert_path, &client_key_path)?;
    let next_receipt = inspect.load(&next_token)?.ok_or("second receipt missing")?;
    if second[0] != 0
        || u32::from_le_bytes(second[1..5].try_into()?) != 2
        || next_receipt.generation() != 2
    {
        return Err("second invocation assertions failed".into());
    }
    drop(next_receipt);
    drop(inspect);
    let objects3 = object_evidence(&shared_root.join(format!("slot-{SLOT}")))?;
    if objects3.len() != 2 {
        return Err("second invocation did not retain two snapshots".into());
    }
    if snapshot_counter(
        b_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &shared_root.join(format!("slot-{SLOT}")),
    )? != 2
    {
        return Err("restored ORAM state did not contain counter 2".into());
    }
    append_action(
        evidence,
        json!({"name":"worker_b_commit","elapsed_us":started.elapsed().as_micros(),"worker":"b2","ready":true,"exit_code":0,"generation":2,"assertions":{"counter_is_2":true,"generation_is_2":true,"two_snapshots_retained":true},"objects":objects3}),
    );

    let started = Instant::now();
    let old_replay = run_worker(
        &server_bin,
        private_run,
        shared_root,
        "worker-a2",
        "a2",
        b_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &[(0, warmup), (1, payload)],
    )?[1];
    if old_replay != first {
        return Err("old request replay response differed".into());
    }
    let objects4 = object_evidence(&shared_root.join(format!("slot-{SLOT}")))?;
    append_action(
        evidence,
        json!({"name":"a_replay_after_b_advance","elapsed_us":started.elapsed().as_micros(),"worker":"a2","ready":true,"exit_code":0,"generation":2,"assertions":{"response_identical":true,"generation_not_rolled_back":true,"two_snapshots_retained":objects4.len()==2},"objects":objects4}),
    );
    witness_b.stop()?;
    Ok(())
}

struct WitnessGuard {
    address: SocketAddr,
    shutdown: Option<mpsc::Sender<()>>,
    thread: Option<thread::JoinHandle<Result<(), String>>>,
}
impl WitnessGuard {
    fn stop(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| "witness thread panicked")?
                .map_err(|_| "witness thread failed")?;
        }
        Ok(())
    }
}
impl Drop for WitnessGuard {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn invocation_client(
    address: SocketAddr,
    ca: &Path,
    cert: &Path,
    key: &Path,
) -> Result<TlsInvocationAnchor, Box<dyn std::error::Error>> {
    Ok(TlsInvocationAnchor::new(
        address,
        "localhost",
        SLOT,
        mtls_client_config_from_pem(ca, cert, key)?,
        PAYLOAD_BYTES,
    )?)
}

fn snapshot_counter(
    address: SocketAddr,
    ca: &Path,
    cert: &Path,
    key: &Path,
    snapshot_dir: &Path,
) -> Result<u32, Box<dyn std::error::Error>> {
    let mut anchor = invocation_client(address, ca, cert, key)?;
    let checkpoint = CheckpointAnchor::load(&mut anchor)?.ok_or("checkpoint missing")?;
    let trusted = TrustedCheckpoint::from_secret_bytes(checkpoint.secret_handle())?;
    let snapshot = snapshot_dir.join(format!("{}.snapshot", checkpoint.snapshot_id()));
    let mut restored = PathOram::restore(snapshot, &trusted, MemoryBackend::default())?;
    Ok(u32::from_le_bytes(restored.read(0)?[..4].try_into()?))
}

#[allow(clippy::too_many_arguments)] // keep the one-off operator fixture explicit at each call site
fn run_worker(
    server_bin: &std::ffi::OsStr,
    private: &Path,
    shared: &Path,
    label: &str,
    state: &str,
    address: SocketAddr,
    ca: &Path,
    cert: &Path,
    key: &Path,
    requests: &[(u64, [u8; PAYLOAD_BYTES])],
) -> Result<Vec<[u8; PAYLOAD_BYTES]>, Box<dyn std::error::Error>> {
    let output = private.join(label);
    fs::create_dir(&output)?;
    let child = Command::new(server_bin)
        .args([
            "executor-worker",
            output.to_str().ok_or("non-UTF8 private path")?,
        ])
        .env_remove("OBLIVION_ANCHOR_SOCKET")
        .env_remove("OBLIVION_REGISTRY_MANIFEST")
        .env_remove("OBLIVION_ANCHOR_STATE_DIR")
        .env_remove("OBLIVION_SHARED_SNAPSHOT_DIR")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM")
        .env_remove("OBLIVION_REGISTRY_PUBLIC_KEY")
        .env_remove("OBLIVION_REGISTRY_ANCHOR_SOCKET")
        .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_ADDRESS")
        .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_SERVER_NAME")
        .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_SLOT")
        .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_CA_PEM")
        .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_CERT_PEM")
        .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_KEY_PEM")
        .env("OBLIVION_ANCHOR_STATE_DIR", private.join(state))
        .env("OBLIVION_SHARED_SNAPSHOT_DIR", shared)
        .env("OBLIVION_EXECUTION_DEADLINE_MS", "250")
        .env(
            "OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS",
            address.to_string(),
        )
        .env("OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME", "localhost")
        .env("OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT", SLOT)
        .env("OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM", ca)
        .env("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM", cert)
        .env("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM", key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut guard = ChildGuard(Some(child));
    let child = guard.0.as_mut().unwrap();
    let mut input = child.stdin.take().ok_or("worker stdin unavailable")?;
    let mut output_pipe = child.stdout.take().ok_or("worker stdout unavailable")?;
    let requests = requests.to_vec();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<[u8; PAYLOAD_BYTES]>, Box<dyn std::error::Error>> {
            let mut client = Endpoint::provision_over_pipe(0, &mut input)?;
            let mut ready = [0; 1];
            output_pipe.read_exact(&mut ready)?;
            if ready != [1] {
                return Err("worker readiness failure".into());
            }
            let mut result = Vec::new();
            for (epoch, payload) in requests {
                input.write_all(client.send(epoch, &payload)?.as_bytes())?;
                input.flush()?;
                let mut encoded = [0; ENVELOPE_BYTES];
                output_pipe.read_exact(&mut encoded)?;
                result.push(client.receive(&Envelope::from_bytes(&encoded)?)?);
            }
            drop(input);
            Ok(result)
        })();
        let _ = tx.send(result.map_err(|_| "worker pipe protocol failed".to_owned()));
    });
    let result = match rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => return Err("worker pipe protocol failed".into()),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return Err("worker readiness or response timed out".into());
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err("worker pipe handler failed".into());
        }
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let child = guard.0.as_mut().unwrap();
        if let Some(status) = child.try_wait()? {
            guard.0 = None;
            if !status.success() {
                return Err("worker exited unsuccessfully".into());
            }
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("worker shutdown timed out".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(result)
}

struct ChildGuard(Option<std::process::Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn object_evidence(dir: &Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mut objects = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_none_or(|ext| ext != "snapshot") {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_file() || meta.file_type().is_symlink() {
            return Err("unexpected snapshot entry type".into());
        }
        let bytes = fs::read(&path)?;
        let digest = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        objects.push(json!({"basename":path.file_name().unwrap_or_default().to_string_lossy(),"bytes":meta.len(),"uid":meta.uid(),"gid":meta.gid(),"mode":format!("{:04o}",meta.mode() & 0o7777),"sha256":digest}));
    }
    objects.sort_by(|a, b| a["basename"].as_str().cmp(&b["basename"].as_str()));
    Ok(objects)
}

fn append_action(evidence: &mut Value, action: Value) {
    evidence["actions"].as_array_mut().unwrap().push(action);
}
fn random_suffix() -> String {
    format!(
        "{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    )
}
fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn safe_failure_code(message: &str) -> &'static str {
    if message.contains("timed out") {
        "timeout"
    } else if message.contains("assertions") || message.contains("differed") {
        "assertion_failed"
    } else {
        "probe_error"
    }
}

fn source_evidence() -> Result<Value, Box<dyn std::error::Error>> {
    let revision = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    let dirty = Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .is_some_and(|o| !o.stdout.is_empty());
    let exe = env::current_exe()?;
    let worker = env::var_os("OBLIVION_SERVER_BIN").ok_or("missing worker path")?;
    Ok(
        json!({"revision":revision,"dirty":dirty,"probe_sha256":hash_file(&exe)?,"worker_sha256":hash_file(Path::new(&worker))?}),
    )
}
fn hash_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = fs::read(path)?;
    Ok(Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
fn host_evidence() -> Result<Value, Box<dyn std::error::Error>> {
    let uname = Command::new("uname").arg("-r").output()?;
    Ok(
        json!({"os":env::consts::OS,"kernel":String::from_utf8_lossy(&uname.stdout).trim(),"arch":env::consts::ARCH,"euid":rustix::process::geteuid().as_raw(),"egid":rustix::process::getegid().as_raw()}),
    )
}
fn mount_evidence(path: &Path) -> Result<Value, Box<dyn std::error::Error>> {
    let target = path.canonicalize()?;
    let contents = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut best: Option<(usize, String, String, Vec<String>)> = None;
    for line in contents.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let l: Vec<_> = left.split_whitespace().collect();
        let r: Vec<_> = right.split_whitespace().collect();
        if l.len() < 6 || r.is_empty() {
            continue;
        }
        let mountpoint = PathBuf::from(
            l[4].replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\134", "\\"),
        );
        if !target.starts_with(&mountpoint) {
            continue;
        }
        let flags: Vec<_> = l[5]
            .split(',')
            .filter(|flag| {
                matches!(
                    *flag,
                    "ro" | "rw"
                        | "nosuid"
                        | "nodev"
                        | "noexec"
                        | "relatime"
                        | "strictatime"
                        | "sync"
                        | "dirsync"
                        | "noatime"
                        | "nodiratime"
                )
            })
            .map(str::to_owned)
            .collect();
        if best
            .as_ref()
            .is_none_or(|prev| mountpoint.as_os_str().len() > prev.0)
        {
            best = Some((
                mountpoint.as_os_str().len(),
                r[0].to_owned(),
                l[0].to_owned(),
                flags,
            ));
        }
    }
    let (_, fstype, mount_id, flags) = best.ok_or("mount information unavailable")?;
    Ok(json!({"fstype":fstype,"mount_id":mount_id,"flags":flags}))
}
fn write_report(file: &mut fs::File, value: &Value) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Seek, SeekFrom};
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    serde_json::to_writer_pretty(&mut *file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}
