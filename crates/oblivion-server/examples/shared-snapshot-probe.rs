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
use oblivion_store::{
    CheckpointAnchor, MAX_SNAPSHOT_BYTES, MemoryBackend, PathOram, TrustedCheckpoint,
};
use rand::{RngCore, rngs::OsRng};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::os::unix::process::ExitStatusExt;
use std::{
    env, fs,
    io::{Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const SCHEMA_VERSION: u32 = 3;
const SLOT: &str = "probe-state-v1";
const WITNESS_BOOTSTRAP_MAGIC: &[u8; 4] = b"OBWB";
const WITNESS_READINESS_MAGIC: &[u8; 4] = b"OBWR";
const WITNESS_BOOTSTRAP_BYTES: usize = 4 + 1 + 1 + 32;
const WITNESS_READINESS_BYTES: usize = 4 + 1 + 2 + 4;
const CHILD_WAIT: Duration = Duration::from_secs(10);

fn main() {
    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--witness-child")
    {
        if let Err(error) = run_witness_child() {
            eprintln!("witness child failed: {error}");
            std::process::exit(2);
        }
        return;
    }
    if let Err(error) = run() {
        eprintln!("shared snapshot probe failed: {error}");
        std::process::exit(1);
    }
}

fn run_witness_child() -> Result<(), Box<dyn std::error::Error>> {
    if env::args_os().count() != 2 {
        return Err("invalid witness child arguments".into());
    }
    let stdin = std::io::stdin();
    let bootstrap = {
        let mut input = stdin.lock();
        read_witness_bootstrap(&mut input)?
    };
    let database_path = Path::new("witness.sqlite");
    ensure_database_state(database_path, bootstrap.require_existing_database)?;
    let tls = mtls_server_config_from_pem(
        Path::new("witness-cert.pem"),
        Path::new("witness-key.pem"),
        Path::new("ca.pem"),
    )?;
    let authorization = ClientAuthorizationPolicy::from_file(Path::new("authorization.json"))?;
    let database = AnchorDatabase::open(database_path, bootstrap.master_key)?;
    fs::set_permissions(database_path, fs::Permissions::from_mode(0o600))?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let pid = std::process::id();
    let frame = witness_readiness_frame(address, pid)?;
    std::io::stdout().lock().write_all(&frame)?;
    std::io::stdout().lock().flush()?;

    let (shutdown, receiver) = mpsc::channel();
    let control = thread::spawn(move || {
        let mut stdin = stdin.lock();
        let mut byte = [0; 1];
        let _ = stdin.read(&mut byte);
        let _ = shutdown.send(());
    });
    let result = serve_mtls_with_shutdown(listener, database, tls, authorization, receiver);
    let _ = control.join();
    result?;
    Ok(())
}

fn ensure_database_state(path: &Path, require_existing_database: bool) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() && !metadata.file_type().is_symlink() => {
            Ok(())
        }
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "witness database must be a regular file",
        )),
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound && !require_existing_database =>
        {
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "required witness database is missing",
        )),
        Err(error) => Err(error),
    }
}

fn read_witness_bootstrap(
    input: &mut impl Read,
) -> Result<WitnessBootstrap, Box<dyn std::error::Error>> {
    let mut frame = Zeroizing::new([0; WITNESS_BOOTSTRAP_BYTES]);
    input.read_exact(&mut *frame)?;
    if &frame[..4] != WITNESS_BOOTSTRAP_MAGIC || frame[4] != 1 || frame[5] > 1 {
        return Err("invalid witness bootstrap frame".into());
    }
    let mut master_key = Zeroizing::new([0; 32]);
    master_key.copy_from_slice(&frame[6..]);
    Ok(WitnessBootstrap {
        require_existing_database: frame[5] == 1,
        master_key,
    })
}

struct WitnessBootstrap {
    require_existing_database: bool,
    master_key: Zeroizing<[u8; 32]>,
}

fn witness_bootstrap_frame(
    require_existing_database: bool,
    key: &[u8; 32],
) -> Zeroizing<[u8; WITNESS_BOOTSTRAP_BYTES]> {
    let mut frame = Zeroizing::new([0; WITNESS_BOOTSTRAP_BYTES]);
    frame[..4].copy_from_slice(WITNESS_BOOTSTRAP_MAGIC);
    frame[4] = 1;
    frame[5] = u8::from(require_existing_database);
    frame[6..].copy_from_slice(key);
    frame
}

fn witness_readiness_frame(
    address: SocketAddr,
    pid: u32,
) -> Result<[u8; WITNESS_READINESS_BYTES], Box<dyn std::error::Error>> {
    let port = match address {
        SocketAddr::V4(address) if address.ip().is_loopback() => address.port(),
        _ => return Err("witness child bound an unexpected address".into()),
    };
    if port == 0 || pid == 0 {
        return Err("witness readiness fields must be nonzero".into());
    }
    let mut frame = [0; WITNESS_READINESS_BYTES];
    frame[..4].copy_from_slice(WITNESS_READINESS_MAGIC);
    frame[4] = 1;
    frame[5..7].copy_from_slice(&port.to_be_bytes());
    frame[7..11].copy_from_slice(&pid.to_be_bytes());
    Ok(frame)
}

fn parse_witness_readiness(frame: &[u8]) -> Result<(SocketAddr, u32), Box<dyn std::error::Error>> {
    if frame.len() != WITNESS_READINESS_BYTES
        || &frame[..4] != WITNESS_READINESS_MAGIC
        || frame[4] != 1
    {
        return Err("invalid witness readiness frame".into());
    }
    let port = u16::from_be_bytes(frame[5..7].try_into()?);
    let pid = u32::from_be_bytes(frame[7..11].try_into()?);
    if port == 0 || pid == 0 {
        return Err("witness readiness fields must be nonzero".into());
    }
    Ok((SocketAddr::from(([127, 0, 0, 1], port)), pid))
}

fn spawn_witness_process(
    executable: &Path,
    private_run: &Path,
    key: &[u8; 32],
    require_existing_database: bool,
) -> Result<WitnessProcessGuard, Box<dyn std::error::Error>> {
    if require_existing_database {
        let metadata = fs::symlink_metadata(private_run.join("witness.sqlite"))?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err("restarted witness database is not a regular file".into());
        }
    }
    let child = Command::new(executable)
        .arg("--witness-child")
        .current_dir(private_run)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let pid = child.id();
    let mut guard = WitnessProcessGuard {
        child: Some(child),
        input: None,
        address: None,
        pid,
    };
    let child = guard.child.as_mut().ok_or("witness child unavailable")?;
    let mut input = child.stdin.take().ok_or("witness stdin unavailable")?;
    let mut output = child.stdout.take().ok_or("witness stdout unavailable")?;
    let bootstrap = witness_bootstrap_frame(require_existing_database, key);
    input.write_all(&bootstrap[..])?;
    input.flush()?;
    guard.input = Some(input);

    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut frame = [0; WITNESS_READINESS_BYTES];
        let result = output
            .read_exact(&mut frame)
            .map_err(|_| "witness readiness read failed")
            .and_then(|()| {
                parse_witness_readiness(&frame).map_err(|_| "witness readiness frame invalid")
            });
        let _ = sender.send(result);
    });
    match receiver.recv_timeout(CHILD_WAIT) {
        Ok(Ok((address, reported_pid))) if reported_pid == pid => {
            guard.address = Some(address);
            Ok(guard)
        }
        Ok(Ok(_)) => Err("witness readiness PID mismatch".into()),
        Ok(Err(_)) => Err("witness child failed before readiness".into()),
        Err(mpsc::RecvTimeoutError::Timeout) => Err("witness readiness timed out".into()),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err("witness readiness channel closed".into()),
    }
}

struct WitnessProcessGuard {
    child: Option<Child>,
    input: Option<ChildStdin>,
    address: Option<SocketAddr>,
    pid: u32,
}

impl WitnessProcessGuard {
    fn address(&self) -> Result<SocketAddr, Box<dyn std::error::Error>> {
        self.address
            .ok_or_else(|| "witness address unavailable".into())
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn stop(&mut self) -> Result<i32, Box<dyn std::error::Error>> {
        self.input.take();
        let deadline = Instant::now() + CHILD_WAIT;
        loop {
            let child = self.child.as_mut().ok_or("witness child already stopped")?;
            if let Some(status) = child.try_wait()? {
                self.child = None;
                if !status.success() {
                    return Err("witness child did not stop cleanly".into());
                }
                return Ok(status.code().unwrap_or(-1));
            }
            if Instant::now() >= deadline {
                let child = self.child.as_mut().ok_or("witness child unavailable")?;
                let _ = child.kill();
                let _ = child.wait();
                self.child = None;
                return Err("witness shutdown timed out; child was terminated".into());
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn kill_for_probe(&mut self) -> WitnessKillObservation {
        let started = Instant::now();
        let Some(child) = self.child.as_mut() else {
            return WitnessKillObservation::unknown(started.elapsed().as_micros());
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                let exit_code = status.code();
                let signal = status.signal();
                self.child = None;
                return WitnessKillObservation {
                    was_alive: false,
                    kill_requested: false,
                    exit_code,
                    signal,
                    reaped: true,
                    timed_out: false,
                    elapsed_us: started.elapsed().as_micros(),
                };
            }
            Ok(None) => {}
            Err(_) => return WitnessKillObservation::unknown(started.elapsed().as_micros()),
        }
        if child.kill().is_err() {
            return WitnessKillObservation {
                was_alive: true,
                kill_requested: false,
                exit_code: None,
                signal: None,
                reaped: false,
                timed_out: false,
                elapsed_us: started.elapsed().as_micros(),
            };
        }
        let deadline = Instant::now() + CHILD_WAIT;
        loop {
            let Some(child) = self.child.as_mut() else {
                return WitnessKillObservation::unknown(started.elapsed().as_micros());
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    let exit_code = status.code();
                    let signal = status.signal();
                    self.child = None;
                    return WitnessKillObservation {
                        was_alive: true,
                        kill_requested: true,
                        exit_code,
                        signal,
                        reaped: true,
                        timed_out: false,
                        elapsed_us: started.elapsed().as_micros(),
                    };
                }
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => {
                    return WitnessKillObservation {
                        was_alive: true,
                        kill_requested: true,
                        exit_code: None,
                        signal: None,
                        reaped: false,
                        timed_out: true,
                        elapsed_us: started.elapsed().as_micros(),
                    };
                }
                Err(_) => return WitnessKillObservation::unknown(started.elapsed().as_micros()),
            }
        }
    }
}

impl Drop for WitnessProcessGuard {
    fn drop(&mut self) {
        self.input.take();
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WitnessKillObservation {
    was_alive: bool,
    kill_requested: bool,
    exit_code: Option<i32>,
    signal: Option<i32>,
    reaped: bool,
    timed_out: bool,
    elapsed_us: u128,
}

impl WitnessKillObservation {
    fn unknown(elapsed_us: u128) -> Self {
        Self {
            was_alive: false,
            kill_requested: false,
            exit_code: None,
            signal: None,
            reaped: false,
            timed_out: false,
            elapsed_us,
        }
    }

    fn is_expected_sigkill(self) -> bool {
        self.was_alive
            && self.kill_requested
            && self.signal == Some(9)
            && self.exit_code.is_none()
            && self.reaped
            && !self.timed_out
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
        "parent_pid": std::process::id(),
        "witness_processes": [],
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
    let authorization_json = format!(
        "{{\"version\":1,\"clients\":[{{\"certificate_sha256\":\"{fingerprint}\",\"slots\":[\"{SLOT}\"]}}]}}"
    );
    ClientAuthorizationPolicy::from_json(authorization_json.as_bytes())?;
    let authorization_path = private_run.join("authorization.json");
    let mut authorization_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&authorization_path)?;
    authorization_file.write_all(authorization_json.as_bytes())?;
    authorization_file.sync_all()?;
    drop(authorization_file);
    let mut anchor_key = Zeroizing::new([0; 32]);
    OsRng.try_fill_bytes(&mut *anchor_key)?;
    let executable = env::current_exe()?;
    let start_witness = |require_existing_database| {
        spawn_witness_process(
            &executable,
            private_run,
            &anchor_key,
            require_existing_database,
        )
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
    let mut fresh_payload = payload;
    let fresh_token = sign_request(&mut fresh_payload, 0, [0x44; 16], &signing_key);

    let mut witness_a = start_witness(false)?;
    let a_addr = witness_a.address()?;
    let a_pid = witness_a.pid();
    let mut readiness_anchor =
        invocation_client(a_addr, &ca_path, &client_cert_path, &client_key_path)?;
    if CheckpointAnchor::load(&mut readiness_anchor)?.is_some()
        || readiness_anchor.load(&first_token)?.is_some()
    {
        return Err("fresh witness unexpectedly contains anchored state".into());
    }
    drop(readiness_anchor);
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
    let mut first_inspector =
        invocation_client(a_addr, &ca_path, &client_cert_path, &client_key_path)?;
    let first_checkpoint =
        CheckpointAnchor::load(&mut first_inspector)?.ok_or("first checkpoint missing")?;
    if first_checkpoint.generation() != 1 || first_checkpoint.snapshot_id() != first_snapshot {
        return Err("first checkpoint does not match the committed receipt".into());
    }
    let first_secret = first_checkpoint.secret_handle().to_vec();
    drop(first_checkpoint);
    drop(first_inspector);
    let objects1 = object_evidence(
        &shared_root.join(format!("slot-{SLOT}")),
        std::slice::from_ref(&first_snapshot),
    )?;
    if objects1.len() != 1 {
        return Err("first commit did not create exactly one known snapshot".into());
    }
    append_action(
        evidence,
        json!({"name":"worker_a_commit","elapsed_us":started.elapsed().as_micros(),"worker":"a1","witness_pid":a_pid,"authenticated_witness_ready":true,"ready":true,"exit_code":0,"generation":1,"assertions":{"counter_is_1":true,"generation_is_1":true,"one_snapshot":objects1.len()==1},"objects":objects1}),
    );
    drop(first_receipt);
    let a_exit_code = witness_a.stop()?;
    evidence["witness_processes"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "stage": "before_restart",
            "pid": a_pid,
            "exit_code": a_exit_code,
        }));

    let mut witness_b = start_witness(true)?;
    let b_addr = witness_b.address()?;
    let b_pid = witness_b.pid();
    let mut continuity_anchor =
        invocation_client(b_addr, &ca_path, &client_cert_path, &client_key_path)?;
    let continuity_checkpoint = CheckpointAnchor::load(&mut continuity_anchor)?
        .ok_or("checkpoint missing after witness process restart")?;
    let continuity_receipt = continuity_anchor
        .load(&first_token)?
        .ok_or("receipt missing after witness process restart")?;
    let continuity_ok = continuity_checkpoint.generation() == 1
        && continuity_checkpoint.snapshot_id() == first_snapshot
        && continuity_checkpoint.secret_handle() == first_secret
        && continuity_receipt.response() == first
        && continuity_receipt.generation() == 1
        && continuity_receipt.snapshot_id() == first_snapshot;
    drop(continuity_receipt);
    drop(continuity_checkpoint);
    drop(continuity_anchor);
    if !continuity_ok {
        return Err("witness process restart changed anchored state".into());
    }
    evidence["witness_processes"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "stage": "after_restart",
            "pid": b_pid,
            "database_reopened": true,
            "checkpoint_and_receipt_continuity": true,
        }));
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
    let objects2 = object_evidence(
        &shared_root.join(format!("slot-{SLOT}")),
        std::slice::from_ref(&first_snapshot),
    )?;
    let object_set_unchanged = json!(objects2) == evidence["actions"][0]["objects"];
    if !object_set_unchanged {
        return Err("snapshot object set changed during replay".into());
    }
    append_action(
        evidence,
        json!({"name":"witness_restart_and_b_replay","elapsed_us":started.elapsed().as_micros(),"worker":"b1","witness_pid":b_pid,"ready":true,"exit_code":0,"generation":1,"assertions":{"response_identical":true,"generation_unchanged":true,"object_set_unchanged":object_set_unchanged,"checkpoint_and_receipt_continuity":true},"objects":objects2}),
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
    let current_snapshot = next_receipt.snapshot_id().to_owned();
    drop(next_receipt);
    drop(inspect);
    let objects3 = object_evidence(
        &shared_root.join(format!("slot-{SLOT}")),
        &[first_snapshot.clone(), current_snapshot.clone()],
    )?;
    if objects3.len() != 2 || current_snapshot == first_snapshot {
        return Err("second invocation did not retain two snapshots".into());
    }
    let checkpoint2 = CheckpointAnchor::load(&mut invocation_client(
        b_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
    )?)?
    .ok_or("checkpoint missing after second invocation")?;
    if checkpoint2.generation() != 2 || checkpoint2.snapshot_id() != current_snapshot {
        return Err("checkpoint after second invocation is not generation two".into());
    }
    let checkpoint2_secret = Zeroizing::new(checkpoint2.secret_handle().to_vec());
    drop(checkpoint2);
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

    // Keep one real remote anchor lease alive while the witness is stopped.
    // Its renewal thread still targets B's now-dead loopback address after C
    // starts, so the persisted lease must block takeover until expiry.
    let lease_holder_started = Instant::now();
    let orphaned_lease_holder =
        invocation_client(b_addr, &ca_path, &client_cert_path, &client_key_path)?;
    append_action(
        evidence,
        json!({"name":"writer_lease_holder_active","elapsed_us":lease_holder_started.elapsed().as_micros(),"assertions":{"holder_acquired":true,"holder_is_remote_invocation_anchor":true,"renewals_target_witness_b":true}}),
    );

    let kill_observation = witness_b.kill_for_probe();
    append_action(
        evidence,
        json!({"name":"witness_b_sigkill","elapsed_us":kill_observation.elapsed_us,"witness_pid":b_pid,"assertions":{"was_alive_before_kill":kill_observation.was_alive,"kill_requested":kill_observation.kill_requested,"signal_is_sigkill":kill_observation.signal==Some(9),"child_reaped":kill_observation.reaped,"did_not_timeout":!kill_observation.timed_out,"expected_sigkill":kill_observation.is_expected_sigkill()},"process":{"exit_code":kill_observation.exit_code,"signal":kill_observation.signal}}),
    );
    evidence["witness_processes"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "stage": "b_sigkill",
            "pid": b_pid,
            "was_alive_before_kill": kill_observation.was_alive,
            "kill_requested": kill_observation.kill_requested,
            "exit_code": kill_observation.exit_code,
            "signal": kill_observation.signal,
            "reaped": kill_observation.reaped,
            "timed_out": kill_observation.timed_out,
            "elapsed_us": kill_observation.elapsed_us,
        }));
    if !kill_observation.is_expected_sigkill() {
        return Err("idle witness B was not reaped by the requested SIGKILL".into());
    }

    let mut witness_c = start_witness(true)?;
    let c_addr = witness_c.address()?;
    let c_pid = witness_c.pid();
    if c_pid == b_pid {
        return Err("witness C reused witness B's process identifier".into());
    }
    if c_addr == b_addr {
        return Err("witness C reused witness B's endpoint; stale holder would reconnect".into());
    }
    let started = Instant::now();
    let immediate_takeover_rejected =
        match invocation_client(c_addr, &ca_path, &client_cert_path, &client_key_path) {
            Err(error) => error
                .downcast_ref::<oblivion_anchor::Error>()
                .is_some_and(|error| {
                    matches!(error, oblivion_anchor::Error::WriterLeaseAlreadyActive)
                }),
            Ok(holder) => {
                drop(holder);
                false
            }
        };
    append_action(
        evidence,
        json!({"name":"writer_lease_persisted_after_restart","elapsed_us":started.elapsed().as_micros(),"witness_pid":c_pid,"assertions":{"immediate_takeover_rejected_as_active":immediate_takeover_rejected,"same_database_reopened":true}}),
    );
    if !immediate_takeover_rejected {
        return Err("witness C did not reject takeover of the still-active persisted lease".into());
    }

    let expiry_started = Instant::now();
    let recovery_holder = loop {
        match invocation_client(c_addr, &ca_path, &client_cert_path, &client_key_path) {
            Ok(holder) => break holder,
            Err(error)
                if error
                    .downcast_ref::<oblivion_anchor::Error>()
                    .is_some_and(|error| {
                        matches!(error, oblivion_anchor::Error::WriterLeaseAlreadyActive)
                    })
                    && expiry_started.elapsed() < Duration::from_secs(40) =>
            {
                thread::sleep(Duration::from_millis(250));
            }
            Err(error) => return Err(error),
        }
    };
    let expiry_wait_us = expiry_started.elapsed().as_micros();
    drop(recovery_holder);
    drop(orphaned_lease_holder);
    append_action(
        evidence,
        json!({"name":"writer_lease_takeover_after_expiry","elapsed_us":expiry_wait_us,"witness_pid":c_pid,"assertions":{"takeover_succeeded_after_persisted_lease_expiry":true,"waited_for_expiry":expiry_wait_us >= 25_000_000,"stale_holder_could_not_renew_against_restarted_witness":true}}),
    );
    if expiry_wait_us < 25_000_000 {
        return Err(
            "writer lease became available before the expected 30-second expiry window".into(),
        );
    }

    let started = Instant::now();
    let pre_replay_continuity = verify_witness_state(
        c_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &shared_root.join(format!("slot-{SLOT}")),
        &first_snapshot,
        &current_snapshot,
        &checkpoint2_secret,
        &first,
        &second,
        &first_token,
        &next_token,
        &fresh_token,
        &objects3,
    )
    .is_ok();
    append_action(
        evidence,
        json!({"name":"witness_c_reopen_continuity","elapsed_us":started.elapsed().as_micros(),"witness_pid":c_pid,"assertions":{"distinct_pid":c_pid!=b_pid,"checkpoint_generation_id_secret":pre_replay_continuity,"both_receipts_exact":pre_replay_continuity,"fresh_token_absent":pre_replay_continuity,"oram_counter_is_2":pre_replay_continuity,"exact_two_object_manifest_and_hashes":pre_replay_continuity,"pre_replay_continuity":pre_replay_continuity}}),
    );
    if !pre_replay_continuity {
        return Err("witness C did not preserve exact pre-replay state after SIGKILL".into());
    }
    evidence["witness_processes"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "stage": "c_reopened_after_sigkill",
            "pid": c_pid,
            "database_reopened": true,
            "checkpoint_receipts_counter_and_object_manifest_unchanged": true,
        }));

    let started = Instant::now();
    let old_replay = run_worker(
        &server_bin,
        private_run,
        shared_root,
        "worker-a2",
        "a2",
        c_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &[(0, warmup), (1, payload)],
    )?[1];
    if old_replay != first {
        return Err("old request replay response differed".into());
    }
    let objects4 = object_evidence(
        &shared_root.join(format!("slot-{SLOT}")),
        &[first_snapshot.clone(), current_snapshot.clone()],
    )?;
    if !exact_manifest_matches(&objects4, &objects3) {
        return Err("old replay changed the exact snapshot object set".into());
    }
    if snapshot_counter(
        c_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &shared_root.join(format!("slot-{SLOT}")),
    )? != 2
    {
        return Err("old replay changed the current ORAM counter".into());
    }
    let mut final_anchor =
        invocation_client(c_addr, &ca_path, &client_cert_path, &client_key_path)?;
    let final_checkpoint =
        CheckpointAnchor::load(&mut final_anchor)?.ok_or("checkpoint missing after old replay")?;
    if final_checkpoint.generation() != 2
        || final_checkpoint.snapshot_id() != current_snapshot
        || final_checkpoint.secret_handle() != checkpoint2_secret.as_slice()
    {
        return Err("old replay changed the exact witness checkpoint".into());
    }
    let final_first_receipt = final_anchor
        .load(&first_token)?
        .ok_or("first receipt missing after old replay")?;
    let final_next_receipt = final_anchor
        .load(&next_token)?
        .ok_or("second receipt missing after old replay")?;
    if final_first_receipt.response() != first
        || final_first_receipt.generation() != 1
        || final_first_receipt.snapshot_id() != first_snapshot
        || final_next_receipt.response() != second
        || final_next_receipt.generation() != 2
        || final_next_receipt.snapshot_id() != current_snapshot
    {
        return Err("old replay changed the exact witness receipts".into());
    }
    drop(final_first_receipt);
    drop(final_next_receipt);
    drop(final_checkpoint);
    drop(final_anchor);
    let post_replay_continuity = verify_witness_state(
        c_addr,
        &ca_path,
        &client_cert_path,
        &client_key_path,
        &shared_root.join(format!("slot-{SLOT}")),
        &first_snapshot,
        &current_snapshot,
        &checkpoint2_secret,
        &first,
        &second,
        &first_token,
        &next_token,
        &fresh_token,
        &objects3,
    )
    .is_ok();
    if !post_replay_continuity {
        return Err("witness C changed state during old-request replay".into());
    }
    append_action(
        evidence,
        json!({"name":"a_replay_after_sigkill_and_c_restart","elapsed_us":started.elapsed().as_micros(),"worker":"a2","witness_pid":c_pid,"ready":true,"exit_code":0,"generation":2,"assertions":{"response_identical":true,"generation_not_rolled_back":true,"two_snapshots_retained":objects4.len()==2,"pre_replay_continuity":pre_replay_continuity,"post_replay_continuity":post_replay_continuity},"objects":objects4}),
    );

    for scenario in [
        FaultScenario::MissingCurrentObject,
        FaultScenario::TamperedCurrentObject,
    ] {
        let started = Instant::now();
        let observation = run_fault_scenario(
            scenario,
            &server_bin,
            private_run,
            shared_root,
            c_addr,
            &ca_path,
            &client_cert_path,
            &client_key_path,
            &first_snapshot,
            &current_snapshot,
        )?;
        let expected_cause = scenario.expected_cause();
        let accepted = observation.expected_fail_closed(expected_cause);
        if !accepted {
            return Err(
                "shared snapshot fault was not rejected with the expected startup observation"
                    .into(),
            );
        }
        verify_witness_state(
            c_addr,
            &ca_path,
            &client_cert_path,
            &client_key_path,
            &shared_root.join(format!("slot-{SLOT}")),
            &first_snapshot,
            &current_snapshot,
            &checkpoint2_secret,
            &first,
            &second,
            &first_token,
            &next_token,
            &fresh_token,
            &objects3,
        )?;
        let healthy = run_worker(
            &server_bin,
            private_run,
            shared_root,
            scenario.healthy_replay_label(),
            scenario.healthy_replay_state(),
            c_addr,
            &ca_path,
            &client_cert_path,
            &client_key_path,
            &[(0, warmup), (1, payload)],
        )?;
        if healthy.get(1) != Some(&first) {
            return Err("healthy replay failed after a shared snapshot fault".into());
        }
        verify_witness_state(
            c_addr,
            &ca_path,
            &client_cert_path,
            &client_key_path,
            &shared_root.join(format!("slot-{SLOT}")),
            &first_snapshot,
            &current_snapshot,
            &checkpoint2_secret,
            &first,
            &second,
            &first_token,
            &next_token,
            &fresh_token,
            &objects3,
        )?;
        append_action(
            evidence,
            json!({
                "name": scenario.action_name(),
                "elapsed_us": started.elapsed().as_micros(),
                "expected_fail_closed_startup": true,
                "readiness": readiness_name(observation.readiness),
                "process": process_json(observation.process),
                "cause": cause_name(observation.cause),
                "assertions": {"no_ready_byte": true,
                    "nonzero_normal_exit": true,
                    "expected_failure_cause": true,
                    "checkpoint_generation_and_secret_unchanged": true,
                    "receipts_unchanged_and_fresh_token_absent": true,
                    "original_objects_and_counter_unchanged": true,
                    "healthy_replay_succeeded": true}
            }),
        );
    }
    let c_exit_code = witness_c.stop()?;
    evidence["witness_processes"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "stage": "c_after_probe",
            "pid": c_pid,
            "exit_code": c_exit_code,
        }));
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadinessObservation {
    Byte(u8),
    Eof,
    TimedOut,
    ReadError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcessObservation {
    ExitCode(i32),
    Signal,
    TimedOut,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FailureCause {
    MissingSnapshot,
    SnapshotIntegrity,
    Other,
}

#[derive(Clone, Copy, Debug)]
enum FaultScenario {
    MissingCurrentObject,
    TamperedCurrentObject,
}

impl FaultScenario {
    fn expected_cause(self) -> FailureCause {
        match self {
            Self::MissingCurrentObject => FailureCause::MissingSnapshot,
            Self::TamperedCurrentObject => FailureCause::SnapshotIntegrity,
        }
    }
    fn action_name(self) -> &'static str {
        match self {
            Self::MissingCurrentObject => "missing_current_snapshot_fail_closed",
            Self::TamperedCurrentObject => "tampered_current_snapshot_fail_closed",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::MissingCurrentObject => "missing",
            Self::TamperedCurrentObject => "tampered",
        }
    }
    fn healthy_replay_label(self) -> &'static str {
        match self {
            Self::MissingCurrentObject => "worker-after-missing-fault",
            Self::TamperedCurrentObject => "worker-after-tamper-fault",
        }
    }
    fn healthy_replay_state(self) -> &'static str {
        match self {
            Self::MissingCurrentObject => "healthy-after-missing",
            Self::TamperedCurrentObject => "healthy-after-tamper",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StartupObservation {
    readiness: ReadinessObservation,
    process: ProcessObservation,
    cause: FailureCause,
}

impl StartupObservation {
    fn expected_fail_closed(self, expected: FailureCause) -> bool {
        self.readiness == ReadinessObservation::Eof
            && matches!(self.process, ProcessObservation::ExitCode(code) if code != 0)
            && self.cause == expected
    }
}

fn classify_startup_stderr(stderr: &[u8]) -> FailureCause {
    let text = String::from_utf8_lossy(stderr);
    if text.contains("No such file or directory") {
        FailureCause::MissingSnapshot
    } else if text.contains("invalid bucket or controller invariant")
        || text.contains("bucket authentication or freshness check failed")
        || text.contains("Error: Authentication")
    {
        FailureCause::SnapshotIntegrity
    } else {
        FailureCause::Other
    }
}

fn readiness_name(readiness: ReadinessObservation) -> &'static str {
    match readiness {
        ReadinessObservation::Byte(1) => "ready_byte",
        ReadinessObservation::Byte(_) => "unexpected_byte",
        ReadinessObservation::Eof => "eof_before_ready",
        ReadinessObservation::TimedOut => "timeout",
        ReadinessObservation::ReadError => "read_error",
    }
}

fn process_json(process: ProcessObservation) -> Value {
    match process {
        ProcessObservation::ExitCode(code) => json!({"kind":"exit_code","value":code}),
        ProcessObservation::Signal => json!({"kind":"signal"}),
        ProcessObservation::TimedOut => json!({"kind":"timeout"}),
        ProcessObservation::Unknown => json!({"kind":"unknown"}),
    }
}

fn cause_name(cause: FailureCause) -> &'static str {
    match cause {
        FailureCause::MissingSnapshot => "missing_snapshot",
        FailureCause::SnapshotIntegrity => "snapshot_integrity_failure",
        FailureCause::Other => "unrelated_failure",
    }
}

#[allow(clippy::too_many_arguments)]
fn run_fault_scenario(
    scenario: FaultScenario,
    server_bin: &std::ffi::OsStr,
    private_run: &Path,
    shared_root: &Path,
    address: SocketAddr,
    ca: &Path,
    cert: &Path,
    key: &Path,
    historical_id: &str,
    current_id: &str,
) -> Result<StartupObservation, Box<dyn std::error::Error>> {
    let suffix = random_suffix();
    let fixture_root = private_run.join(format!("probe-fault-{}-{suffix}", scenario.label()));
    fs::create_dir(&fixture_root)?;
    fs::set_permissions(&fixture_root, fs::Permissions::from_mode(0o700))?;
    let fixture_slot = fixture_root.join(format!("slot-{SLOT}"));
    fs::create_dir(&fixture_slot)?;
    fs::set_permissions(&fixture_slot, fs::Permissions::from_mode(0o700))?;
    let source_dir = shared_root.join(format!("slot-{SLOT}"));
    match scenario {
        FaultScenario::MissingCurrentObject => {
            copy_snapshot(&source_dir, historical_id, &fixture_slot, false)?;
        }
        FaultScenario::TamperedCurrentObject => {
            copy_snapshot(&source_dir, current_id, &fixture_slot, true)?;
        }
    }

    let local_state = private_run.join(format!("fault-{}-{suffix}", scenario.label()));
    fs::create_dir(&local_state)?;
    fs::set_permissions(&local_state, fs::Permissions::from_mode(0o700))?;
    let local_snapshots = local_state.join("snapshots");
    fs::create_dir(&local_snapshots)?;
    fs::set_permissions(&local_snapshots, fs::Permissions::from_mode(0o700))?;
    copy_snapshot(&source_dir, current_id, &local_snapshots, false)?;

    let worker_output = private_run.join(format!("worker-fault-{}-{suffix}", scenario.label()));
    fs::create_dir(&worker_output)?;
    let child = Command::new(server_bin)
        .args([
            "executor-worker",
            worker_output.to_str().ok_or("invalid local path")?,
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
        .env("OBLIVION_ANCHOR_STATE_DIR", &local_state)
        .env("OBLIVION_SHARED_SNAPSHOT_DIR", &fixture_root)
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
        .stderr(Stdio::piped())
        .spawn()?;
    let mut guard = ChildGuard(Some(child));
    let child = guard.0.as_mut().ok_or("worker process unavailable")?;
    let mut input = child.stdin.take().ok_or("worker stdin unavailable")?;
    let mut output = child.stdout.take().ok_or("worker stdout unavailable")?;
    let mut stderr = child.stderr.take().ok_or("worker stderr unavailable")?;
    let (ready_tx, ready_rx) = mpsc::channel();
    thread::spawn(move || {
        let observation = match Endpoint::provision_over_pipe(0, &mut input) {
            Ok(_client) => {
                let mut byte = [0; 1];
                match output.read(&mut byte) {
                    Ok(0) => ReadinessObservation::Eof,
                    Ok(_) => ReadinessObservation::Byte(byte[0]),
                    Err(_) => ReadinessObservation::ReadError,
                }
            }
            Err(_) => ReadinessObservation::ReadError,
        };
        let _ = ready_tx.send(observation);
    });
    let (stderr_tx, stderr_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut limited = (&mut stderr).take(16 * 1024 + 1);
        let mut bytes = Vec::new();
        let result = limited.read_to_end(&mut bytes).is_ok() && bytes.len() <= 16 * 1024;
        let _ = stderr_tx.send(if result { bytes } else { Vec::new() });
    });

    let readiness = match ready_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(observation) => observation,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return Ok(StartupObservation {
                readiness: ReadinessObservation::TimedOut,
                process: ProcessObservation::TimedOut,
                cause: FailureCause::Other,
            });
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => ReadinessObservation::ReadError,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let process = loop {
        let child = guard.0.as_mut().ok_or("worker process unavailable")?;
        if let Some(status) = child.try_wait()? {
            guard.0 = None;
            break if let Some(code) = status.code() {
                ProcessObservation::ExitCode(code)
            } else if status.signal().is_some() {
                ProcessObservation::Signal
            } else {
                ProcessObservation::Unknown
            };
        }
        if Instant::now() >= deadline {
            return Ok(StartupObservation {
                readiness,
                process: ProcessObservation::TimedOut,
                cause: FailureCause::Other,
            });
        }
        thread::sleep(Duration::from_millis(20));
    };
    let stderr = stderr_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();
    Ok(StartupObservation {
        readiness,
        process,
        cause: classify_startup_stderr(&stderr),
    })
}

fn copy_snapshot(
    source_dir: &Path,
    snapshot_id: &str,
    destination_dir: &Path,
    corrupt: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if snapshot_id.is_empty()
        || snapshot_id.len() > 128
        || !snapshot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid known snapshot identifier".into());
    }
    let source = source_dir.join(format!("{snapshot_id}.snapshot"));
    let source_meta = fs::symlink_metadata(&source)?;
    if !source_meta.file_type().is_file() || source_meta.len() > MAX_SNAPSHOT_BYTES as u64 {
        return Err("snapshot source is not a bounded regular file".into());
    }
    let mut input = open_snapshot_nofollow(&source)?;
    let opened = input.metadata()?;
    if opened.dev() != source_meta.dev() || opened.ino() != source_meta.ino() {
        return Err("snapshot source changed while opening".into());
    }
    let destination = destination_dir.join(format!("{snapshot_id}.snapshot"));
    let mut output = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    let copied = std::io::copy(&mut input, &mut output)?;
    if copied != source_meta.len() {
        return Err("snapshot copy length mismatch".into());
    }
    if corrupt {
        output.seek(SeekFrom::Start(0))?;
        let mut first = [0; 1];
        output.read_exact(&mut first)?;
        first[0] ^= 0x01;
        output.seek(SeekFrom::Start(0))?;
        output.write_all(&first)?;
    }
    output.sync_all()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_witness_state(
    address: SocketAddr,
    ca: &Path,
    cert: &Path,
    key: &Path,
    snapshot_dir: &Path,
    first_id: &str,
    current_id: &str,
    expected_secret: &[u8],
    first_response: &[u8; PAYLOAD_BYTES],
    current_response: &[u8; PAYLOAD_BYTES],
    first_token: &oblivion_anchor::SignedInvocationId,
    current_token: &oblivion_anchor::SignedInvocationId,
    fresh_token: &oblivion_anchor::SignedInvocationId,
    expected_objects: &[Value],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut anchor = invocation_client(address, ca, cert, key)?;
    let checkpoint = CheckpointAnchor::load(&mut anchor)?.ok_or("checkpoint missing")?;
    if checkpoint.generation() != 2
        || checkpoint.snapshot_id() != current_id
        || checkpoint.secret_handle() != expected_secret
    {
        return Err("witness checkpoint changed after injected fault".into());
    }
    let first = anchor.load(first_token)?.ok_or("first receipt missing")?;
    let current = anchor
        .load(current_token)?
        .ok_or("current receipt missing")?;
    let unchanged = first.response() == first_response
        && first.generation() == 1
        && first.snapshot_id() == first_id
        && current.response() == current_response
        && current.generation() == 2
        && current.snapshot_id() == current_id;
    if !unchanged {
        return Err("witness receipts changed after injected fault".into());
    }
    if anchor.load(fresh_token)?.is_some() {
        return Err("failed startup unexpectedly committed a fresh receipt".into());
    }
    drop(anchor);
    if snapshot_counter(address, ca, cert, key, snapshot_dir)? != 2 {
        return Err("fault changed the original ORAM counter".into());
    }
    let objects = object_evidence(snapshot_dir, &[first_id.to_owned(), current_id.to_owned()])?;
    if !exact_manifest_matches(&objects, expected_objects) {
        return Err("fault changed the original exact snapshot object set".into());
    }
    Ok(())
}

fn exact_manifest_matches(actual: &[Value], expected: &[Value]) -> bool {
    actual.len() == 2 && expected.len() == 2 && actual == expected
}

#[cfg(test)]
mod startup_observation_tests {
    use super::*;
    use oblivion_store::{CheckpointAnchorRecord, TRUSTED_CHECKPOINT_HANDLE_BYTES};
    use std::io::Cursor;

    #[test]
    fn only_expected_pre_ready_nonzero_exits_are_accepted() {
        let accepted_missing = StartupObservation {
            readiness: ReadinessObservation::Eof,
            process: ProcessObservation::ExitCode(1),
            cause: FailureCause::MissingSnapshot,
        };
        assert!(accepted_missing.expected_fail_closed(FailureCause::MissingSnapshot));
        let accepted_integrity = StartupObservation {
            cause: FailureCause::SnapshotIntegrity,
            ..accepted_missing
        };
        assert!(accepted_integrity.expected_fail_closed(FailureCause::SnapshotIntegrity));

        let rejected = [
            StartupObservation {
                readiness: ReadinessObservation::TimedOut,
                ..accepted_missing
            },
            StartupObservation {
                readiness: ReadinessObservation::Byte(1),
                ..accepted_missing
            },
            StartupObservation {
                readiness: ReadinessObservation::ReadError,
                ..accepted_missing
            },
            StartupObservation {
                process: ProcessObservation::ExitCode(0),
                ..accepted_missing
            },
            StartupObservation {
                process: ProcessObservation::Signal,
                ..accepted_missing
            },
            StartupObservation {
                process: ProcessObservation::TimedOut,
                ..accepted_missing
            },
            StartupObservation {
                process: ProcessObservation::Unknown,
                ..accepted_missing
            },
            StartupObservation {
                cause: FailureCause::Other,
                ..accepted_missing
            },
        ];
        assert!(rejected.iter().all(|observation| {
            !observation.expected_fail_closed(FailureCause::MissingSnapshot)
                && !observation.expected_fail_closed(FailureCause::SnapshotIntegrity)
        }));
    }

    #[test]
    fn stderr_classifier_returns_only_allowlisted_causes() {
        assert_eq!(
            classify_startup_stderr(b"Error: No such file or directory (os error 2)"),
            FailureCause::MissingSnapshot
        );
        assert_eq!(
            classify_startup_stderr(b"Error: invalid bucket or controller invariant"),
            FailureCause::SnapshotIntegrity
        );
        assert_eq!(
            classify_startup_stderr(b"unrelated failure with private path"),
            FailureCause::Other
        );
    }

    #[test]
    fn witness_bootstrap_rejects_truncation_and_malformed_fields() {
        let key = [0x39; 32];
        let valid = witness_bootstrap_frame(true, &key);
        let received = read_witness_bootstrap(&mut Cursor::new(valid.as_ref())).unwrap();
        assert!(received.require_existing_database);
        assert_eq!(&*received.master_key, &key);
        assert!(read_witness_bootstrap(&mut Cursor::new(&valid[..valid.len() - 1])).is_err());

        let mut bad_magic = *valid;
        bad_magic[0] ^= 0xff;
        assert!(read_witness_bootstrap(&mut Cursor::new(bad_magic)).is_err());
        let mut bad_version = *valid;
        bad_version[4] = 2;
        assert!(read_witness_bootstrap(&mut Cursor::new(bad_version)).is_err());
        let mut bad_flag = *valid;
        bad_flag[5] = 2;
        assert!(read_witness_bootstrap(&mut Cursor::new(bad_flag)).is_err());
    }

    #[test]
    fn witness_readiness_is_fixed_shape_and_rejects_malformed_frames() {
        let address: SocketAddr = "127.0.0.1:43123".parse().unwrap();
        let frame = witness_readiness_frame(address, 1234).unwrap();
        assert_eq!(parse_witness_readiness(&frame).unwrap(), (address, 1234));
        assert!(parse_witness_readiness(&frame[..frame.len() - 1]).is_err());
        let mut bad_magic = frame;
        bad_magic[0] ^= 0xff;
        assert!(parse_witness_readiness(&bad_magic).is_err());
        let mut bad_version = frame;
        bad_version[4] = 2;
        assert!(parse_witness_readiness(&bad_version).is_err());
        let mut zero_port = frame;
        zero_port[5..7].fill(0);
        assert!(parse_witness_readiness(&zero_port).is_err());
        let mut zero_pid = frame;
        zero_pid[7..11].fill(0);
        assert!(parse_witness_readiness(&zero_pid).is_err());
    }

    #[test]
    fn only_a_reaped_sigkill_of_a_live_witness_is_accepted() {
        let expected = WitnessKillObservation {
            was_alive: true,
            kill_requested: true,
            exit_code: None,
            signal: Some(9),
            reaped: true,
            timed_out: false,
            elapsed_us: 125,
        };
        assert!(expected.is_expected_sigkill());
        let rejected = [
            WitnessKillObservation {
                was_alive: false,
                kill_requested: false,
                exit_code: Some(0),
                signal: None,
                reaped: true,
                timed_out: false,
                ..expected
            },
            WitnessKillObservation {
                exit_code: Some(0),
                signal: None,
                ..expected
            },
            WitnessKillObservation {
                signal: Some(15),
                ..expected
            },
            WitnessKillObservation {
                reaped: false,
                timed_out: true,
                ..expected
            },
            WitnessKillObservation {
                kill_requested: false,
                signal: None,
                ..expected
            },
        ];
        assert!(
            rejected
                .iter()
                .all(|observation| !observation.is_expected_sigkill())
        );
    }

    #[test]
    fn exact_manifest_comparison_detects_same_name_and_length_mutation() {
        let expected = vec![
            json!({
                "basename": "snapshot-1.snapshot",
                "bytes": 64,
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
            json!({
                "basename": "snapshot-2.snapshot",
                "bytes": 64,
                "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }),
        ];
        let unchanged = expected.clone();
        assert!(exact_manifest_matches(&unchanged, &expected));

        let mut mutated = expected.clone();
        mutated[0]["sha256"] =
            json!("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
        assert_eq!(mutated[0]["basename"], expected[0]["basename"]);
        assert_eq!(mutated[0]["bytes"], expected[0]["bytes"]);
        assert!(!exact_manifest_matches(&mutated, &expected));
    }

    #[test]
    fn restart_requires_existing_regular_database_and_rejects_wrong_key_state() {
        let root = env::temp_dir().join(format!("oblivion-probe-db-{}", random_suffix()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let database_path = root.join("witness.sqlite");
        assert!(ensure_database_state(&database_path, false).is_ok());
        assert!(ensure_database_state(&database_path, true).is_err());

        let key = [0x51; 32];
        let mut secret = [0; TRUSTED_CHECKPOINT_HANDLE_BYTES];
        secret[..8].copy_from_slice(b"OBLTRST1");
        secret[8..16].copy_from_slice(&1u64.to_le_bytes());
        secret[16..24].copy_from_slice(&48u64.to_le_bytes());
        secret[24..56].fill(0x72);
        secret[56..].fill(0xa5);
        {
            let mut database = AnchorDatabase::open(&database_path, Zeroizing::new(key)).unwrap();
            database
                .checkpoint_anchor("probe-test")
                .unwrap()
                .compare_and_swap(
                    None,
                    CheckpointAnchorRecord::new("snapshot-test", &secret).unwrap(),
                )
                .unwrap();
        }
        assert!(ensure_database_state(&database_path, true).is_ok());
        let mut wrong_key =
            AnchorDatabase::open(&database_path, Zeroizing::new([0x52; 32])).unwrap();
        assert!(
            wrong_key
                .checkpoint_anchor("probe-test")
                .unwrap()
                .load()
                .is_err()
        );
        drop(wrong_key);
        fs::remove_dir_all(root).unwrap();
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

fn object_evidence(
    dir: &Path,
    known_ids: &[String],
) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let expected_names: std::collections::BTreeSet<_> = known_ids
        .iter()
        .map(|snapshot_id| format!("{snapshot_id}.snapshot"))
        .collect();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".snapshot") && !expected_names.contains(name.as_ref()) {
            return Err("unexpected snapshot object exists".into());
        }
    }
    let mut objects = Vec::new();
    for snapshot_id in known_ids {
        if snapshot_id.is_empty()
            || snapshot_id.len() > 128
            || !snapshot_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("invalid known snapshot identifier".into());
        }
        let path = dir.join(format!("{snapshot_id}.snapshot"));
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_file() || meta.file_type().is_symlink() {
            return Err("unexpected snapshot entry type".into());
        }
        if meta.len() > MAX_SNAPSHOT_BYTES as u64 {
            return Err("snapshot exceeds the bounded object size".into());
        }
        let mut file = open_snapshot_nofollow(&path)?;
        let opened = file.metadata()?;
        if !opened.file_type().is_file() || opened.dev() != meta.dev() || opened.ino() != meta.ino()
        {
            return Err("snapshot changed while opening".into());
        }
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buffer = [0; 8192];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            total = total
                .checked_add(count as u64)
                .ok_or("snapshot length overflow")?;
            if total > MAX_SNAPSHOT_BYTES as u64 {
                return Err("snapshot exceeds the bounded object size".into());
            }
            hasher.update(&buffer[..count]);
        }
        if total != meta.len() {
            return Err("snapshot length changed while hashing".into());
        }
        let digest = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        objects.push(json!({"basename":path.file_name().unwrap_or_default().to_string_lossy(),"bytes":meta.len(),"uid":meta.uid(),"gid":meta.gid(),"mode":format!("{:04o}",meta.mode() & 0o7777),"sha256":digest}));
    }
    objects.sort_by(|a, b| a["basename"].as_str().cmp(&b["basename"].as_str()));
    Ok(objects)
}

fn open_snapshot_nofollow(path: &Path) -> Result<fs::File, Box<dyn std::error::Error>> {
    // Linux O_NOFOLLOW: this probe already reads /proc/self/mountinfo and is
    // an operator tool for the Linux deployment target.
    Ok(fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x20000)
        .open(path)?)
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
    } else if message.contains("fault was not rejected") {
        "fault_rejection_mismatch"
    } else if message.contains("checkpoint changed") {
        "checkpoint_changed"
    } else if message.contains("receipts changed") || message.contains("fresh startup") {
        "receipt_state_changed"
    } else if message.contains("healthy replay failed") {
        "healthy_replay_failed"
    } else if message.contains("snapshot object set") || message.contains("snapshot objects") {
        "snapshot_set_changed"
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
