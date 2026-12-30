use ed25519_dalek::SigningKey;
use oblivion_batcher::ENVELOPE_BYTES;
use oblivion_server::invocation::sign_request;
use rand::RngCore;
use std::{fs, process::Command};

fn test_temp_root(prefix: &str) -> std::path::PathBuf {
    let base = std::env::var_os("OBLIVION_TEST_TEMP_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    fs::create_dir_all(&base).unwrap();
    base.join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        rand::rngs::OsRng.next_u64()
    ))
}

// Called only by failed assertions for these synthetic integration fixtures.
// Never attach private runtime records to the public protocol or observer log.
fn fixture_diagnostics(path: &std::path::Path) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let mut message = format!("synthetic fixture retained at {}", path.display());
    for name in ["executor-private.jsonl", "publication-private.jsonl"] {
        let tail = (|| -> std::io::Result<String> {
            let mut file = fs::File::open(path.join(name))?;
            let offset = file.metadata()?.len().saturating_sub(1024);
            file.seek(SeekFrom::Start(offset))?;
            let mut bytes = Vec::new();
            file.take(1024).read_to_end(&mut bytes)?;
            let text = String::from_utf8_lossy(&bytes);
            let mut rows: Vec<_> = text.lines().rev().take(4).collect();
            rows.reverse();
            Ok(rows.join("\n"))
        })();
        match tail {
            Ok(rows) => message.push_str(&format!("\n{name} (last <=1024 bytes/4 rows):\n{rows}")),
            Err(error) => message.push_str(&format!("\n{name}: unavailable ({error})")),
        }
    }
    message
}

fn sign_fixture(payload: &mut [u8; oblivion_batcher::PAYLOAD_BYTES], epoch: u64) {
    let key = SigningKey::from_bytes(&[0x63; 32]);
    let mut invocation_id = [0; 16];
    invocation_id[..8].copy_from_slice(&epoch.to_be_bytes());
    sign_request(payload, 0, invocation_id, &key);
}

#[test]
fn worker_uses_external_catalog_and_fails_before_ready_for_wrong_key() {
    use ed25519_dalek::SigningKey;
    use oblivion_batcher::Endpoint;
    use oblivion_registry::{Record, SignedRegistry};
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::process::Stdio;

    let root = std::env::temp_dir().join(format!(
        "oblivion-external-registry-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&root).unwrap();
    let sources: [&[u8]; 5] = [
        include_bytes!("../../../examples/wasm-functions/echo.wat"),
        include_bytes!("../../../examples/wasm-functions/sum.wat"),
        include_bytes!("../../../examples/wasm-functions/fibonacci.wat"),
        include_bytes!("../../../examples/wasm-functions/hash.wat"),
        include_bytes!("../../../examples/wasm-functions/stateful.wat"),
    ];
    let publisher = SigningKey::from_bytes(&[0x81; 32]);
    let records = sources
        .iter()
        .enumerate()
        .map(|(id, source)| {
            let module_digest: [u8; 32] = Sha256::digest(source).into();
            let mut location = Sha256::new();
            location.update(b"oblivion/demo/embedded-location/v1");
            location.update((id as u32).to_be_bytes());
            location.update(module_digest);
            let location_digest = location.finalize().into();
            Record::sign(id as u32, 9, module_digest, location_digest, 0, &publisher).unwrap()
        })
        .collect();
    let manifest = SignedRegistry::sign(9, records, &publisher).unwrap();
    let manifest_path = root.join("catalog.bin");
    let public_key_path = root.join("publisher.pub");
    fs::write(&manifest_path, manifest).unwrap();
    fs::write(&public_key_path, publisher.verifying_key().to_bytes()).unwrap();

    let run_worker =
        |name: &str, manifest: &std::path::Path, public_key: Option<&std::path::Path>| {
            let output_dir = root.join(name);
            fs::create_dir(&output_dir).unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_oblivion-server"));
            command
                .args(["executor-worker", output_dir.to_str().unwrap()])
                .env_remove("OBLIVION_ANCHOR_SOCKET")
                .env_remove("OBLIVION_ANCHOR_STATE_DIR")
                .env_remove("OBLIVION_ORAM_STORE")
                .env("OBLIVION_REGISTRY_MANIFEST", manifest)
                .env_remove("OBLIVION_REGISTRY_PUBLIC_KEY");
            if let Some(public_key) = public_key {
                command.env("OBLIVION_REGISTRY_PUBLIC_KEY", public_key);
            }
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut input = child.stdin.take().unwrap();
            let mut output = child.stdout.take().unwrap();
            let _client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
            let mut readiness = [0; 1];
            let result = output.read_exact(&mut readiness);
            drop(input);
            (result, readiness, child.wait().unwrap())
        };

    let (ready_result, readiness, success) =
        run_worker("valid", &manifest_path, Some(&public_key_path));
    assert!(ready_result.is_ok());
    assert_eq!(readiness, [1]);
    assert!(success.success());

    let wrong_signer = SigningKey::from_bytes(&[0x82; 32]);
    let wrong_key_path = root.join("wrong-publisher.pub");
    fs::write(&wrong_key_path, wrong_signer.verifying_key().to_bytes()).unwrap();
    let (ready_result, _, failure) = run_worker("wrong-key", &manifest_path, Some(&wrong_key_path));
    assert!(ready_result.is_err(), "worker must not announce readiness");
    assert!(!failure.success());

    let (ready_result, _, failure) = run_worker("partial-config", &manifest_path, None);
    assert!(
        ready_result.is_err(),
        "partial config must fail before readiness"
    );
    assert!(!failure.success());

    let oversized_key_path = root.join("oversized.pub");
    fs::write(&oversized_key_path, [0; 33]).unwrap();
    let (ready_result, _, failure) =
        run_worker("oversized-key", &manifest_path, Some(&oversized_key_path));
    assert!(
        ready_result.is_err(),
        "oversized key must fail before readiness"
    );
    assert!(!failure.success());

    let oversized_manifest_path = root.join("oversized-catalog.bin");
    fs::write(&oversized_manifest_path, vec![0; 124 + 65_536 * 160 + 1]).unwrap();
    let (ready_result, _, failure) = run_worker(
        "oversized-manifest",
        &oversized_manifest_path,
        Some(&public_key_path),
    );
    assert!(
        ready_result.is_err(),
        "oversized manifest must fail before readiness"
    );
    assert!(!failure.success());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn worker_anchors_catalog_before_ready_and_rejects_a_rollback() {
    use ed25519_dalek::SigningKey;
    use oblivion_anchor::{UnixAnchorClient, serve_unix};
    use oblivion_batcher::Endpoint;
    use oblivion_registry::{
        Record, RegistryCatalogAnchor, RegistryCatalogState, SignedRegistry, VerifiedRegistry,
    };
    use sha2::{Digest, Sha256};
    use std::{io::Read, process::Stdio, time::Duration};
    use zeroize::Zeroizing;

    fn signed_catalog(key: &SigningKey, version: u64, sources: &[&[u8]; 5]) -> Vec<u8> {
        let records = sources
            .iter()
            .enumerate()
            .map(|(id, source)| {
                let module_digest: [u8; 32] = Sha256::digest(source).into();
                let mut location = Sha256::new();
                location.update(b"oblivion/demo/embedded-location/v1");
                location.update((id as u32).to_be_bytes());
                location.update(module_digest);
                Record::sign(
                    id as u32,
                    version,
                    module_digest,
                    location.finalize().into(),
                    0,
                    key,
                )
                .unwrap()
            })
            .collect();
        SignedRegistry::sign(version, records, key).unwrap()
    }

    let root = std::env::temp_dir().join(format!(
        "oblivion-registry-activation-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&root).unwrap();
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
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(socket.exists(), "registry anchor did not bind its socket");

    let sources: [&[u8]; 5] = [
        include_bytes!("../../../examples/wasm-functions/echo.wat"),
        include_bytes!("../../../examples/wasm-functions/sum.wat"),
        include_bytes!("../../../examples/wasm-functions/fibonacci.wat"),
        include_bytes!("../../../examples/wasm-functions/hash.wat"),
        include_bytes!("../../../examples/wasm-functions/stateful.wat"),
    ];
    let publisher = SigningKey::from_bytes(&[0x94; 32]);
    let public_key_path = root.join("publisher.pub");
    fs::write(&public_key_path, publisher.verifying_key().to_bytes()).unwrap();
    let mut anchor = UnixAnchorClient::catalog(&socket, "runtime-functions").unwrap();

    let run_worker = |name: &str, catalog: &[u8]| {
        let manifest_path = root.join(format!("{name}.bin"));
        fs::write(&manifest_path, catalog).unwrap();
        let output_dir = root.join(name);
        fs::create_dir(&output_dir).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
            .args(["executor-worker", output_dir.to_str().unwrap()])
            .env_remove("OBLIVION_ANCHOR_SOCKET")
            .env_remove("OBLIVION_ANCHOR_STATE_DIR")
            .env_remove("OBLIVION_ORAM_STORE")
            .env("OBLIVION_REGISTRY_MANIFEST", &manifest_path)
            .env("OBLIVION_REGISTRY_PUBLIC_KEY", &public_key_path)
            .env("OBLIVION_REGISTRY_ANCHOR_SOCKET", &socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let _client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
        let mut ready = [0; 1];
        let announced = output.read_exact(&mut ready).is_ok() && ready == [1];
        drop(input);
        (announced, child.wait().unwrap().success())
    };

    let version_seven = signed_catalog(&publisher, 7, &sources);
    let verified_seven =
        VerifiedRegistry::verify(&version_seven, &publisher.verifying_key()).unwrap();
    assert_eq!(
        run_worker("version-seven-first", &version_seven),
        (true, true)
    );
    let anchored_seven =
        RegistryCatalogState::new(7, Some(*verified_seven.catalog_digest())).unwrap();
    assert_eq!(anchor.current_catalog().unwrap(), Some(anchored_seven));
    assert_eq!(
        run_worker("version-seven-restart", &version_seven),
        (true, true)
    );

    let version_six = signed_catalog(&publisher, 6, &sources);
    assert_eq!(
        run_worker("version-six-rollback", &version_six),
        (false, false)
    );
    assert_eq!(anchor.current_catalog().unwrap(), Some(anchored_seven));

    let version_eight = signed_catalog(&publisher, 8, &sources);
    assert_eq!(run_worker("version-eight", &version_eight), (true, true));
    assert_eq!(anchor.current_catalog().unwrap().unwrap().version(), 8);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn worker_activates_catalog_through_remote_mtls_witness_before_ready() {
    use oblivion_anchor::{
        AnchorDatabase, ClientAuthorizationPolicy, TlsRegistryCatalogAnchor,
        mtls_client_config_from_pem, mtls_server_config_from_pem, serve_mtls_with_shutdown,
    };
    use oblivion_batcher::Endpoint;
    use oblivion_registry::{
        Record, RegistryCatalogAnchor, RegistryCatalogState, SignedRegistry, VerifiedRegistry,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    use sha2::{Digest, Sha256};
    use std::{io::Read, net::TcpListener, process::Stdio, sync::mpsc, thread};
    use zeroize::Zeroizing;

    let root = std::env::temp_dir().join(format!(
        "oblivion-remote-registry-activation-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&root).unwrap();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["oblivion-test-root".into()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::new(vec!["oblivion-worker".into()]).unwrap();
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

    let ca_path = root.join("ca.pem");
    let server_cert_path = root.join("server-cert.pem");
    let server_key_path = root.join("server-key.pem");
    let client_cert_path = root.join("client-cert.pem");
    let client_key_path = root.join("client-key.pem");
    fs::write(&ca_path, ca.pem()).unwrap();
    fs::write(&server_cert_path, server_cert.pem()).unwrap();
    fs::write(&server_key_path, server_key.serialize_pem()).unwrap();
    fs::write(&client_cert_path, client_cert.pem()).unwrap();
    fs::write(&client_key_path, client_key.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&server_key_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&client_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let tls = mtls_server_config_from_pem(&server_cert_path, &server_key_path, &ca_path).unwrap();
    let client_fingerprint: [u8; 32] = Sha256::digest(client_cert.der().as_ref()).into();
    let client_fingerprint: String = client_fingerprint
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let authorization_json = format!(
        "{{\"version\":1,\"clients\":[{{\"certificate_sha256\":\"{client_fingerprint}\",\"slots\":[\"runtime-functions\"]}}]}}"
    );
    let authorization = ClientAuthorizationPolicy::from_json(authorization_json.as_bytes())
        .expect("client authorization policy");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let database_path = root.join("witness.sqlite");
    let database = AnchorDatabase::open(&database_path, Zeroizing::new([0x5c; 32])).unwrap();
    let (shutdown, receiver) = mpsc::channel();
    let witness_thread = thread::spawn(move || {
        serve_mtls_with_shutdown(listener, database, tls, authorization, receiver)
    });

    let sources: [&[u8]; 5] = [
        include_bytes!("../../../examples/wasm-functions/echo.wat"),
        include_bytes!("../../../examples/wasm-functions/sum.wat"),
        include_bytes!("../../../examples/wasm-functions/fibonacci.wat"),
        include_bytes!("../../../examples/wasm-functions/hash.wat"),
        include_bytes!("../../../examples/wasm-functions/stateful.wat"),
    ];
    let publisher = SigningKey::from_bytes(&[0x95; 32]);
    let public_key_path = root.join("publisher.pub");
    fs::write(&public_key_path, publisher.verifying_key().to_bytes()).unwrap();

    let mut remote_anchor = TlsRegistryCatalogAnchor::new(
        address,
        "localhost",
        "runtime-functions",
        mtls_client_config_from_pem(&ca_path, &client_cert_path, &client_key_path).unwrap(),
    )
    .unwrap();
    let run_worker = |name: &str, catalog: &[u8], omit_client_key: bool| {
        let manifest_path = root.join(format!("{name}.bin"));
        fs::write(&manifest_path, catalog).unwrap();
        let output_dir = root.join(name);
        fs::create_dir(&output_dir).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_oblivion-server"));
        command
            .args(["executor-worker", output_dir.to_str().unwrap()])
            .env_remove("OBLIVION_ANCHOR_SOCKET")
            .env_remove("OBLIVION_ANCHOR_STATE_DIR")
            .env_remove("OBLIVION_ORAM_STORE")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_SOCKET")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_ADDRESS")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_SERVER_NAME")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_SLOT")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_CA_PEM")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_CERT_PEM")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_KEY_PEM")
            .env("OBLIVION_REGISTRY_MANIFEST", &manifest_path)
            .env("OBLIVION_REGISTRY_PUBLIC_KEY", &public_key_path)
            .env("OBLIVION_REGISTRY_ANCHOR_MTLS_ADDRESS", address.to_string())
            .env("OBLIVION_REGISTRY_ANCHOR_MTLS_SERVER_NAME", "localhost")
            .env("OBLIVION_REGISTRY_ANCHOR_MTLS_SLOT", "runtime-functions")
            .env("OBLIVION_REGISTRY_ANCHOR_MTLS_CA_PEM", &ca_path)
            .env(
                "OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_CERT_PEM",
                &client_cert_path,
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if !omit_client_key {
            command.env(
                "OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_KEY_PEM",
                &client_key_path,
            );
        }
        let mut child = command.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let _client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
        let mut ready = [0; 1];
        let announced = output.read_exact(&mut ready).is_ok() && ready == [1];
        drop(input);
        (announced, child.wait().unwrap().success())
    };

    let catalog = |version| {
        let records = sources
            .iter()
            .enumerate()
            .map(|(id, source)| {
                let module_digest: [u8; 32] = Sha256::digest(source).into();
                let mut location = Sha256::new();
                location.update(b"oblivion/demo/embedded-location/v1");
                location.update((id as u32).to_be_bytes());
                location.update(module_digest);
                Record::sign(
                    id as u32,
                    version,
                    module_digest,
                    location.finalize().into(),
                    0,
                    &publisher,
                )
                .unwrap()
            })
            .collect();
        SignedRegistry::sign(version, records, &publisher).unwrap()
    };

    let version_seven = catalog(7);
    let verified_seven =
        VerifiedRegistry::verify(&version_seven, &publisher.verifying_key()).unwrap();
    assert_eq!(
        run_worker("partial-remote-config", &version_seven, true),
        (false, false)
    );
    assert_eq!(remote_anchor.current_catalog().unwrap(), None);
    assert_eq!(
        run_worker("version-seven-first", &version_seven, false),
        (true, true)
    );
    let anchored_seven =
        RegistryCatalogState::new(7, Some(*verified_seven.catalog_digest())).unwrap();
    assert_eq!(
        remote_anchor.current_catalog().unwrap(),
        Some(anchored_seven)
    );

    let version_six = catalog(6);
    assert_eq!(
        run_worker("version-six-rollback", &version_six, false),
        (false, false)
    );
    assert_eq!(
        remote_anchor.current_catalog().unwrap(),
        Some(anchored_seven)
    );

    let version_eight = catalog(8);
    assert_eq!(
        run_worker("version-eight", &version_eight, false),
        (true, true)
    );
    assert_eq!(
        remote_anchor.current_catalog().unwrap().unwrap().version(),
        8
    );

    shutdown.send(()).unwrap();
    witness_thread.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(root);
}

#[test]
fn failure_diagnostics_are_bounded_and_keep_private_tail_or_missing_reason() {
    let path = std::env::temp_dir().join(format!(
        "oblivion-diagnostic-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&path).unwrap();
    fs::write(
        path.join("executor-private.jsonl"),
        format!(
            "old-record\n{}\n{{\"status\":\"Timeout\",\"epoch\":7}}\n",
            "x".repeat(10000)
        ),
    )
    .unwrap();
    let message = fixture_diagnostics(&path);
    assert!(message.contains("Timeout"));
    assert!(message.contains("publication-private.jsonl: unavailable"));
    assert!(!message.contains("old-record"));
    assert!(message.len() < 8192);
    fs::remove_dir_all(path).unwrap();
}
#[test]
fn actual_process_pipeline_real_dummy_and_oram_state() {
    let path = std::env::temp_dir().join(format!(
        "oblivion-pipeline-{}",
        rand::rngs::OsRng.next_u64()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["demo", path.to_str().unwrap(), "50"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        fixture_diagnostics(&path)
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join("client-summary.json")).unwrap()).unwrap();
    assert_eq!(summary["real_invocations"], 4);
    assert_eq!(summary["dummy_invocations"], 4);
    assert_eq!(summary["last_real_counter"], 4);
    assert_eq!(summary["request_bytes"], ENVELOPE_BYTES);
    assert_eq!(summary["encrypted_pir_links"], true);
    let rows = fs::read_to_string(path.join("storage-observer.jsonl")).unwrap();
    assert_eq!(rows.lines().count(), 8 * 16 * 8); // 8 invocations, 16 ORAM accesses, 8 bucket events
    let _ = fs::remove_dir_all(path);
}

#[test]
fn invalid_selection_and_reserved_dummy_address_do_not_mutate_user_state() {
    use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Envelope, PAYLOAD_BYTES};
    use std::{
        io::{Read, Write},
        process::Stdio,
    };
    let path =
        std::env::temp_dir().join(format!("oblivion-invalid-{}", rand::rngs::OsRng.next_u64()));
    fs::create_dir(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["executor-worker", path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    let mut ready = [0; 1];
    output.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [1]);
    for (epoch, id, address, expected_error, expected_counter) in [
        (0, 99u32, 0u32, true, 0),
        (1, 4, 0, false, 1),
        (2, 4, 7, true, 0),
        (3, 4, 0, false, 2),
    ] {
        let mut payload = [0; PAYLOAD_BYTES];
        payload[0] = 1;
        payload[1..5].copy_from_slice(&id.to_be_bytes());
        payload[9..13].copy_from_slice(&address.to_le_bytes());
        sign_fixture(&mut payload, epoch);
        input
            .write_all(client.send(epoch, &payload).unwrap().as_bytes())
            .unwrap();
        input.flush().unwrap();
        let mut frame = [0; ENVELOPE_BYTES];
        output.read_exact(&mut frame).unwrap();
        let result = client
            .receive(&Envelope::from_bytes(&frame).unwrap())
            .unwrap();
        assert_eq!(
            result[0],
            u8::from(expected_error),
            "{}",
            fixture_diagnostics(&path)
        );
        if !expected_error {
            assert_eq!(
                u32::from_le_bytes(result[1..5].try_into().unwrap()),
                expected_counter
            );
        }
    }
    drop(input);
    assert!(child.wait().unwrap().success());
    let _ = fs::remove_dir_all(path);
}

#[test]
fn invocation_without_a_valid_signed_identity_is_rejected() {
    use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Envelope, PAYLOAD_BYTES};
    use std::{
        io::{Read, Write},
        process::Stdio,
    };
    let path = std::env::temp_dir().join(format!(
        "oblivion-unsigned-invocation-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["executor-worker", path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    let mut ready = [0; 1];
    output.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [1]);

    let mut payload = [0; PAYLOAD_BYTES];
    payload[0] = 1;
    payload[1..5].copy_from_slice(&4u32.to_be_bytes());
    let frame = client.send(0, &payload).unwrap();
    input.write_all(frame.as_bytes()).unwrap();
    input.flush().unwrap();
    let mut bytes = [0; ENVELOPE_BYTES];
    output.read_exact(&mut bytes).unwrap();
    let response = client
        .receive(&Envelope::from_bytes(&bytes).unwrap())
        .unwrap();
    assert_eq!(response[0], 1, "{}", fixture_diagnostics(&path));

    drop(input);
    assert!(child.wait().unwrap().success());
    let private: serde_json::Value = serde_json::from_str(
        fs::read_to_string(path.join("executor-private.jsonl"))
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(private["request_authenticated"], true);
    assert_eq!(private["request_valid"], false);
    let _ = fs::remove_dir_all(path);
}

#[cfg(unix)]
#[test]
fn partial_anchor_configuration_fails_before_worker_readiness() {
    use oblivion_batcher::Endpoint;
    use std::{io::Read, process::Stdio};
    let path = std::env::temp_dir().join(format!(
        "oblivion-partial-anchor-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["executor-worker", path.to_str().unwrap()])
        .env("OBLIVION_ANCHOR_SOCKET", path.join("anchor.sock"))
        .env_remove("OBLIVION_ANCHOR_STATE_DIR")
        .env_remove("OBLIVION_ORAM_STORE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let _client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    let mut ready = [0; 1];
    let ready_bytes = output.read(&mut ready).unwrap();
    drop(input);
    assert!(!child.wait().unwrap().success());
    assert_eq!(ready_bytes, 0, "partial anchor configuration was accepted");
    let _ = fs::remove_dir_all(path);
}

#[cfg(unix)]
#[test]
fn remote_invocation_anchor_configuration_is_all_or_nothing_and_exclusive() {
    use oblivion_batcher::Endpoint;
    use std::{io::Read, process::Stdio};

    let root = std::env::temp_dir().join(format!(
        "oblivion-remote-invocation-config-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&root).unwrap();
    let settings = [
        "OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM",
    ];
    let launch = |name: &str, configuration: u8| {
        let output_dir = root.join(name);
        fs::create_dir(&output_dir).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_oblivion-server"));
        command
            .args(["executor-worker", output_dir.to_str().unwrap()])
            .env_remove("OBLIVION_ANCHOR_SOCKET")
            .env_remove("OBLIVION_ANCHOR_STATE_DIR")
            .env_remove("OBLIVION_ORAM_STORE")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if configuration != 1 {
            command.env(settings[0], "127.0.0.1:1");
            command.env(settings[1], "localhost");
            command.env(settings[2], "server-state-v1");
            command.env(settings[3], root.join("missing-ca.pem"));
            command.env(settings[4], root.join("missing-client.pem"));
            command.env(settings[5], root.join("missing-key.pem"));
        } else {
            command.env(settings[0], "127.0.0.1:1");
        }
        if configuration != 3 {
            command.env("OBLIVION_ANCHOR_STATE_DIR", root.join("state"));
        }
        if configuration == 2 {
            command.env("OBLIVION_ANCHOR_SOCKET", root.join("anchor.sock"));
        }
        let mut child = command.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let _client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
        let mut ready = [0; 1];
        let ready_bytes = output.read(&mut ready).unwrap();
        drop(input);
        let status = child.wait().unwrap();
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        (ready_bytes, ready, status, stderr)
    };

    let (bytes, ready, status, _) = launch("partial", 1);
    assert_eq!(bytes, 0, "partial remote settings were accepted");
    assert!(!status.success());
    assert_ne!(ready, [1]);

    let (bytes, ready, status, _) = launch("missing-state", 3);
    assert_eq!(
        bytes, 0,
        "remote anchor without a state directory was accepted"
    );
    assert!(!status.success());
    assert_ne!(ready, [1]);

    let (bytes, ready, status, stderr) = launch("conflict", 2);
    assert_eq!(
        bytes, 0,
        "local and remote invocation anchors were combined"
    );
    assert!(!status.success());
    assert_ne!(ready, [1]);
    assert!(stderr.contains("cannot be combined"), "{stderr}");
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn durable_worker_refuses_a_second_writer_before_readiness() {
    use oblivion_anchor::{UnixAnchorClient, serve_unix};
    use oblivion_batcher::Endpoint;
    use std::{io::Read, process::Stdio, time::Duration};
    use zeroize::Zeroizing;

    let root = std::env::temp_dir().join(format!(
        "oblivion-durable-writer-lock-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&root).unwrap();
    let socket = root.join("anchor.sock");
    let database = root.join("anchor.sqlite");
    let server_socket = socket.clone();
    let server_database = database.clone();
    let _anchor = std::thread::spawn(move || {
        serve_unix(
            server_socket,
            server_database,
            Zeroizing::new([0x98; 32]),
            0o600,
        )
        .unwrap();
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(socket.exists(), "anchor service did not bind its socket");

    let run_worker = |name: &str| {
        let output_dir = root.join(name);
        fs::create_dir(&output_dir).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
            .args(["executor-worker", output_dir.to_str().unwrap()])
            .env("OBLIVION_ANCHOR_SOCKET", &socket)
            .env("OBLIVION_ANCHOR_STATE_DIR", root.join("state"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let _client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
        let mut ready = [0; 1];
        let readiness_bytes = output.read(&mut ready).unwrap();
        drop(input);
        let success = child.wait().unwrap().success();
        (readiness_bytes == 1 && ready == [1], success)
    };

    let active_writer = UnixAnchorClient::invocation(&socket, "server-state-v1").unwrap();
    assert_eq!(run_worker("blocked"), (false, false));
    drop(active_writer);
    assert_eq!(run_worker("released"), (true, true));
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn durable_worker_commits_and_replays_signed_invocations_after_restart() {
    use ed25519_dalek::SigningKey;
    use oblivion_anchor::{UnixAnchorClient, serve_unix};
    use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Envelope, PAYLOAD_BYTES};
    use oblivion_server::invocation::sign_request;
    use std::{
        io::{Read, Write},
        os::unix::fs::PermissionsExt,
        process::Stdio,
        time::Duration,
    };
    use zeroize::Zeroizing;

    fn run_worker(
        output_dir: &std::path::Path,
        state_dir: &std::path::Path,
        socket: &std::path::Path,
        requests: &[(u64, [u8; PAYLOAD_BYTES])],
    ) -> Vec<[u8; PAYLOAD_BYTES]> {
        fs::create_dir(output_dir).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
            .args(["executor-worker", output_dir.to_str().unwrap()])
            .env("OBLIVION_ANCHOR_SOCKET", socket)
            .env("OBLIVION_ANCHOR_STATE_DIR", state_dir)
            .env("OBLIVION_EXECUTION_DEADLINE_MS", "250")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
        let mut ready = [0; 1];
        output.read_exact(&mut ready).unwrap();
        assert_eq!(ready, [1]);
        let mut results = Vec::new();
        for (epoch, payload) in requests {
            input
                .write_all(client.send(*epoch, payload).unwrap().as_bytes())
                .unwrap();
            input.flush().unwrap();
            let mut response = [0; ENVELOPE_BYTES];
            output.read_exact(&mut response).unwrap();
            results.push(
                client
                    .receive(&Envelope::from_bytes(&response).unwrap())
                    .unwrap(),
            );
        }
        drop(input);
        assert!(child.wait().unwrap().success());
        results
    }

    let root = std::env::temp_dir().join(format!(
        "oblivion-durable-worker-{}",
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
            Zeroizing::new([0x87; 32]),
            0o600,
        )
        .unwrap();
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(socket.exists(), "anchor service did not bind its socket");

    let state_dir = root.join("state");
    let key = SigningKey::from_bytes(&[0x75; 32]);
    let mut first_payload = [0; PAYLOAD_BYTES];
    first_payload[0] = 1;
    first_payload[1..5].copy_from_slice(&4u32.to_be_bytes());
    first_payload[5] = 10;
    let token = sign_request(&mut first_payload, 0, [0x31; 16], &key);
    let first_response = run_worker(
        &root.join("first-run"),
        &state_dir,
        &socket,
        &[(0, first_payload)],
    )[0];
    assert_eq!(first_response[0], 0);
    assert_eq!(
        u32::from_le_bytes(first_response[1..5].try_into().unwrap()),
        1
    );
    let snapshot_dir = state_dir.join("snapshots");
    let orphan = snapshot_dir.join("snap-orphaned-test.snapshot");
    fs::write(&orphan, b"unanchored stale snapshot").unwrap();

    let anchor = UnixAnchorClient::invocation(&socket, "server-state-v1").unwrap();
    let receipt = anchor
        .load(&token)
        .unwrap()
        .expect("worker committed response receipt");
    assert_eq!(receipt.response(), first_response);
    drop(anchor);

    let mut new_payload = [0; PAYLOAD_BYTES];
    new_payload[0] = 1;
    new_payload[1..5].copy_from_slice(&4u32.to_be_bytes());
    new_payload[5] = 10;
    sign_request(&mut new_payload, 0, [0x32; 16], &key);
    let mut conflicting_payload = first_payload;
    conflicting_payload[5] ^= 1;
    sign_request(&mut conflicting_payload, 0, [0x31; 16], &key);
    let replay_and_new = run_worker(
        &root.join("second-run"),
        &state_dir,
        &socket,
        &[
            (0, first_payload),
            (1, new_payload),
            (2, conflicting_payload),
        ],
    );
    assert_eq!(replay_and_new[0], first_response);
    assert_eq!(replay_and_new[1][0], 0);
    assert_eq!(
        u32::from_le_bytes(replay_and_new[1][1..5].try_into().unwrap()),
        2
    );
    assert_eq!(replay_and_new[2][0], 1);
    assert!(replay_and_new[2][1..].iter().all(|&byte| byte == 0));
    assert!(!orphan.exists(), "startup must remove stale snapshots");
    let retained_snapshots: Vec<_> = fs::read_dir(&snapshot_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "snapshot")
        })
        .collect();
    assert_eq!(
        retained_snapshots.len(),
        1,
        "only the anchored snapshot remains"
    );
    let private_rows: Vec<serde_json::Value> =
        fs::read_to_string(root.join("second-run").join("executor-private.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
    assert_eq!(private_rows[2]["request_valid"], false);
    let _ = fs::remove_dir_all(root);
}

/// Starts a local anchor service for the ORAM-store tests and returns its socket.
#[cfg(unix)]
fn start_store_anchor(root: &std::path::Path) -> std::path::PathBuf {
    use std::{os::unix::fs::PermissionsExt, time::Duration};
    use zeroize::Zeroizing;

    fs::create_dir(root).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = root.join("anchor.sock");
    let server_socket = socket.clone();
    let server_database = root.join("anchor.sqlite");
    let _anchor = std::thread::spawn(move || {
        oblivion_anchor::serve_unix(
            server_socket,
            server_database,
            Zeroizing::new([0x89; 32]),
            0o600,
        )
        .unwrap();
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(socket.exists(), "anchor service did not bind its socket");
    socket
}

/// A worker command with every anchor, registry and store setting cleared except
/// `OBLIVION_ORAM_STORE`.
#[cfg(unix)]
fn store_worker_command(output_dir: &std::path::Path, store: &str) -> Command {
    use std::process::Stdio;

    fs::create_dir(output_dir).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_oblivion-server"));
    command.args(["executor-worker", output_dir.to_str().unwrap()]);
    for setting in [
        "OBLIVION_ANCHOR_SOCKET",
        "OBLIVION_ANCHOR_STATE_DIR",
        "OBLIVION_SHARED_SNAPSHOT_DIR",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM",
        "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM",
        "OBLIVION_REGISTRY_MANIFEST",
        "OBLIVION_REGISTRY_PUBLIC_KEY",
        "OBLIVION_REGISTRY_ANCHOR_SOCKET",
        "OBLIVION_REGISTRY_ANCHOR_MTLS_ADDRESS",
        "OBLIVION_REGISTRY_ANCHOR_MTLS_SERVER_NAME",
        "OBLIVION_REGISTRY_ANCHOR_MTLS_SLOT",
        "OBLIVION_REGISTRY_ANCHOR_MTLS_CA_PEM",
        "OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_CERT_PEM",
        "OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_KEY_PEM",
    ] {
        command.env_remove(setting);
    }
    command
        .env("OBLIVION_ORAM_STORE", store)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    command
}

/// Runs one durable worker with the given store until its requests are answered.
#[cfg(unix)]
fn run_store_worker(
    output_dir: &std::path::Path,
    state_dir: &std::path::Path,
    socket: &std::path::Path,
    store: &str,
    requests: &[(u64, [u8; oblivion_batcher::PAYLOAD_BYTES])],
) -> Vec<[u8; oblivion_batcher::PAYLOAD_BYTES]> {
    use oblivion_batcher::{Endpoint, Envelope};
    use std::{
        io::{Read, Write},
        process::Stdio,
    };

    let mut child = store_worker_command(output_dir, store)
        .env("OBLIVION_ANCHOR_SOCKET", socket)
        .env("OBLIVION_ANCHOR_STATE_DIR", state_dir)
        .env("OBLIVION_EXECUTION_DEADLINE_MS", "250")
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    let mut ready = [0; 1];
    output.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [1]);
    let mut results = Vec::new();
    for (epoch, payload) in requests {
        input
            .write_all(client.send(*epoch, payload).unwrap().as_bytes())
            .unwrap();
        input.flush().unwrap();
        let mut response = [0; ENVELOPE_BYTES];
        output.read_exact(&mut response).unwrap();
        results.push(
            client
                .receive(&Envelope::from_bytes(&response).unwrap())
                .unwrap(),
        );
    }
    drop(input);
    assert!(child.wait().unwrap().success());
    results
}

/// Asserts that the worker exits unsuccessfully without announcing readiness, and
/// returns its standard error.
#[cfg(unix)]
fn assert_store_worker_fails_before_ready(mut command: Command) -> String {
    use oblivion_batcher::Endpoint;
    use std::{io::Read, process::Stdio};

    let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let _client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    let mut ready = [0; 1];
    let ready_bytes = output.read(&mut ready).unwrap();
    drop(input);
    let status = child.wait().unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(ready_bytes, 0, "worker must not announce readiness");
    assert!(!status.success());
    stderr
}

/// A signed request that increments the stateful function's counter, and its token.
#[cfg(unix)]
fn store_counter_request(
    invocation_id: [u8; 16],
) -> (
    [u8; oblivion_batcher::PAYLOAD_BYTES],
    oblivion_anchor::SignedInvocationId,
) {
    let mut payload = [0; oblivion_batcher::PAYLOAD_BYTES];
    payload[0] = 1;
    payload[1..5].copy_from_slice(&4u32.to_be_bytes());
    payload[5] = 10;
    let key = SigningKey::from_bytes(&[0x77; 32]);
    let token = sign_request(&mut payload, 0, invocation_id, &key);
    (payload, token)
}

#[cfg(unix)]
#[test]
fn invalid_oram_store_fails_before_readiness() {
    let root = test_temp_root("oblivion-invalid-oram-store");
    fs::create_dir(&root).unwrap();
    let stderr = assert_store_worker_fails_before_ready(store_worker_command(
        &root.join("output"),
        "Recursive",
    ));
    assert!(stderr.contains("OBLIVION_ORAM_STORE"), "{stderr}");
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn recursive_durable_worker_survives_restart() {
    use oblivion_anchor::UnixAnchorClient;

    let root = test_temp_root("oblivion-recursive-worker");
    let socket = start_store_anchor(&root);
    let state_dir = root.join("state");
    let (first_payload, token) = store_counter_request([0x51; 16]);
    let first_response = run_store_worker(
        &root.join("first-run"),
        &state_dir,
        &socket,
        "recursive",
        &[(0, first_payload)],
    )[0];
    assert_eq!(first_response[0], 0);
    assert_eq!(
        u32::from_le_bytes(first_response[1..5].try_into().unwrap()),
        1
    );
    let snapshot_dir = state_dir.join("snapshots");
    let orphan = snapshot_dir.join("snap-orphaned-test.snapshot");
    fs::write(&orphan, b"unanchored stale snapshot").unwrap();

    let anchor = UnixAnchorClient::invocation(&socket, "server-state-v1").unwrap();
    let receipt = anchor
        .load(&token)
        .unwrap()
        .expect("worker committed response receipt");
    assert_eq!(receipt.response(), first_response);
    drop(anchor);

    let (new_payload, _) = store_counter_request([0x52; 16]);
    let mut conflicting_payload = first_payload;
    conflicting_payload[5] ^= 1;
    sign_request(
        &mut conflicting_payload,
        0,
        [0x51; 16],
        &SigningKey::from_bytes(&[0x77; 32]),
    );
    let replay_and_new = run_store_worker(
        &root.join("second-run"),
        &state_dir,
        &socket,
        "recursive",
        &[
            (0, first_payload),
            (1, new_payload),
            (2, conflicting_payload),
        ],
    );
    assert_eq!(replay_and_new[0], first_response);
    assert_eq!(replay_and_new[1][0], 0);
    assert_eq!(
        u32::from_le_bytes(replay_and_new[1][1..5].try_into().unwrap()),
        2
    );
    assert_eq!(replay_and_new[2][0], 1);
    assert!(replay_and_new[2][1..].iter().all(|&byte| byte == 0));
    assert!(!orphan.exists(), "startup must remove stale snapshots");
    let retained_snapshots = fs::read_dir(&snapshot_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "snapshot")
        })
        .count();
    assert_eq!(retained_snapshots, 1, "only the anchored snapshot remains");
    let private_rows: Vec<serde_json::Value> =
        fs::read_to_string(root.join("second-run").join("executor-private.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
    assert_eq!(private_rows[2]["request_valid"], false);
    let _ = fs::remove_dir_all(root);
}

/// Creates durable state with `written`, then checks that a worker using `other`
/// refuses it and leaves the snapshot directory and the anchor record unchanged.
#[cfg(unix)]
fn assert_store_mismatch_is_refused(written: &str, other: &str) {
    use oblivion_anchor::UnixAnchorClient;
    use oblivion_store::CheckpointAnchor;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let root = test_temp_root(&format!("oblivion-store-mismatch-{written}"));
    let socket = start_store_anchor(&root);
    let state_dir = root.join("state");
    let (payload, token) = store_counter_request([0x53; 16]);
    let response = run_store_worker(
        &root.join("written-run"),
        &state_dir,
        &socket,
        written,
        &[(0, payload)],
    )[0];
    assert_eq!(response[0], 0);
    assert_eq!(u32::from_le_bytes(response[1..5].try_into().unwrap()), 1);

    let snapshot_hashes = || -> BTreeMap<std::ffi::OsString, [u8; 32]> {
        fs::read_dir(state_dir.join("snapshots"))
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let bytes = fs::read(entry.path()).unwrap();
                (entry.file_name(), Sha256::digest(bytes).into())
            })
            .collect()
    };
    // The handle contains the snapshot key, so only its hash is compared.
    let anchor_record = || {
        let record = UnixAnchorClient::checkpoint(&socket, "server-state-v1")
            .unwrap()
            .load()
            .unwrap()
            .expect("the first worker anchored a checkpoint");
        let handle_hash: [u8; 32] = Sha256::digest(record.secret_handle()).into();
        (
            record.snapshot_id().to_owned(),
            record.generation(),
            handle_hash,
        )
    };
    let snapshots_before = snapshot_hashes();
    let anchor_before = anchor_record();
    assert_eq!(snapshots_before.len(), 1);
    assert!(snapshots_before.contains_key(std::ffi::OsStr::new(&format!(
        "{}.snapshot",
        anchor_before.0
    ))));

    let mut command = store_worker_command(&root.join("mismatch-run"), other);
    command
        .env("OBLIVION_ANCHOR_SOCKET", &socket)
        .env("OBLIVION_ANCHOR_STATE_DIR", &state_dir);
    let stderr = assert_store_worker_fails_before_ready(command);
    assert!(stderr.contains("Authentication"), "{stderr}");
    assert_eq!(snapshot_hashes(), snapshots_before);
    assert_eq!(anchor_record(), anchor_before);
    let receipt = UnixAnchorClient::invocation(&socket, "server-state-v1")
        .unwrap()
        .load(&token)
        .unwrap()
        .expect("the committed receipt remains");
    assert_eq!(receipt.response(), response);

    // Only the setting was wrong: the original store still opens the same state.
    let (next_payload, _) = store_counter_request([0x54; 16]);
    let next = run_store_worker(
        &root.join("matching-run"),
        &state_dir,
        &socket,
        written,
        &[(0, next_payload)],
    )[0];
    assert_eq!(next[0], 0);
    assert_eq!(u32::from_le_bytes(next[1..5].try_into().unwrap()), 2);
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn mode_mismatch_path_snapshot_refuses_recursive() {
    assert_store_mismatch_is_refused("path", "recursive");
}

#[cfg(unix)]
#[test]
fn mode_mismatch_recursive_snapshot_refuses_path() {
    assert_store_mismatch_is_refused("recursive", "path");
}

#[cfg(unix)]
#[test]
fn remote_durable_worker_replays_and_restores_state_across_witness_restart() {
    use ed25519_dalek::SigningKey;
    use oblivion_anchor::{
        AnchorDatabase, ClientAuthorizationPolicy, TlsInvocationAnchor,
        mtls_client_config_from_pem, mtls_server_config_from_pem, serve_mtls_with_shutdown,
    };
    use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Envelope, PAYLOAD_BYTES};
    use oblivion_server::invocation::sign_request;
    use oblivion_store::CheckpointAnchor;
    use oblivion_store::{MemoryBackend, PathOram, TrustedCheckpoint};
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    use sha2::{Digest, Sha256};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        os::unix::fs::PermissionsExt,
        process::Stdio,
        sync::mpsc,
        thread,
    };
    use zeroize::Zeroizing;

    let root = test_temp_root("oblivion-remote-durable-worker");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["oblivion-anchor-test-root".into()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::new(vec!["oblivion-worker".into()]).unwrap();
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

    let ca_path = root.join("ca.pem");
    let server_cert_path = root.join("witness-cert.pem");
    let server_key_path = root.join("witness-key.pem");
    let client_cert_path = root.join("worker-cert.pem");
    let client_key_path = root.join("worker-key.pem");
    let shared_snapshot_root = root.join("shared-snapshots");
    fs::create_dir(&shared_snapshot_root).unwrap();
    let shared_snapshot_dir = shared_snapshot_root.join("slot-server-state-v1");
    fs::create_dir(&shared_snapshot_dir).unwrap();
    fs::write(&ca_path, ca.pem()).unwrap();
    fs::write(&server_cert_path, server_cert.pem()).unwrap();
    fs::write(&server_key_path, server_key.serialize_pem()).unwrap();
    fs::write(&client_cert_path, client_cert.pem()).unwrap();
    fs::write(&client_key_path, client_key.serialize_pem()).unwrap();
    fs::set_permissions(&server_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&client_key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let fingerprint: [u8; 32] = Sha256::digest(client_cert.der().as_ref()).into();
    let fingerprint = fingerprint
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let authorization = ClientAuthorizationPolicy::from_json(
        format!(
            "{{\"version\":1,\"clients\":[{{\"certificate_sha256\":\"{fingerprint}\",\"slots\":[\"server-state-v1\"]}}]}}"
        )
        .as_bytes(),
    )
    .unwrap();
    let database_path = root.join("witness.sqlite");
    let anchor_key = [0x6d; 32];
    let start_witness = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let tls =
            mtls_server_config_from_pem(&server_cert_path, &server_key_path, &ca_path).unwrap();
        let database = AnchorDatabase::open(&database_path, Zeroizing::new(anchor_key)).unwrap();
        let policy = authorization.clone();
        let (shutdown, receiver) = mpsc::channel();
        let thread = thread::spawn(move || {
            serve_mtls_with_shutdown(listener, database, tls, policy, receiver)
        });
        (address, shutdown, thread)
    };
    let run_worker = |name: &str,
                      state_dir: &std::path::Path,
                      address: std::net::SocketAddr,
                      requests: &[(u64, [u8; PAYLOAD_BYTES])]| {
        let output_dir = root.join(name);
        fs::create_dir(&output_dir).unwrap();
        let stderr_path = output_dir.join("worker-stderr.log");
        let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
            .args(["executor-worker", output_dir.to_str().unwrap()])
            .env_remove("OBLIVION_ANCHOR_SOCKET")
            .env_remove("OBLIVION_ANCHOR_STATE_DIR")
            .env_remove("OBLIVION_ORAM_STORE")
            .env_remove("OBLIVION_SHARED_SNAPSHOT_DIR")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM")
            .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM")
            .env_remove("OBLIVION_REGISTRY_MANIFEST")
            .env_remove("OBLIVION_REGISTRY_PUBLIC_KEY")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_SOCKET")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_ADDRESS")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_SERVER_NAME")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_SLOT")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_CA_PEM")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_CERT_PEM")
            .env_remove("OBLIVION_REGISTRY_ANCHOR_MTLS_CLIENT_KEY_PEM")
            .env("OBLIVION_ANCHOR_STATE_DIR", state_dir)
            .env("OBLIVION_SHARED_SNAPSHOT_DIR", &shared_snapshot_root)
            .env("OBLIVION_EXECUTION_DEADLINE_MS", "250")
            .env(
                "OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS",
                address.to_string(),
            )
            .env("OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME", "localhost")
            .env("OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT", "server-state-v1")
            .env("OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM", &ca_path)
            .env(
                "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM",
                &client_cert_path,
            )
            .env(
                "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM",
                &client_key_path,
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(fs::File::create(&stderr_path).unwrap()))
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
        let mut ready = [0; 1];
        output.read_exact(&mut ready).unwrap_or_else(|error| {
            panic!(
                "worker did not become ready: {error}; {}",
                fs::read_to_string(&stderr_path).unwrap_or_default()
            )
        });
        assert_eq!(ready, [1]);
        let mut responses = Vec::new();
        for (epoch, payload) in requests {
            input
                .write_all(client.send(*epoch, payload).unwrap().as_bytes())
                .unwrap();
            input.flush().unwrap();
            let mut encoded = [0; ENVELOPE_BYTES];
            output.read_exact(&mut encoded).unwrap();
            responses.push(
                client
                    .receive(&Envelope::from_bytes(&encoded).unwrap())
                    .unwrap(),
            );
        }
        drop(input);
        assert!(
            child.wait().unwrap().success(),
            "{}",
            fs::read_to_string(&stderr_path).unwrap_or_default()
        );
        responses
    };
    let invocation_client = |address| {
        TlsInvocationAnchor::new(
            address,
            "localhost",
            "server-state-v1",
            mtls_client_config_from_pem(&ca_path, &client_cert_path, &client_key_path).unwrap(),
            PAYLOAD_BYTES,
        )
        .unwrap()
    };

    let signing_key = SigningKey::from_bytes(&[0x79; 32]);
    let mut first_payload = [0; PAYLOAD_BYTES];
    first_payload[0] = 1;
    first_payload[1..5].copy_from_slice(&4u32.to_be_bytes());
    first_payload[9..13].copy_from_slice(&0u32.to_le_bytes());
    let first_token = sign_request(&mut first_payload, 0, [0x42; 16], &signing_key);
    let warmup_payload = [0; PAYLOAD_BYTES];

    let first_state_dir = root.join("state-first");
    let (first_address, first_shutdown, first_thread) = start_witness();
    let first_response = run_worker(
        "first-run",
        &first_state_dir,
        first_address,
        &[(0, warmup_payload), (1, first_payload)],
    )[1];
    assert_eq!(first_response[0], 0);
    assert_eq!(
        u32::from_le_bytes(first_response[1..5].try_into().unwrap()),
        1
    );
    let first_receipt = invocation_client(first_address)
        .load(&first_token)
        .unwrap()
        .expect("remote witness should retain the committed receipt");
    assert_eq!(first_receipt.response(), first_response);
    assert_eq!(first_receipt.generation(), 1);
    let snapshot_dir = shared_snapshot_dir.clone();
    let snapshots = || {
        fs::read_dir(&snapshot_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "snapshot")
            })
            .count()
    };
    let snapshot_counter = |address| {
        let mut anchor = invocation_client(address);
        let checkpoint = CheckpointAnchor::load(&mut anchor).unwrap().unwrap();
        let trusted = TrustedCheckpoint::from_secret_bytes(checkpoint.secret_handle()).unwrap();
        let snapshot = snapshot_dir.join(format!("{}.snapshot", checkpoint.snapshot_id()));
        let mut recovered =
            PathOram::restore(snapshot, &trusted, MemoryBackend::default()).unwrap();
        let bytes = recovered.read(0).unwrap();
        u32::from_le_bytes(bytes[..4].try_into().unwrap())
    };
    assert_eq!(snapshots(), 1);
    assert_eq!(snapshot_counter(first_address), 1);
    first_shutdown.send(()).unwrap();
    first_thread.join().unwrap().unwrap();

    let (second_address, second_shutdown, second_thread) = start_witness();
    let replay = run_worker(
        "replay-run",
        &root.join("state-replay"),
        second_address,
        &[(0, warmup_payload), (1, first_payload)],
    )[1];
    assert_eq!(
        replay, first_response,
        "replay must return the stored bytes"
    );
    assert_eq!(snapshots(), 1, "replay must not create another snapshot");
    assert_eq!(snapshot_counter(second_address), 1);
    let mut replay_anchor = invocation_client(second_address);
    let replay_receipt = replay_anchor
        .load(&first_token)
        .unwrap()
        .expect("replay receipt should remain present");
    assert_eq!(replay_receipt.snapshot_id(), first_receipt.snapshot_id());
    assert_eq!(replay_receipt.generation(), first_receipt.generation());
    assert_eq!(
        CheckpointAnchor::load(&mut replay_anchor)
            .unwrap()
            .unwrap()
            .generation(),
        1,
        "replay must not advance the remote checkpoint"
    );
    // TlsInvocationAnchor is a writer-capable adapter, so this inspection
    // client owns the slot lease until it is dropped.
    drop(replay_anchor);

    let mut next_payload = first_payload;
    let next_token = sign_request(&mut next_payload, 0, [0x43; 16], &signing_key);
    let next_response = run_worker(
        "next-run",
        &root.join("state-next"),
        second_address,
        &[(0, warmup_payload), (1, next_payload)],
    )[1];
    assert_eq!(next_response[0], 0);
    assert_eq!(
        u32::from_le_bytes(next_response[1..5].try_into().unwrap()),
        2
    );
    assert_eq!(snapshots(), 2, "shared snapshots remain append-only");
    let mut final_anchor = invocation_client(second_address);
    let next_receipt = final_anchor.load(&next_token).unwrap().unwrap();
    assert_eq!(next_receipt.generation(), 2);
    assert_ne!(next_receipt.snapshot_id(), first_receipt.snapshot_id());
    assert_eq!(
        CheckpointAnchor::load(&mut final_anchor)
            .unwrap()
            .unwrap()
            .generation(),
        2
    );
    drop(final_anchor);
    let old_replay = run_worker(
        "old-replay-run",
        &root.join("state-old-replay"),
        second_address,
        &[(0, warmup_payload), (1, first_payload)],
    )[1];
    assert_eq!(old_replay, first_response);
    assert_eq!(snapshots(), 2, "an old replay must not create a snapshot");
    assert_eq!(snapshot_counter(second_address), 2);
    let mut after_old_replay = invocation_client(second_address);
    assert_eq!(
        CheckpointAnchor::load(&mut after_old_replay)
            .unwrap()
            .unwrap()
            .generation(),
        2,
        "an old replay must not roll back the current checkpoint"
    );
    drop(after_old_replay);

    #[cfg(feature = "test-failpoints")]
    {
        use std::os::unix::net::UnixListener;
        use std::os::unix::process::ExitStatusExt;
        use std::time::Instant;

        let mut interrupted_payload = first_payload;
        let interrupted_token = sign_request(&mut interrupted_payload, 0, [0x44; 16], &signing_key);
        let barrier_path = root.join("p.sock");
        let listener = UnixListener::bind(&barrier_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let output_dir = root.join("remote-interrupted");
        fs::create_dir(&output_dir).unwrap();
        let stderr_path = output_dir.join("worker-stderr.log");
        let mut interrupted_worker = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
            .args(["executor-worker", output_dir.to_str().unwrap()])
            .env_remove("OBLIVION_ANCHOR_SOCKET")
            .env_remove("OBLIVION_SHARED_SNAPSHOT_DIR")
            .env_remove("OBLIVION_ORAM_STORE")
            .env("OBLIVION_ANCHOR_STATE_DIR", root.join("state-interrupted"))
            .env("OBLIVION_SHARED_SNAPSHOT_DIR", &shared_snapshot_root)
            .env("OBLIVION_EXECUTION_DEADLINE_MS", "250")
            .env(
                "OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS",
                second_address.to_string(),
            )
            .env("OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME", "localhost")
            .env("OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT", "server-state-v1")
            .env("OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM", &ca_path)
            .env(
                "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM",
                &client_cert_path,
            )
            .env(
                "OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM",
                &client_key_path,
            )
            .env("OBLIVION_TEST_PAUSE_AFTER_SNAPSHOT_PUBLISH", &barrier_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(fs::File::create(&stderr_path).unwrap()))
            .spawn()
            .unwrap();
        let mut interrupted_input = interrupted_worker.stdin.take().unwrap();
        let mut interrupted_output = interrupted_worker.stdout.take().unwrap();
        let mut interrupted_client =
            Endpoint::provision_over_pipe(0, &mut interrupted_input).unwrap();
        let mut ready = [0; 1];
        interrupted_output.read_exact(&mut ready).unwrap();
        assert_eq!(ready, [1]);
        interrupted_input
            .write_all(
                interrupted_client
                    .send(0, &warmup_payload)
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        interrupted_input.flush().unwrap();
        let mut warmup_response = [0; ENVELOPE_BYTES];
        interrupted_output.read_exact(&mut warmup_response).unwrap();
        interrupted_client
            .receive(&Envelope::from_bytes(&warmup_response).unwrap())
            .unwrap();
        interrupted_input
            .write_all(
                interrupted_client
                    .send(1, &interrupted_payload)
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        interrupted_input.flush().unwrap();

        let barrier_started = Instant::now();
        let (mut barrier, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        barrier_started.elapsed() < std::time::Duration::from_secs(10),
                        "remote worker did not reach its post-publish barrier: {}",
                        fs::read_to_string(&stderr_path).unwrap_or_default()
                    );
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("remote post-publish barrier accept failed: {error}"),
            }
        };
        barrier
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut event = [0; 5];
        barrier.read_exact(&mut event).unwrap();
        assert_eq!(&event, b"OBPP\x01");
        assert_eq!(snapshots(), 3, "published generation-3 object is present");
        drop(barrier);
        interrupted_worker.kill().unwrap();
        let interrupted_status = interrupted_worker.wait().unwrap();
        assert_eq!(interrupted_status.signal(), Some(9));
        drop(interrupted_input);

        let immediate_takeover = TlsInvocationAnchor::new(
            second_address,
            "localhost",
            "server-state-v1",
            mtls_client_config_from_pem(&ca_path, &client_cert_path, &client_key_path).unwrap(),
            PAYLOAD_BYTES,
        );
        assert!(matches!(
            immediate_takeover,
            Err(oblivion_anchor::Error::WriterLeaseAlreadyActive)
        ));
        let expiry_started = Instant::now();
        let recovery_holder = loop {
            match TlsInvocationAnchor::new(
                second_address,
                "localhost",
                "server-state-v1",
                mtls_client_config_from_pem(&ca_path, &client_cert_path, &client_key_path).unwrap(),
                PAYLOAD_BYTES,
            ) {
                Ok(holder) => break holder,
                Err(oblivion_anchor::Error::WriterLeaseAlreadyActive)
                    if expiry_started.elapsed() < std::time::Duration::from_secs(40) =>
                {
                    thread::sleep(std::time::Duration::from_millis(250));
                }
                Err(error) => panic!("writer lease recovery failed: {error}"),
            }
        };
        assert!(expiry_started.elapsed() >= std::time::Duration::from_secs(25));
        drop(recovery_holder);

        let mut unchanged_anchor = invocation_client(second_address);
        assert_eq!(
            CheckpointAnchor::load(&mut unchanged_anchor)
                .unwrap()
                .unwrap()
                .generation(),
            2
        );
        assert_eq!(
            unchanged_anchor
                .load(&first_token)
                .unwrap()
                .unwrap()
                .response(),
            first_response
        );
        assert_eq!(
            unchanged_anchor
                .load(&next_token)
                .unwrap()
                .unwrap()
                .response(),
            next_response
        );
        assert!(unchanged_anchor.load(&interrupted_token).unwrap().is_none());
        drop(unchanged_anchor);
        assert_eq!(snapshot_counter(second_address), 2);

        let retry_response = run_worker(
            "remote-retry-after-publish",
            &root.join("state-retry-after-publish"),
            second_address,
            &[(0, warmup_payload), (1, interrupted_payload)],
        )[1];
        assert_eq!(retry_response[0], 0);
        assert_eq!(
            u32::from_le_bytes(retry_response[1..5].try_into().unwrap()),
            3
        );
        assert_eq!(snapshots(), 4, "shared objects are append-only");
        let interrupted_receipt = invocation_client(second_address)
            .load(&interrupted_token)
            .unwrap()
            .unwrap();
        assert_eq!(interrupted_receipt.response(), retry_response);
        assert_eq!(interrupted_receipt.generation(), 3);
        assert_eq!(snapshot_counter(second_address), 3);

        let replay_response = run_worker(
            "remote-replay-after-publish",
            &root.join("state-replay-after-publish"),
            second_address,
            &[(0, warmup_payload), (1, interrupted_payload)],
        )[1];
        assert_eq!(replay_response, retry_response);
        assert_eq!(snapshots(), 4, "replay creates no additional object");
        assert_eq!(snapshot_counter(second_address), 3);
    }

    second_shutdown.send(()).unwrap();
    second_thread.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn shared_snapshot_root_is_rejected_without_remote_anchor_configuration() {
    use oblivion_batcher::Endpoint;
    use std::{io::Read, process::Stdio};

    let root = test_temp_root("oblivion-shared-config");
    fs::create_dir(&root).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["executor-worker", root.join("output").to_str().unwrap()])
        .env_remove("OBLIVION_ANCHOR_SOCKET")
        .env_remove("OBLIVION_ANCHOR_STATE_DIR")
        .env_remove("OBLIVION_ORAM_STORE")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM")
        .env_remove("OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM")
        .env("OBLIVION_SHARED_SNAPSHOT_DIR", &root)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let _client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    drop(input);
    let status = child.wait().unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();

    assert!(!status.success());
    assert!(
        stderr.contains("OBLIVION_SHARED_SNAPSHOT_DIR requires remote mTLS"),
        "unexpected worker error: {stderr}"
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn multiple_clients_execute_mixed_functions_with_isolated_state_and_fixed_traces() {
    let path =
        std::env::temp_dir().join(format!("oblivion-mixed-{}", rand::rngs::OsRng.next_u64()));
    let output = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["demo", path.to_str().unwrap(), "50", "3", "mixed"])
        .env("OBLIVION_EXECUTION_DEADLINE_MS", "250")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        fixture_diagnostics(&path)
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join("client-summary.json")).unwrap()).unwrap();
    assert_eq!(summary["participants"], 3);
    assert_eq!(summary["real_invocations"], 12);
    assert_eq!(summary["dummy_invocations"], 12);
    assert_eq!(summary["functions_verified"], 5);
    assert_eq!(
        summary["client_state_counters"],
        serde_json::json!([0, 1, 1])
    );
    let rows = fs::read_to_string(path.join("storage-observer.jsonl")).unwrap();
    assert_eq!(rows.lines().count(), 24 * 16 * 8);
    let rows = fs::read_to_string(path.join("envelope-observer.jsonl")).unwrap();
    for row in rows.lines() {
        let row: serde_json::Value = serde_json::from_str(row).unwrap();
        assert_eq!(row["batch_count"], 3);
        assert_eq!(row["request_bytes"], ENVELOPE_BYTES);
        assert_eq!(row["response_bytes"], ENVELOPE_BYTES);
    }
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn sse_metadata_discovery_precedes_real_mixed_invocation() {
    let path = std::env::temp_dir().join(format!(
        "oblivion-sse-demo-{}",
        rand::rngs::OsRng.next_u64()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["demo-sse", path.to_str().unwrap(), "100", "2", "mixed"])
        .env("OBLIVION_EXECUTION_DEADLINE_MS", "250")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        fixture_diagnostics(&path)
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join("client-summary.json")).unwrap()).unwrap();
    assert_eq!(summary["sse_metadata_discovery"], true);
    assert_eq!(summary["sse_searches_verified"], 16);
    assert_eq!(
        fs::read_to_string(path.join("metadata-discovery-observer.jsonl"))
            .unwrap()
            .lines()
            .count(),
        26
    );
    assert_eq!(summary["functions_verified"], 5);
    assert_eq!(summary["registry_version"], 1);
    assert_eq!(summary["registry_record_bytes"], 160);
    assert_eq!(
        summary["registry_deployment_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    let private_rows: Vec<serde_json::Value> =
        fs::read_to_string(path.join("executor-private.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
    assert_eq!(private_rows.len(), 16);
    assert!(private_rows.iter().all(|row| {
        row["registry_authenticated"] == true
            && row["registry_record_bytes"] == 160
            && row["pir_ns"].as_u64().is_some()
            && row["registry_pin_check_ns"].as_u64().is_some()
    }));
    assert_eq!(
        fs::read_to_string(path.join("storage-observer.jsonl"))
            .unwrap()
            .lines()
            .count(),
        16 * 16 * 8
    );
    fs::remove_dir_all(path).unwrap();
}

fn bounded_exit(
    child: &mut std::process::Child,
    limit: std::time::Duration,
) -> std::process::ExitStatus {
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if start.elapsed() >= limit {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("worker exceeded lifecycle bound");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn executor_bootstrap_and_partial_frames_have_bounded_lifetimes() {
    use oblivion_batcher::Endpoint;
    use std::{
        io::{Read, Write},
        process::Stdio,
        time::Duration,
    };
    for partial_frame in [false, true] {
        let path =
            std::env::temp_dir().join(format!("oblivion-dropped-{}", rand::rngs::OsRng.next_u64()));
        fs::create_dir(&path).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
            .args(["executor-worker", path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        if partial_frame {
            let _client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
            child
                .stdout
                .take()
                .unwrap()
                .read_exact(&mut [0; 1])
                .unwrap();
            input.write_all(&[0; 12]).unwrap();
            input.flush().unwrap();
        }
        assert!(!bounded_exit(&mut child, Duration::from_secs(4)).success());
        drop(input);
        fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn duplicate_and_skipped_epochs_fail_closed_without_second_execution() {
    use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, PAYLOAD_BYTES};
    use std::{
        io::{Read, Write},
        process::Stdio,
        time::Duration,
    };
    for duplicate in [true, false] {
        let path = std::env::temp_dir().join(format!(
            "oblivion-sequence-{}",
            rand::rngs::OsRng.next_u64()
        ));
        fs::create_dir(&path).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
            .args(["executor-worker", path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
        output.read_exact(&mut [0; 1]).unwrap();
        let mut payload = [0; PAYLOAD_BYTES];
        payload[0] = 1;
        payload[1..5].copy_from_slice(&4u32.to_be_bytes());
        sign_fixture(&mut payload, 0);
        let initial = client.send(0, &payload).unwrap();
        input.write_all(initial.as_bytes()).unwrap();
        input.flush().unwrap();
        output.read_exact(&mut [0; ENVELOPE_BYTES]).unwrap();
        let next = if duplicate {
            initial
        } else {
            sign_fixture(&mut payload, 2);
            client.send(2, &payload).unwrap()
        };
        input.write_all(next.as_bytes()).unwrap();
        input.flush().unwrap();
        assert!(!bounded_exit(&mut child, Duration::from_secs(3)).success());
        assert_eq!(
            fs::read_to_string(path.join("storage-observer.jsonl"))
                .unwrap()
                .lines()
                .count(),
            16 * 8
        );
        fs::remove_dir_all(path).unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn lost_pir_server_returns_authenticated_zero_error_without_user_state() {
    use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Envelope, PAYLOAD_BYTES};
    use std::{
        io::{Read, Write},
        process::Stdio,
        time::Duration,
    };
    let path = std::env::temp_dir().join(format!("oblivion-loss-{}", rand::rngs::OsRng.next_u64()));
    fs::create_dir(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["executor-worker", path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    output.read_exact(&mut [0; 1]).unwrap();
    let children = fs::read_to_string(format!("/proc/{0}/task/{0}/children", child.id())).unwrap();
    let children: Vec<_> = children.split_whitespace().collect();
    assert_eq!(children.len(), 2);
    assert!(
        Command::new("kill")
            .args(["-KILL", children[0]])
            .status()
            .unwrap()
            .success()
    );
    std::thread::sleep(Duration::from_millis(50));
    let mut payload = [0; PAYLOAD_BYTES];
    payload[0] = 1;
    payload[1..5].copy_from_slice(&4u32.to_be_bytes());
    sign_fixture(&mut payload, 0);
    input
        .write_all(client.send(0, &payload).unwrap().as_bytes())
        .unwrap();
    input.flush().unwrap();
    let mut bytes = [0; ENVELOPE_BYTES];
    output.read_exact(&mut bytes).unwrap();
    let result = client
        .receive(&Envelope::from_bytes(&bytes).unwrap())
        .unwrap();
    // Ensure cleanup even when the assertion catches a disclosed dummy result.
    drop(input);
    assert!(bounded_exit(&mut child, Duration::from_secs(3)).success());
    assert_eq!(result[0], 1, "{}", fixture_diagnostics(&path));
    assert!(
        result[1..].iter().all(|&b| b == 0),
        "PIR failure must not disclose dummy output"
    );
    assert_eq!(
        fs::read_to_string(path.join("storage-observer.jsonl"))
            .unwrap()
            .lines()
            .count(),
        16 * 8
    );
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn abandoned_response_pipe_cannot_hold_executor_forever() {
    use oblivion_batcher::{Endpoint, PAYLOAD_BYTES};
    use std::{
        io::{Read, Write},
        process::Stdio,
        time::Duration,
    };
    let path = std::env::temp_dir().join(format!(
        "oblivion-backpressure-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["executor-worker", path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    output.read_exact(&mut [0; 1]).unwrap();
    #[cfg(target_os = "linux")]
    rustix::pipe::fcntl_setpipe_size(&output, 4096).unwrap();
    // Holding stdout open without consuming responses eventually fills its pipe.
    std::thread::spawn(move || {
        for epoch in 0..512 {
            let frame = client.send(epoch, &[0; PAYLOAD_BYTES]).unwrap();
            if input.write_all(frame.as_bytes()).is_err() {
                return;
            }
        }
    });
    assert!(!bounded_exit(&mut child, Duration::from_secs(12)).success());
    drop(output);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn orphaned_pir_worker_exits_after_idle_bound() {
    use oblivion_pir::secure::{Endpoint, Geometry};
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
        time::Duration,
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["secure-pir-worker", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"OBLPIR01").unwrap();
    input.write_all(&5u32.to_be_bytes()).unwrap();
    input.write_all(&128u32.to_be_bytes()).unwrap();
    for id in 0..5u8 {
        input.write_all(&[id; 128]).unwrap();
    }
    let _endpoint =
        Endpoint::provision_over_pipe(0, Geometry::new(5, 128).unwrap(), &mut input).unwrap();
    drop(input);
    let mut address = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    assert!(address.starts_with("127.0.0.1:"));
    assert!(bounded_exit(&mut child, Duration::from_secs(7)).success());
}

#[test]
fn late_frame_after_idle_timeout_cannot_resume_session() {
    use oblivion_batcher::{Endpoint, PAYLOAD_BYTES};
    use std::{
        io::{Read, Write},
        process::Stdio,
        time::Duration,
    };
    let path = std::env::temp_dir().join(format!("oblivion-late-{}", rand::rngs::OsRng.next_u64()));
    fs::create_dir(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["executor-worker", path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    output.read_exact(&mut [0; 1]).unwrap();
    assert!(!bounded_exit(&mut child, Duration::from_secs(4)).success());
    assert!(
        input
            .write_all(client.send(0, &[0; PAYLOAD_BYTES]).unwrap().as_bytes())
            .is_err()
    );
    assert!(
        fs::read_to_string(path.join("storage-observer.jsonl"))
            .unwrap()
            .is_empty()
    );
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn tampered_authenticated_frame_runs_cover_and_next_real_state_is_untouched() {
    use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Envelope, PAYLOAD_BYTES};
    use std::{
        io::{Read, Write},
        process::Stdio,
        time::Duration,
    };
    let path =
        std::env::temp_dir().join(format!("oblivion-tamper-{}", rand::rngs::OsRng.next_u64()));
    fs::create_dir(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["executor-worker", path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut client = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    output.read_exact(&mut [0; 1]).unwrap();
    for epoch in 0..2 {
        let mut payload = [0; PAYLOAD_BYTES];
        payload[0] = 1;
        payload[1..5].copy_from_slice(&4u32.to_be_bytes());
        sign_fixture(&mut payload, epoch);
        let mut bytes = client.send(epoch, &payload).unwrap().as_bytes().to_vec();
        if epoch == 0 {
            bytes[ENVELOPE_BYTES - 1] ^= 1;
        }
        input.write_all(&bytes).unwrap();
        input.flush().unwrap();
        let mut response = [0; ENVELOPE_BYTES];
        output.read_exact(&mut response).unwrap();
        let result = client
            .receive(&Envelope::from_bytes(&response).unwrap())
            .unwrap();
        if epoch == 0 {
            assert_eq!(result[0], 1, "{}", fixture_diagnostics(&path));
            assert!(result[1..].iter().all(|&b| b == 0));
        } else {
            assert_eq!(result[0], 0, "{}", fixture_diagnostics(&path));
            assert_eq!(u32::from_le_bytes(result[1..5].try_into().unwrap()), 1);
        }
    }
    drop(input);
    assert!(bounded_exit(&mut child, Duration::from_secs(3)).success());
    assert_eq!(
        fs::read_to_string(path.join("storage-observer.jsonl"))
            .unwrap()
            .lines()
            .count(),
        2 * 16 * 8
    );
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn eof_midway_through_multi_client_epoch_is_rejected() {
    use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, PAYLOAD_BYTES};
    use std::{
        io::{Read, Write},
        process::Stdio,
        time::Duration,
    };
    let path = std::env::temp_dir().join(format!(
        "oblivion-incomplete-{}",
        rand::rngs::OsRng.next_u64()
    ));
    fs::create_dir(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["executor-worker", path.to_str().unwrap(), "2"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut first = Endpoint::provision_over_pipe(0, &mut input).unwrap();
    let _second = Endpoint::provision_over_pipe(1, &mut input).unwrap();
    output.read_exact(&mut [0; 1]).unwrap();
    input
        .write_all(first.send(0, &[0; PAYLOAD_BYTES]).unwrap().as_bytes())
        .unwrap();
    input.flush().unwrap();
    output.read_exact(&mut [0; ENVELOPE_BYTES]).unwrap();
    drop(input);
    assert!(!bounded_exit(&mut child, Duration::from_secs(3)).success());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn open_loop_arrivals_continue_while_executor_is_busy_and_queue_is_bounded() {
    let path = std::env::temp_dir().join(format!(
        "oblivion-openloop-{}",
        rand::rngs::OsRng.next_u64()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["open-loop", path.to_str().unwrap(), "2", "12", "1"])
        .env_remove("OBLIVION_ORAM_STORE")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        fixture_diagnostics(&path)
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join("open-loop-summary.json")).unwrap()).unwrap();
    assert_eq!(summary["offered"], 12);
    assert!(summary["dropped"].as_u64().unwrap() > 0);
    assert_eq!(
        summary["admitted"].as_u64().unwrap() + summary["dropped"].as_u64().unwrap(),
        12
    );
    assert_eq!(summary["errors"], 0);
    assert!(summary["max_queue_wait_ns"].as_u64().unwrap() > 0);
    let offers: Vec<serde_json::Value> = fs::read_to_string(path.join("offered-arrivals.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let completions: Vec<serde_json::Value> =
        fs::read_to_string(path.join("open-loop-latencies.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
    assert_eq!(offers.len(), 12);
    assert_eq!(
        completions.len() as u64,
        summary["admitted"].as_u64().unwrap()
    );
    assert!(
        offers.last().unwrap()["offered_ns"].as_u64().unwrap()
            < completions[0]["completed_ns"].as_u64().unwrap(),
        "arrivals must not wait for first execution"
    );
    assert_eq!(
        fs::read_to_string(path.join("storage-observer.jsonl"))
            .unwrap()
            .lines()
            .count(),
        completions.len() * 16 * 8
    );
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn open_loop_underload_completes_every_offered_stateful_request() {
    let path = std::env::temp_dir().join(format!(
        "oblivion-openloop-low-{}",
        rand::rngs::OsRng.next_u64()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_oblivion-server"))
        .args(["open-loop", path.to_str().unwrap(), "150", "4", "2"])
        .env_remove("OBLIVION_ORAM_STORE")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        fixture_diagnostics(&path)
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join("open-loop-summary.json")).unwrap()).unwrap();
    assert_eq!(summary["offered"], 4);
    assert_eq!(summary["admitted"], 4);
    assert_eq!(summary["successes"], 4);
    assert_eq!(summary["dropped"], 0);
    assert_eq!(summary["errors"], 0);
    #[cfg(target_os = "linux")]
    {
        assert!(summary["cpu_seconds_observed"].is_number());
        assert!(summary["peak_sampled_aggregate_rss_kib"].as_u64().unwrap() > 0);
    }
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn open_loop_metadata_records_oram_store_only_when_selected() {
    let fresh_path = || {
        std::env::temp_dir().join(format!(
            "oblivion-openloop-store-{}",
            rand::rngs::OsRng.next_u64()
        ))
    };
    let run = |store: Option<&str>, deadline_ms: Option<&str>, path: &std::path::Path| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oblivion-server"));
        command
            .args(["open-loop", path.to_str().unwrap(), "150", "2", "2"])
            .env_remove("OBLIVION_ORAM_STORE")
            .env_remove("OBLIVION_EXECUTION_DEADLINE_MS");
        if let Some(store) = store {
            command.env("OBLIVION_ORAM_STORE", store);
        }
        if let Some(deadline_ms) = deadline_ms {
            command.env("OBLIVION_EXECUTION_DEADLINE_MS", deadline_ms);
        }
        command.output().unwrap()
    };
    let configuration = |path: &std::path::Path| -> serde_json::Value {
        let metadata: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("metadata.json")).unwrap()).unwrap();
        metadata["configuration"].clone()
    };

    let recursive = fresh_path();
    let output = run(Some("recursive"), Some("250"), &recursive);
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        fixture_diagnostics(&recursive)
    );
    assert_eq!(configuration(&recursive)["oram_store"], "recursive");
    assert_eq!(configuration(&recursive)["class_ms"], 250);
    assert!(configuration(&recursive).get("epochs").is_none());
    assert!(configuration(&recursive).get("epoch_ms").is_none());
    fs::remove_dir_all(recursive).unwrap();

    let unset = fresh_path();
    let output = run(None, None, &unset);
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        fixture_diagnostics(&unset)
    );
    assert!(configuration(&unset).get("oram_store").is_none());
    assert_eq!(configuration(&unset)["class_ms"], 100);
    assert!(configuration(&unset).get("epochs").is_none());
    assert!(configuration(&unset).get("epoch_ms").is_none());
    fs::remove_dir_all(unset).unwrap();

    let invalid = fresh_path();
    let output = run(Some("bogus"), None, &invalid);
    assert!(!output.status.success());
    assert!(!invalid.exists(), "invalid store must create no output");
}
