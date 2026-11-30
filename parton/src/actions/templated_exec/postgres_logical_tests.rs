use std::cell::RefCell;
use std::io::{Read, Write};
use std::path::Path;

use super::super::object_transfer::{hex_lower, HttpObjectTransfer, ObjectTransfer};
use super::super::runner::{CommandOutput, DockerCliRunner};
use super::super::{run_templated_exec_with, run_templated_exec_with_transfer};
use crate::actions::types::{
    ContainerActionKind, ContainerActionRequest, PresignedObjectUrl, SecretEnvVar, TemplatedExecId,
    TemplatedExecParams, TemplatedExecSpec,
};

const URL: &str = "https://backups.example/stack-1/pg.dump?X-Amz-Signature=deadbeefsig";
const DUMP_BYTES: &[u8] = b"PGDMP\x00\x01\xffbinary-dump-body";

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex_lower(&sha2::Sha256::digest(bytes))
}

fn ok(stdout: &str) -> CommandOutput {
    CommandOutput {
        status_success: true,
        stdout: stdout.into(),
        stderr: String::new(),
    }
}

fn failed(stderr: &str) -> CommandOutput {
    CommandOutput {
        status_success: false,
        stdout: String::new(),
        stderr: stderr.into(),
    }
}

/// Scripted docker runner: `run` pops `outputs`, `run_stdout_to` streams `dump_stdout`,
/// `run_stdin_from` captures stdin into `stdin_seen`.
struct FakeRunner {
    outputs: RefCell<Vec<CommandOutput>>,
    dump_stdout: Vec<u8>,
    dump_status: bool,
    restore_status: bool,
    seen: RefCell<Vec<Vec<String>>>,
    stdin_seen: RefCell<Vec<u8>>,
}

impl FakeRunner {
    fn new(outputs: Vec<CommandOutput>) -> Self {
        Self {
            outputs: RefCell::new(outputs),
            dump_stdout: DUMP_BYTES.to_vec(),
            dump_status: true,
            restore_status: true,
            seen: RefCell::new(vec![]),
            stdin_seen: RefCell::new(vec![]),
        }
    }
}

impl DockerCliRunner for FakeRunner {
    fn run(&self, args: &[String]) -> anyhow::Result<CommandOutput> {
        self.seen.borrow_mut().push(args.to_vec());
        let mut outs = self.outputs.borrow_mut();
        if outs.is_empty() {
            anyhow::bail!("no scripted outputs left");
        }
        Ok(outs.remove(0))
    }

    fn run_stdout_to(&self, args: &[String], out: &mut dyn Write) -> anyhow::Result<CommandOutput> {
        self.seen.borrow_mut().push(args.to_vec());
        out.write_all(&self.dump_stdout)?;
        Ok(if self.dump_status {
            ok("")
        } else {
            failed("pg_dump: error")
        })
    }

    fn run_stdin_from(
        &self,
        args: &[String],
        input: &mut (dyn Read + Send),
    ) -> anyhow::Result<CommandOutput> {
        self.seen.borrow_mut().push(args.to_vec());
        input.read_to_end(&mut self.stdin_seen.borrow_mut())?;
        Ok(if self.restore_status {
            ok("")
        } else {
            failed("pg_restore: error: secret row data")
        })
    }
}

/// Fake presigned-URL store: records uploads, serves `get_body` with `status`.
struct FakeTransfer {
    status: u16,
    get_body: Vec<u8>,
    put_seen: RefCell<Option<(String, Vec<u8>, u64)>>,
}

impl FakeTransfer {
    fn new(status: u16) -> Self {
        Self {
            status,
            get_body: DUMP_BYTES.to_vec(),
            put_seen: RefCell::new(None),
        }
    }
}

impl ObjectTransfer for FakeTransfer {
    fn put_file(&self, url: &PresignedObjectUrl, path: &Path, len: u64) -> anyhow::Result<u16> {
        let body = std::fs::read(path)?;
        *self.put_seen.borrow_mut() = Some((url.as_str().to_string(), body, len));
        Ok(self.status)
    }

    fn get_to(&self, _url: &PresignedObjectUrl, out: &mut dyn Write) -> anyhow::Result<u16> {
        if (200..300).contains(&self.status) {
            out.write_all(&self.get_body)?;
        }
        Ok(self.status)
    }
}

fn request(template: TemplatedExecId, params: TemplatedExecParams) -> ContainerActionRequest {
    ContainerActionRequest {
        node_id: "n1".into(),
        container_ref: "pg-1".into(),
        action: ContainerActionKind::TemplatedExec,
        tail_lines: None,
        image_ref: None,
        env_vars: vec![],
        secret_env_vars: vec![],
        port_mappings: vec![],
        entrypoint: None,
        command: vec![],
        restart_policy: None,
        volume_mounts: vec![],
        resource_limits: None,
        health_check: None,
        labels: std::collections::HashMap::default(),
        extra_hosts: vec![],
        network: None,
        diagnostic: None,
        wireguard_peer: None,
        grow_fs: None,
        templated_exec: Some(TemplatedExecSpec { template, params }),
        expected_container_id: None,
    }
}

fn dump_params() -> TemplatedExecParams {
    TemplatedExecParams {
        object_url: URL.into(),
        ..Default::default()
    }
}

fn restore_params(expected: &str) -> TemplatedExecParams {
    TemplatedExecParams {
        object_url: URL.into(),
        expected_sha256: expected.into(),
        ..Default::default()
    }
}

fn assert_no_url(resp: &crate::ContainerActionResponse) {
    assert!(!resp.message.contains("X-Amz"), "message: {}", resp.message);
    assert!(
        !resp.payload.to_string().contains("X-Amz"),
        "payload: {}",
        resp.payload
    );
}

// ── validation ──────────────────────────────────────────────────────────────

#[test]
fn object_url_required_and_checked() {
    for template in [
        TemplatedExecId::PgLogicalDump,
        TemplatedExecId::PgLogicalRestore,
    ] {
        let err = TemplatedExecParams {
            expected_sha256: "a".repeat(64),
            ..Default::default()
        }
        .validate_for(template)
        .expect_err("empty url");
        assert_eq!(err.to_string(), "object_url_empty");

        for bad in [
            "ftp://backups.example/x",
            "not a url",
            "https://user:pw@backups.example/x",
            "file:///etc/passwd",
        ] {
            let err = TemplatedExecParams {
                object_url: bad.into(),
                expected_sha256: "a".repeat(64),
                ..Default::default()
            }
            .validate_for(template)
            .expect_err(bad);
            assert_eq!(err.to_string(), "object_url_invalid", "{bad}");
            assert!(!err.to_string().contains("pw"));
        }
    }
}

#[test]
fn object_url_ignored_by_other_templates() {
    let v = TemplatedExecParams {
        object_url: "ftp://ignored".into(),
        ..Default::default()
    }
    .validate_for(TemplatedExecId::PgPromote)
    .expect("promote ignores object_url");
    assert!(v.object_url.is_empty());
}

#[test]
fn logical_templates_default_user_and_reject_bad_user() {
    let v = dump_params()
        .validate_for(TemplatedExecId::PgLogicalDump)
        .expect("valid");
    assert_eq!(v.user, "nucleus");
    assert_eq!(v.object_url.as_str(), URL);
    assert_eq!(v.expected_sha256, "");

    let err = TemplatedExecParams {
        user: "bad;user".into(),
        ..dump_params()
    }
    .validate_for(TemplatedExecId::PgLogicalDump)
    .expect_err("bad user");
    assert_eq!(err.to_string(), "user_invalid");
}

#[test]
fn restore_expected_sha256_checked_and_lowercased() {
    let upper = "AB".repeat(32);
    let v = restore_params(&upper)
        .validate_for(TemplatedExecId::PgLogicalRestore)
        .expect("valid");
    assert_eq!(v.expected_sha256, "ab".repeat(32));

    for bad in [
        String::new(),
        "ab".repeat(31),
        "zz".repeat(32),
        "a".repeat(65),
    ] {
        let err = restore_params(&bad)
            .validate_for(TemplatedExecId::PgLogicalRestore)
            .expect_err("bad sha");
        assert_eq!(err.to_string(), "expected_sha256_invalid", "{bad}");
    }
}

#[test]
fn logical_templates_reject_secret_env() {
    let mut req = request(TemplatedExecId::PgLogicalDump, dump_params());
    req.secret_env_vars = vec![SecretEnvVar {
        name: crate::ROTATE_NEW_PASSWORD_ENV.into(),
        value: "x".into(),
    }];
    let runner = FakeRunner::new(vec![]);
    let transfer = FakeTransfer::new(200);
    assert!(run_templated_exec_with_transfer(&req, &runner, &transfer).is_err());
    assert!(runner.seen.borrow().is_empty());
}

#[test]
fn wire_round_trip_and_redacted_debug() {
    let spec = TemplatedExecSpec {
        template: TemplatedExecId::PgLogicalRestore,
        params: restore_params(&"a".repeat(64)),
    };
    let json = serde_json::to_value(&spec).expect("serialize");
    assert_eq!(json["template"], "pg_logical_restore");
    assert_eq!(json["params"]["object_url"], URL);
    assert_eq!(json["params"]["expected_sha256"], "a".repeat(64));
    let back: TemplatedExecSpec = serde_json::from_value(json).expect("deserialize");
    assert_eq!(back, spec);
    assert_eq!(
        serde_json::from_value::<TemplatedExecId>(serde_json::json!("pg_logical_dump"))
            .expect("dump id"),
        TemplatedExecId::PgLogicalDump
    );

    let debug = format!("{:?}", request(spec.template, spec.params.clone()));
    assert!(!debug.contains("X-Amz"), "{debug}");
    assert!(debug.contains("<redacted>"));
    let validated = spec.params.validate_for(spec.template).expect("valid");
    assert!(!format!("{validated:?}").contains("X-Amz"));
}

// ── dump ────────────────────────────────────────────────────────────────────

#[test]
fn dump_streams_pg_dump_to_presigned_put() {
    let runner = FakeRunner::new(vec![ok("16.4 (Debian 16.4-1.pgdg120+2)")]);
    let transfer = FakeTransfer::new(200);
    let resp = run_templated_exec_with_transfer(
        &request(TemplatedExecId::PgLogicalDump, dump_params()),
        &runner,
        &transfer,
    )
    .expect("dump");
    assert!(resp.success, "{}", resp.message);
    assert_eq!(resp.message, "pg_logical_dump ok");
    assert_eq!(resp.payload["template"], "pg_logical_dump");
    assert_eq!(resp.payload["size_bytes"], DUMP_BYTES.len() as u64);
    assert_eq!(resp.payload["sha256"], sha256_hex(DUMP_BYTES));
    assert_eq!(
        resp.payload["server_version"],
        "16.4 (Debian 16.4-1.pgdg120+2)"
    );
    assert_no_url(&resp);

    let seen = runner.seen.borrow();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].contains(&"SHOW server_version".to_string()));
    assert_eq!(
        seen[1],
        ["exec", "pg-1", "pg_dump", "-Fc", "-U", "nucleus", "-d", "nucleus"]
    );

    let (url, body, len) = transfer.put_seen.borrow().clone().expect("uploaded");
    assert_eq!(url, URL);
    assert_eq!(body, DUMP_BYTES);
    assert_eq!(len, DUMP_BYTES.len() as u64);
}

#[test]
fn dump_failure_skips_upload() {
    let mut runner = FakeRunner::new(vec![ok("16.4")]);
    runner.dump_status = false;
    let transfer = FakeTransfer::new(200);
    let resp = run_templated_exec_with_transfer(
        &request(TemplatedExecId::PgLogicalDump, dump_params()),
        &runner,
        &transfer,
    )
    .expect("dump");
    assert!(!resp.success);
    assert_eq!(resp.message, "pg_logical_dump failed");
    assert!(transfer.put_seen.borrow().is_none());
}

#[test]
fn server_version_failure_skips_dump() {
    let runner = FakeRunner::new(vec![failed("psql: connection refused")]);
    let transfer = FakeTransfer::new(200);
    let resp = run_templated_exec_with_transfer(
        &request(TemplatedExecId::PgLogicalDump, dump_params()),
        &runner,
        &transfer,
    )
    .expect("dump");
    assert!(!resp.success);
    assert_eq!(runner.seen.borrow().len(), 1);
    assert!(transfer.put_seen.borrow().is_none());
}

#[test]
fn upload_rejection_fails_without_leaking_url() {
    let runner = FakeRunner::new(vec![ok("16.4")]);
    let transfer = FakeTransfer::new(403);
    let resp = run_templated_exec_with_transfer(
        &request(TemplatedExecId::PgLogicalDump, dump_params()),
        &runner,
        &transfer,
    )
    .expect("dump");
    assert!(!resp.success);
    assert_eq!(resp.message, "pg_logical_dump upload failed");
    assert_eq!(resp.payload["http_status"], 403);
    assert!(resp.payload.get("sha256").is_none());
    assert_no_url(&resp);
}

// ── restore ─────────────────────────────────────────────────────────────────

#[test]
fn restore_checks_sha_then_streams_into_pg_restore() {
    let runner = FakeRunner::new(vec![]);
    let transfer = FakeTransfer::new(200);
    let expected = sha256_hex(DUMP_BYTES);
    let resp = run_templated_exec_with_transfer(
        &request(TemplatedExecId::PgLogicalRestore, restore_params(&expected)),
        &runner,
        &transfer,
    )
    .expect("restore");
    assert!(resp.success, "{}", resp.message);
    assert_eq!(resp.message, "pg_logical_restore ok");
    assert_eq!(resp.payload["sha256"], expected);
    assert_eq!(resp.payload["expected_sha256"], expected);
    assert_eq!(resp.payload["checksum_match"], true);
    assert_eq!(resp.payload["size_bytes"], DUMP_BYTES.len() as u64);
    assert_no_url(&resp);

    let seen = runner.seen.borrow();
    assert_eq!(
        seen[0],
        [
            "exec",
            "-i",
            "pg-1",
            "pg_restore",
            "-U",
            "nucleus",
            "-d",
            "nucleus",
            "--clean",
            "--if-exists",
            "--no-owner",
            "--exit-on-error",
            "--single-transaction",
        ]
    );
    assert_eq!(*runner.stdin_seen.borrow(), DUMP_BYTES);
}

#[test]
fn restore_checksum_mismatch_skips_pg_restore() {
    let runner = FakeRunner::new(vec![]);
    let mut transfer = FakeTransfer::new(200);
    transfer.get_body = b"tampered".to_vec();
    let expected = sha256_hex(DUMP_BYTES);
    let resp = run_templated_exec_with_transfer(
        &request(TemplatedExecId::PgLogicalRestore, restore_params(&expected)),
        &runner,
        &transfer,
    )
    .expect("restore");
    assert!(!resp.success);
    assert_eq!(resp.message, "pg_logical_restore checksum mismatch");
    assert_eq!(resp.payload["sha256"], sha256_hex(b"tampered"));
    assert_eq!(resp.payload["checksum_match"], false);
    assert!(runner.seen.borrow().is_empty());
}

#[test]
fn restore_download_failure_skips_pg_restore() {
    let runner = FakeRunner::new(vec![]);
    let transfer = FakeTransfer::new(404);
    let resp = run_templated_exec_with_transfer(
        &request(
            TemplatedExecId::PgLogicalRestore,
            restore_params(&sha256_hex(DUMP_BYTES)),
        ),
        &runner,
        &transfer,
    )
    .expect("restore");
    assert!(!resp.success);
    assert_eq!(resp.message, "pg_logical_restore download failed");
    assert_eq!(resp.payload["http_status"], 404);
    assert!(runner.seen.borrow().is_empty());
    assert_no_url(&resp);
}

#[test]
fn restore_failure_reported_without_engine_output() {
    let mut runner = FakeRunner::new(vec![]);
    runner.restore_status = false;
    let transfer = FakeTransfer::new(200);
    let resp = run_templated_exec_with_transfer(
        &request(
            TemplatedExecId::PgLogicalRestore,
            restore_params(&sha256_hex(DUMP_BYTES)),
        ),
        &runner,
        &transfer,
    )
    .expect("restore");
    assert!(!resp.success);
    assert_eq!(resp.message, "pg_logical_restore failed");
    assert_eq!(resp.payload["checksum_match"], true);
    assert!(!resp.payload.to_string().contains("secret row data"));
}

#[test]
fn blocked_object_host_fails_without_leaking_url() {
    // The default runner path uses the real HTTP transfer, whose SSRF guard refuses the
    // metadata address before any request goes out.
    let runner = FakeRunner::new(vec![]);
    let err = run_templated_exec_with(
        &request(
            TemplatedExecId::PgLogicalRestore,
            TemplatedExecParams {
                object_url: "http://169.254.169.254/latest?X-Amz-Signature=sig".into(),
                expected_sha256: "a".repeat(64),
                ..Default::default()
            },
        ),
        &runner,
    )
    .expect_err("blocked");
    assert_eq!(err.to_string(), "object_url_blocked");
}

// ── HTTP transfer against a local server ────────────────────────────────────

mod http {
    use std::sync::{Arc, Mutex};

    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::put;
    use axum::Router;

    use super::*;

    #[derive(Clone, Default)]
    struct Store {
        put: Arc<Mutex<Option<(HeaderMap, Vec<u8>)>>>,
    }

    async fn put_object(State(s): State<Store>, headers: HeaderMap, body: Bytes) -> StatusCode {
        *s.put.lock().expect("lock") = Some((headers, body.to_vec()));
        StatusCode::OK
    }

    async fn get_object() -> Vec<u8> {
        DUMP_BYTES.to_vec()
    }

    /// Serve the store on a background runtime; returns the runtime (keep it alive) and base URL.
    fn serve(store: Store) -> (tokio::runtime::Runtime, String) {
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = Router::new()
            .route("/bucket/pg.dump", put(put_object).get(get_object))
            .route(
                "/bucket/missing",
                axum::routing::get(|| async { StatusCode::NOT_FOUND }),
            )
            .with_state(store);
        rt.spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (rt, format!("http://{addr}"))
    }

    #[test]
    #[serial_test::serial]
    fn put_is_plain_with_content_length_only() {
        let store = Store::default();
        let (_rt, base) = serve(store.clone());
        let (scratch, mut file) =
            super::super::super::object_transfer::DumpTempFile::create("http-test").expect("tmp");
        file.write_all(DUMP_BYTES).expect("write");
        drop(file);

        let url = PresignedObjectUrl::from(format!("{base}/bucket/pg.dump?X-Amz-Signature=s"));
        let status = HttpObjectTransfer
            .put_file(&url, scratch.path(), DUMP_BYTES.len() as u64)
            .expect("put");
        assert_eq!(status, 200);

        let (headers, body) = store.put.lock().expect("lock").clone().expect("put seen");
        assert_eq!(body, DUMP_BYTES);
        assert_eq!(
            headers.get("content-length").and_then(|v| v.to_str().ok()),
            Some(DUMP_BYTES.len().to_string().as_str())
        );
        assert!(headers.get("transfer-encoding").is_none());
        assert!(headers.get("authorization").is_none());
        assert!(headers.get("content-type").is_none());
        assert!(!headers.keys().any(|k| k.as_str().starts_with("x-amz-")));
    }

    #[test]
    #[serial_test::serial]
    fn get_streams_body_and_reports_status() {
        let (_rt, base) = serve(Store::default());

        let mut out = Vec::new();
        let status = HttpObjectTransfer
            .get_to(&format!("{base}/bucket/pg.dump").into(), &mut out)
            .expect("get");
        assert_eq!(status, 200);
        assert_eq!(out, DUMP_BYTES);

        let mut out = Vec::new();
        let status = HttpObjectTransfer
            .get_to(&format!("{base}/bucket/missing").into(), &mut out)
            .expect("get");
        assert_eq!(status, 404);
        assert_eq!(out, Vec::<u8>::new());
    }
}
