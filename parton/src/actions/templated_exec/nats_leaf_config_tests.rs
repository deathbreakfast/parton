//! [`TemplatedExecId::NatsLeafConfigWrite`]: validation, rendering and the host write.

use super::nats_leaf_config::{
    render_leaf_config, write_leaf_config_under, NatsLeafConfigOutcome, NATS_LEAF_CONFIG_FILE,
};
use super::*;
use crate::actions::types::{
    NatsLeafParam, SecretEnvVar, TemplatedExecParams, TemplatedExecSpec, NATS_LEAF_MAX_REMOTES,
};
use runner::CommandOutput;
use serial_test::serial;
use std::cell::Cell;
use std::path::PathBuf;

const CONFIG_DIR: &str = "/var/lib/nucleus/stack-1/m0/nats-leaf";

#[derive(Default)]
struct NoDockerRunner {
    calls: Cell<usize>,
}

impl DockerCliRunner for NoDockerRunner {
    fn run(&self, _args: &[String]) -> anyhow::Result<CommandOutput> {
        self.calls.set(self.calls.get() + 1);
        anyhow::bail!("nats_leaf_config_write must not call docker")
    }
}

fn hub(domain: &str, port: u16) -> NatsLeafParam {
    NatsLeafParam {
        domain: domain.into(),
        listen_port: port,
        remotes: vec![],
    }
}

fn peer(domain: &str, remotes: &[&str]) -> NatsLeafParam {
    NatsLeafParam {
        domain: domain.into(),
        listen_port: 0,
        remotes: remotes.iter().map(|r| (*r).to_string()).collect(),
    }
}

fn params(config_dir: &str, leaf: Option<NatsLeafParam>) -> TemplatedExecParams {
    TemplatedExecParams {
        config_dir: config_dir.into(),
        nats_leaf: leaf,
        ..Default::default()
    }
}

fn validate_err(p: &TemplatedExecParams) -> String {
    p.validate_for(TemplatedExecId::NatsLeafConfigWrite)
        .expect_err("must fail")
        .to_string()
}

fn request(p: TemplatedExecParams, secret_env_vars: Vec<SecretEnvVar>) -> ContainerActionRequest {
    ContainerActionRequest {
        node_id: "n1".into(),
        container_ref: String::new(),
        action: ContainerActionKind::TemplatedExec,
        tail_lines: None,
        image_ref: None,
        env_vars: vec![],
        secret_env_vars,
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
        templated_exec: Some(TemplatedExecSpec {
            template: TemplatedExecId::NatsLeafConfigWrite,
            params: p,
        }),
        expected_container_id: None,
    }
}

fn run_err(req: &ContainerActionRequest) -> String {
    let runner = NoDockerRunner::default();
    let err = run_templated_exec_with(req, &runner).expect_err("must fail");
    assert_eq!(runner.calls.get(), 0, "no docker call");
    err.to_string()
}

fn temp_layout() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().expect("tempdir");
    let dir = root.path().join("stack-1").join("m0").join("nats-leaf");
    (root, dir)
}

#[test]
fn wire_name_and_no_secret_env() {
    let t = TemplatedExecId::NatsLeafConfigWrite;
    assert_eq!(t.as_str(), "nats_leaf_config_write");
    assert!(t.rotation_secret_env().is_none());
    assert!(t.requires_nats_leaf());
    let json = serde_json::to_value(TemplatedExecSpec {
        template: t,
        params: params(CONFIG_DIR, Some(hub("hub", 7422))),
    })
    .expect("serialize");
    assert_eq!(json["template"], "nats_leaf_config_write");
    assert_eq!(json["params"]["nats_leaf"]["listen_port"], 7422);
}

#[test]
fn validates_hub_and_peer_shapes() {
    let v = params(CONFIG_DIR, Some(hub(" hub ", 7422)))
        .validate_for(TemplatedExecId::NatsLeafConfigWrite)
        .expect("hub");
    assert_eq!(v.config_dir, CONFIG_DIR);
    assert_eq!(v.nats_leaf, Some(hub("hub", 7422)));
    let v = params(
        CONFIG_DIR,
        Some(peer(
            "peer-3",
            &["nats-leaf://10.0.0.8:31422", " nats://node-a.cell:7422 "],
        )),
    )
    .validate_for(TemplatedExecId::NatsLeafConfigWrite)
    .expect("peer");
    assert_eq!(
        v.nats_leaf.expect("leaf").remotes,
        vec!["nats-leaf://10.0.0.8:31422", "nats://node-a.cell:7422"]
    );
}

#[test]
fn rejects_bad_leaf_params() {
    assert!(validate_err(&params(CONFIG_DIR, None)).contains("nats_leaf_missing"));
    let too_many: Vec<String> = (0..=NATS_LEAF_MAX_REMOTES)
        .map(|i| format!("nats-leaf://10.0.0.{i}:7422"))
        .collect();
    let too_many: Vec<&str> = too_many.iter().map(String::as_str).collect();
    for bad in [
        hub("", 7422),
        hub("hub.x", 7422),
        hub("a\"b", 7422),
        hub(&"d".repeat(65), 7422),
        hub("hub", 0),
        NatsLeafParam {
            domain: "hub".into(),
            listen_port: 7422,
            remotes: vec!["nats-leaf://10.0.0.1:7422".into()],
        },
        peer("p", &["tls://10.0.0.1:7422"]),
        peer("p", &["nats-leaf://10.0.0.1"]),
        peer("p", &["nats-leaf://10.0.0.1:0"]),
        peer("p", &["nats-leaf://10.0.0.1:70000"]),
        peer("p", &["nats-leaf://user:pw@10.0.0.1:7422"]),
        peer("p", &["nats-leaf://10.0.0.1:7422\"]}"]),
        peer("p", &["nats-leaf://-x:7422"]),
        peer("p", &["nats-leaf://:7422"]),
        peer("p", &too_many),
    ] {
        assert!(
            validate_err(&params(CONFIG_DIR, Some(bad.clone()))).contains("nats_leaf_invalid"),
            "{bad:?}"
        );
    }
}

#[test]
fn config_dir_must_be_the_leaf_dir() {
    assert!(validate_err(&params("", Some(hub("hub", 7422)))).contains("config_dir_empty"));
    for bad in [
        "/var/lib/nucleus/stack-1/m0/nats-auth",
        "/var/lib/nucleus/stack-1/nats-leaf",
        "/var/lib/nucleus/../m0/nats-leaf",
        "/etc/nats-leaf",
    ] {
        assert!(
            validate_err(&params(bad, Some(hub("hub", 7422)))).contains("config_dir_invalid"),
            "{bad}"
        );
    }
    // The auth template still refuses the leaf dir.
    let err = TemplatedExecParams {
        config_dir: CONFIG_DIR.into(),
        ..Default::default()
    }
    .validate_for(TemplatedExecId::NatsAuthConfigWrite)
    .expect_err("auth dir only");
    assert!(err.to_string().contains("config_dir_invalid"));
}

#[test]
fn renders_hub_and_peer_configs() {
    let hub_conf = render_leaf_config(&hub("hub", 7422));
    assert!(hub_conf.contains("jetstream {\n  domain: \"hub\"\n}"));
    assert!(hub_conf.contains("leafnodes {\n  port: 7422\n}"));
    assert!(!hub_conf.contains("remotes"));

    let peer_conf = render_leaf_config(&peer(
        "peer-2",
        &["nats-leaf://10.0.0.8:31422", "nats-leaf://10.0.0.9:31423"],
    ));
    assert!(peer_conf.contains("domain: \"peer-2\""));
    assert!(peer_conf
        .contains("{ urls: [\"nats-leaf://10.0.0.8:31422\", \"nats-leaf://10.0.0.9:31423\"] }"));
    assert!(!peer_conf.contains("port:"));
}

#[test]
fn exec_rejects_secret_env() {
    let err = run_err(&request(
        params(CONFIG_DIR, Some(hub("hub", 7422))),
        vec![SecretEnvVar {
            name: "NATS_PASSWORD".into(),
            value: "x".into(),
        }],
    ));
    assert!(err.contains("secret_env_not_allowed"), "{err}");
}

#[test]
#[serial]
fn exec_requires_host_mount_opt_in() {
    std::env::remove_var("PARTON_ALLOW_HOST_MOUNTS");
    let err = run_err(&request(params(CONFIG_DIR, Some(hub("hub", 7422))), vec![]));
    assert!(err.contains("PARTON_ALLOW_HOST_MOUNTS"), "{err}");
}

#[test]
fn write_creates_keeps_and_replaces() {
    let (root, dir) = temp_layout();
    let first = render_leaf_config(&hub("hub", 7422));
    assert_eq!(
        write_leaf_config_under(root.path(), &dir, &first).expect("write"),
        NatsLeafConfigOutcome::Created
    );
    let file = dir.join(NATS_LEAF_CONFIG_FILE);
    assert_eq!(std::fs::read_to_string(&file).expect("read"), first);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |p: &std::path::Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&dir), 0o700);
    }
    assert_eq!(
        write_leaf_config_under(root.path(), &dir, &first).expect("write"),
        NatsLeafConfigOutcome::Unchanged
    );
    let second = render_leaf_config(&peer("peer-1", &["nats-leaf://10.0.0.8:31422"]));
    assert_eq!(
        write_leaf_config_under(root.path(), &dir, &second).expect("write"),
        NatsLeafConfigOutcome::Replaced
    );
    assert_eq!(std::fs::read_to_string(&file).expect("read"), second);
    assert!(!dir.join(format!(".{NATS_LEAF_CONFIG_FILE}.tmp")).exists());
}

#[test]
fn write_refuses_wrong_dir_name() {
    let root = tempfile::tempdir().expect("tempdir");
    let dir = root.path().join("stack-1").join("m0").join("nats-auth");
    let err = write_leaf_config_under(root.path(), &dir, "x").expect_err("refused");
    assert!(err.to_string().contains("config_dir_escapes_root"));
}

#[cfg(unix)]
#[test]
fn write_refuses_symlinked_dir_and_file() {
    let (root, dir) = temp_layout();
    let outside = tempfile::tempdir().expect("outside");
    std::fs::create_dir_all(dir.parent().expect("parent")).expect("parents");
    std::os::unix::fs::symlink(outside.path(), &dir).expect("symlink");
    let err = write_leaf_config_under(root.path(), &dir, "x").expect_err("refused");
    assert!(err.to_string().contains("config_dir_escapes_root"));

    let (root, dir) = temp_layout();
    std::fs::create_dir_all(&dir).expect("dir");
    let target = outside.path().join("victim");
    std::fs::write(&target, "keep").expect("victim");
    std::os::unix::fs::symlink(&target, dir.join(NATS_LEAF_CONFIG_FILE)).expect("symlink");
    let err = write_leaf_config_under(root.path(), &dir, "x").expect_err("refused");
    assert!(err.to_string().contains("config_dir_escapes_root"));
    assert_eq!(std::fs::read_to_string(&target).expect("read"), "keep");
}
