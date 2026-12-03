use super::nats_auth_config::{write_config_under, NatsAuthConfigOutcome, NATS_AUTH_CONFIG_FILE};
use super::*;
use crate::actions::types::{
    nats_auth_config_dir_allowed, SecretEnvVar, TemplatedExecParams, TemplatedExecSpec,
    ROTATE_OLD_PASSWORD_ENV,
};
use runner::CommandOutput;
use serial_test::serial;
use std::cell::Cell;
use std::path::{Path, PathBuf};

const NEW_PW: &str = "n3w-S3ntinel $pw#\"'\\";
const CONFIG_DIR: &str = "/var/lib/nucleus/stack-1/m0/nats-auth";
/// Tests only; production uses cost 11.
const TEST_COST: u32 = 4;

/// Fails the test if the template ever reaches docker.
#[derive(Default)]
struct NoDockerRunner {
    calls: Cell<usize>,
}

impl DockerCliRunner for NoDockerRunner {
    fn run(&self, _args: &[String]) -> anyhow::Result<CommandOutput> {
        self.calls.set(self.calls.get() + 1);
        anyhow::bail!("nats_auth_config_write must not call docker")
    }
}

fn secret(name: &str, value: &str) -> SecretEnvVar {
    SecretEnvVar {
        name: name.into(),
        value: value.into(),
    }
}

fn request(config_dir: &str, secret_env_vars: Vec<SecretEnvVar>) -> ContainerActionRequest {
    ContainerActionRequest {
        node_id: "n1".into(),
        container_ref: "nucleus-nats-bus-0".into(),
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
            template: TemplatedExecId::NatsAuthConfigWrite,
            params: TemplatedExecParams {
                config_dir: config_dir.into(),
                ..Default::default()
            },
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

/// Temp root standing in for `/var/lib/nucleus`, plus the member's config dir under it.
fn temp_layout() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().expect("tempdir");
    let dir = root.path().join("stack-1").join("m0").join("nats-auth");
    (root, dir)
}

fn read_config(dir: &Path) -> String {
    std::fs::read_to_string(dir.join(NATS_AUTH_CONFIG_FILE)).expect("config file")
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

/// The quoted value of `password:` in a config file.
fn quoted_password(config: &str) -> &str {
    let line = config
        .lines()
        .find(|l| l.trim_start().starts_with("password:"))
        .expect("password line");
    line.split('"').nth(1).expect("quoted password")
}

#[test]
fn config_dir_shape_is_the_only_writable_path() {
    assert!(nats_auth_config_dir_allowed(CONFIG_DIR));
    assert!(nats_auth_config_dir_allowed(
        "/var/lib/nucleus/s_2/m12/nats-auth"
    ));
    for bad in [
        "",
        "var/lib/nucleus/s1/m0/nats-auth",
        "/var/lib/nucleus/s1/nats-auth",
        "/var/lib/nucleus/s1/m0/x/nats-auth",
        "/var/lib/nucleus/s1/m0/nats-auth/",
        "/var/lib/nucleus/s1/m0/data",
        "/var/lib/nucleus/../m0/nats-auth",
        "/var/lib/nucleus/s1/../nats-auth",
        "/var/lib/nucleus/./m0/nats-auth",
        "/var/lib/nucleus//m0/nats-auth",
        "/var/lib/nucleusx/s1/m0/nats-auth",
        "/etc/nats/s1/m0/nats-auth",
        "/var/lib/nucleus/s 1/m0/nats-auth",
        "/var/lib/nucleus/s1;rm/m0/nats-auth",
    ] {
        assert!(
            !nats_auth_config_dir_allowed(bad),
            "{bad:?} must be refused"
        );
    }
}

#[test]
fn exec_rejects_missing_and_out_of_shape_config_dir() {
    assert!(run_err(&request("", vec![])).contains("config_dir_empty"));
    for bad in [
        "/etc/nats-auth",
        "/var/lib/nucleus/s1/m0/data",
        "/var/lib/nucleus/../../etc/x/nats-auth",
    ] {
        assert!(
            run_err(&request(bad, vec![])).contains("config_dir_invalid"),
            "{bad}"
        );
    }
}

#[test]
#[serial]
fn exec_requires_host_mount_opt_in() {
    std::env::remove_var("PARTON_ALLOW_HOST_MOUNTS");
    let err = run_err(&request(CONFIG_DIR, vec![]));
    assert!(err.contains("PARTON_ALLOW_HOST_MOUNTS"), "{err}");
    let err = run_err(&request(
        CONFIG_DIR,
        vec![secret(ROTATE_NEW_PASSWORD_ENV, NEW_PW)],
    ));
    assert!(err.contains("PARTON_ALLOW_HOST_MOUNTS"), "{err}");
    assert!(!err.contains(NEW_PW));
}

#[test]
fn exec_allows_only_the_new_password_secret() {
    let err = run_err(&request(
        CONFIG_DIR,
        vec![secret(ROTATE_OLD_PASSWORD_ENV, "old")],
    ));
    assert!(err.contains("secret_env_name_not_allowed"), "{err}");
    let err = run_err(&request(CONFIG_DIR, vec![secret("NATS_PASSWORD", "x")]));
    assert!(err.contains("secret_env_name_not_allowed"), "{err}");
    let err = run_err(&request(
        CONFIG_DIR,
        vec![secret(ROTATE_NEW_PASSWORD_ENV, "a\nb")],
    ));
    assert!(!err.contains("a\nb"));
}

#[test]
fn bootstrap_writes_env_reference_config_once() {
    let (root, dir) = temp_layout();
    let outcome = write_config_under(root.path(), &dir, None, TEST_COST).expect("write");
    assert_eq!(outcome, NatsAuthConfigOutcome::Created);
    let config = read_config(&dir);
    assert!(config.contains("authorization {"));
    assert!(config.contains("user: nucleus"));
    assert!(config.contains("password: $NATS_PASSWORD"));
    #[cfg(unix)]
    {
        assert_eq!(mode_of(&dir.join(NATS_AUTH_CONFIG_FILE)), 0o600);
        assert_eq!(mode_of(&dir), 0o700);
    }

    let again = write_config_under(root.path(), &dir, None, TEST_COST).expect("write");
    assert_eq!(again, NatsAuthConfigOutcome::Kept);
    assert_eq!(read_config(&dir), config);
}

#[test]
fn bootstrap_keeps_a_rotated_config() {
    let (root, dir) = temp_layout();
    write_config_under(root.path(), &dir, Some(NEW_PW), TEST_COST).expect("rotate");
    let rotated = read_config(&dir);
    let outcome = write_config_under(root.path(), &dir, None, TEST_COST).expect("bootstrap");
    assert_eq!(outcome, NatsAuthConfigOutcome::Kept);
    assert_eq!(read_config(&dir), rotated);
}

#[test]
fn rotation_stores_only_a_bcrypt_hash() {
    let (root, dir) = temp_layout();
    write_config_under(root.path(), &dir, None, TEST_COST).expect("bootstrap");
    let outcome = write_config_under(root.path(), &dir, Some(NEW_PW), TEST_COST).expect("rotate");
    assert_eq!(outcome, NatsAuthConfigOutcome::Replaced);

    let config = read_config(&dir);
    assert!(!config.contains(NEW_PW), "no plaintext at rest");
    assert!(!config.contains("$NATS_PASSWORD"));
    assert!(config.contains("user: nucleus"));
    let hash = quoted_password(&config);
    assert!(hash.starts_with("$2"), "bcrypt hash, got {hash}");
    assert!(bcrypt::verify(NEW_PW, hash).expect("verify"));
    assert!(!bcrypt::verify("other", hash).expect("verify"));
    #[cfg(unix)]
    assert_eq!(mode_of(&dir.join(NATS_AUTH_CONFIG_FILE)), 0o600);

    let entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(
        entries,
        vec![std::ffi::OsString::from(NATS_AUTH_CONFIG_FILE)]
    );

    write_config_under(root.path(), &dir, Some("second"), TEST_COST).expect("rotate again");
    let hash = read_config(&dir);
    assert!(bcrypt::verify("second", quoted_password(&hash)).expect("verify"));
}

#[test]
fn rotation_refuses_passwords_bcrypt_would_truncate() {
    let (root, dir) = temp_layout();
    let long = "x".repeat(73);
    let err = write_config_under(root.path(), &dir, Some(&long), TEST_COST).expect_err("too long");
    assert_eq!(err.to_string(), "password_too_long");
    assert!(!dir.join(NATS_AUTH_CONFIG_FILE).exists());
}

#[cfg(unix)]
#[test]
fn symlinked_config_dir_outside_root_is_refused() {
    let (root, dir) = temp_layout();
    let outside = tempfile::tempdir().expect("outside");
    let target = outside.path().join("nats-auth");
    std::fs::create_dir(&target).expect("target");
    std::fs::create_dir_all(dir.parent().expect("parent")).expect("parents");
    std::os::unix::fs::symlink(&target, &dir).expect("symlink");

    for password in [None, Some(NEW_PW)] {
        let err = write_config_under(root.path(), &dir, password, TEST_COST).expect_err("escape");
        assert_eq!(err.to_string(), "config_dir_escapes_root");
    }
    assert!(!target.join(NATS_AUTH_CONFIG_FILE).exists());
}

#[cfg(unix)]
#[test]
fn symlinked_ancestor_is_refused_before_anything_is_created() {
    let (root, dir) = temp_layout();
    let outside = tempfile::tempdir().expect("outside");
    // `<root>/stack-1` points elsewhere; nothing may be created under the target.
    std::os::unix::fs::symlink(outside.path(), root.path().join("stack-1")).expect("symlink");

    for password in [None, Some(NEW_PW)] {
        let err = write_config_under(root.path(), &dir, password, TEST_COST).expect_err("escape");
        assert_eq!(err.to_string(), "config_dir_escapes_root");
    }
    let created: Vec<_> = std::fs::read_dir(outside.path())
        .expect("read_dir")
        .collect();
    assert!(created.is_empty(), "no dirs created through the symlink");
}

#[cfg(unix)]
#[test]
fn pre_existing_config_dir_is_tightened_to_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let (root, dir) = temp_layout();
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let parent_mode = mode_of(dir.parent().expect("parent"));

    write_config_under(root.path(), &dir, None, TEST_COST).expect("bootstrap");
    assert_eq!(mode_of(&dir), 0o700);
    assert_eq!(
        mode_of(dir.parent().expect("parent")),
        parent_mode,
        "parents untouched"
    );
}

#[test]
fn config_write_round_trips_wire_label_and_param() {
    let wire = serde_json::to_value(TemplatedExecId::NatsAuthConfigWrite).expect("ser");
    assert_eq!(wire, serde_json::json!("nats_auth_config_write"));
    let spec: TemplatedExecSpec = serde_json::from_value(serde_json::json!({
        "template": "nats_auth_config_write",
        "params": {"config_dir": CONFIG_DIR},
    }))
    .expect("de");
    assert_eq!(spec.params.config_dir, CONFIG_DIR);
    let back = serde_json::to_value(TemplatedExecParams::default()).expect("ser");
    assert!(
        back.get("config_dir").is_none(),
        "empty config_dir stays off the wire"
    );
}
