//! Cross-cell templates: Mongo add / reconfig member, NATS mirror add / remove, lag reads.

use super::*;
use crate::actions::types::{
    MongoMemberParam, NatsStreamParam, SecretEnvVar, TemplatedExecParams, TemplatedExecSpec,
    NATS_PASSWORD_ENV, ROTATE_NEW_PASSWORD_ENV,
};
use runner::CommandOutput;
use std::cell::RefCell;

const CROSS_CELL_TEMPLATES: [TemplatedExecId; 6] = [
    TemplatedExecId::MongoRsAddMember,
    TemplatedExecId::MongoRsReconfigMember,
    TemplatedExecId::NatsStreamMirrorAdd,
    TemplatedExecId::NatsStreamMirrorRemove,
    TemplatedExecId::PgReplicationLag,
    TemplatedExecId::RedisReplicationLag,
];

const NATS_PW: &str = "n4ts-S3ntinel $pw";

struct ScriptedRunner {
    outputs: RefCell<Vec<CommandOutput>>,
    seen: RefCell<Vec<Vec<String>>>,
}

impl ScriptedRunner {
    fn new(outputs: &[(bool, &str)]) -> Self {
        Self {
            outputs: RefCell::new(
                outputs
                    .iter()
                    .map(|(ok, out)| CommandOutput {
                        status_success: *ok,
                        stdout: (*out).to_string(),
                        stderr: String::new(),
                    })
                    .collect(),
            ),
            seen: RefCell::new(vec![]),
        }
    }
}

impl DockerCliRunner for ScriptedRunner {
    fn run(&self, args: &[String]) -> anyhow::Result<CommandOutput> {
        self.seen.borrow_mut().push(args.to_vec());
        let mut outs = self.outputs.borrow_mut();
        if outs.is_empty() {
            anyhow::bail!("no scripted outputs left");
        }
        Ok(outs.remove(0))
    }
}

fn request(
    template: TemplatedExecId,
    params: TemplatedExecParams,
    secret_env_vars: Vec<SecretEnvVar>,
) -> ContainerActionRequest {
    ContainerActionRequest {
        node_id: "n1".into(),
        container_ref: "member-1".into(),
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
        templated_exec: Some(TemplatedExecSpec { template, params }),
        expected_container_id: None,
    }
}

fn member(priority: u16, votes: u8, force: bool) -> TemplatedExecParams {
    TemplatedExecParams {
        primary_host: "10.1.0.7".into(),
        mongo_member: Some(MongoMemberParam {
            priority,
            votes,
            force,
        }),
        ..Default::default()
    }
}

fn nats(stream: &str, source: &str, domain: &str, subjects: &[&str]) -> TemplatedExecParams {
    TemplatedExecParams {
        nats_stream: Some(NatsStreamParam {
            stream: stream.into(),
            source: source.into(),
            domain: domain.into(),
            subjects: subjects.iter().map(|s| (*s).to_string()).collect(),
        }),
        ..Default::default()
    }
}

fn validate_err(template: TemplatedExecId, params: &TemplatedExecParams) -> String {
    params
        .validate_for(template)
        .expect_err("should reject")
        .to_string()
}

fn run(req: &ContainerActionRequest, runner: &ScriptedRunner) -> ContainerActionResponse {
    run_templated_exec_with(req, runner).expect("response")
}

// --- validation ---

#[test]
fn mongo_member_validation() {
    for t in [
        TemplatedExecId::MongoRsAddMember,
        TemplatedExecId::MongoRsReconfigMember,
    ] {
        let v = member(0, 0, false).validate_for(t).expect("peer member");
        assert_eq!(v.primary_port, 27017);
        assert_eq!(v.primary_host, "10.1.0.7");
        assert_eq!(
            v.mongo_member,
            Some(MongoMemberParam {
                priority: 0,
                votes: 0,
                force: false
            })
        );
        member(1000, 1, false)
            .validate_for(t)
            .expect("max priority");

        let missing = TemplatedExecParams {
            primary_host: "10.1.0.7".into(),
            ..Default::default()
        };
        assert!(validate_err(t, &missing).contains("mongo_member_missing"));
        for (p, v) in [(1001, 1), (0, 2), (1, 0)] {
            assert!(
                validate_err(t, &member(p, v, false)).contains("mongo_member_invalid"),
                "{t:?} priority {p} votes {v}"
            );
        }
        let mut bad_host = member(0, 0, false);
        bad_host.primary_host = "10.1.0.7'}); db.dropDatabase(); ({".into();
        assert!(validate_err(t, &bad_host).contains("primary_host_invalid"));
        let mut no_host = member(0, 0, false);
        no_host.primary_host = String::new();
        assert!(validate_err(t, &no_host).contains("primary_host_empty"));
    }
    member(2, 1, true)
        .validate_for(TemplatedExecId::MongoRsReconfigMember)
        .expect("force on reconfig");
    assert!(
        validate_err(TemplatedExecId::MongoRsAddMember, &member(0, 0, true))
            .contains("mongo_member_invalid")
    );
}

#[test]
fn nats_mirror_add_validation() {
    let t = TemplatedExecId::NatsStreamMirrorAdd;
    let v = nats(" orders ", "", "", &[]).validate_for(t).expect("ok");
    let s = v.nats_stream.expect("stream");
    assert_eq!(s.stream, "orders");
    assert_eq!(s.source, "orders", "source defaults to stream");
    nats("orders_b", "orders", "cell-a", &[])
        .validate_for(t)
        .expect("domain");

    assert!(validate_err(t, &TemplatedExecParams::default()).contains("nats_stream_missing"));
    for bad in ["", "orders.x", "ord ers", "orders*", "a>", &"x".repeat(65)] {
        assert!(
            validate_err(t, &nats(bad, "", "", &[])).contains("nats_stream_invalid"),
            "stream {bad:?}"
        );
    }
    assert!(validate_err(t, &nats("orders", "src.x", "", &[])).contains("nats_stream_invalid"));
    assert!(validate_err(t, &nats("orders", "", "cell.a", &[])).contains("nats_stream_invalid"));
    assert!(
        validate_err(t, &nats("orders", "", "", &["orders.>"])).contains("nats_subjects_invalid")
    );
}

#[test]
fn nats_mirror_remove_validation() {
    let t = TemplatedExecId::NatsStreamMirrorRemove;
    let v = nats("orders", "", "", &["orders.>", "billing.*.paid", "x"])
        .validate_for(t)
        .expect("ok");
    assert_eq!(v.nats_stream.expect("stream").subjects.len(), 3);

    assert!(validate_err(t, &nats("orders", "", "", &[])).contains("nats_subjects_invalid"));
    for bad in ["", "a..b", "a.>.b", "a b", "a;b", "orders.$x", ".a", "a."] {
        assert!(
            validate_err(t, &nats("orders", "", "", &[bad])).contains("nats_subjects_invalid"),
            "subject {bad:?}"
        );
    }
    let too_many: Vec<String> = (0..65).map(|i| format!("s{i}")).collect();
    let refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
    assert!(validate_err(t, &nats("orders", "", "", &refs)).contains("nats_subjects_invalid"));
    assert!(
        validate_err(t, &nats("orders", "orders", "", &["orders.>"]))
            .contains("nats_stream_invalid")
    );
}

#[test]
fn lag_read_validation() {
    let v = TemplatedExecParams::default()
        .validate_for(TemplatedExecId::PgReplicationLag)
        .expect("ok");
    assert_eq!(v.user, "nucleus");
    let bad_user = TemplatedExecParams {
        user: "x;y".into(),
        ..Default::default()
    };
    assert!(validate_err(TemplatedExecId::PgReplicationLag, &bad_user).contains("user_invalid"));
    TemplatedExecParams::default()
        .validate_for(TemplatedExecId::RedisReplicationLag)
        .expect("no params");
}

// --- secret env allowlist ---

#[test]
fn only_nats_mirror_templates_take_the_nats_password() {
    let pw = || {
        vec![SecretEnvVar {
            name: NATS_PASSWORD_ENV.into(),
            value: NATS_PW.into(),
        }]
    };
    for t in [
        TemplatedExecId::MongoRsAddMember,
        TemplatedExecId::MongoRsReconfigMember,
        TemplatedExecId::PgReplicationLag,
        TemplatedExecId::RedisReplicationLag,
    ] {
        let params = if t.requires_mongo_member() {
            member(0, 0, false)
        } else {
            TemplatedExecParams::default()
        };
        let err = run_templated_exec_with(&request(t, params, pw()), &ScriptedRunner::new(&[]))
            .expect_err("rejected");
        assert!(err.to_string().contains("secret_env_not_allowed"), "{t:?}");
    }
    let wrong_name = vec![SecretEnvVar {
        name: ROTATE_NEW_PASSWORD_ENV.into(),
        value: NATS_PW.into(),
    }];
    let err = run_templated_exec_with(
        &request(
            TemplatedExecId::NatsStreamMirrorAdd,
            nats("orders", "", "", &[]),
            wrong_name,
        ),
        &ScriptedRunner::new(&[]),
    )
    .expect_err("rejected");
    assert!(err.to_string().contains("secret_env_name_not_allowed"));
}

// --- Mongo dispatch ---

#[test]
fn mongo_add_member_runs_on_primary_and_reports_already_member() {
    let runner = ScriptedRunner::new(&[(true, "")]);
    let req = request(
        TemplatedExecId::MongoRsAddMember,
        member(0, 0, false),
        vec![],
    );
    let resp = run(&req, &runner);
    assert!(resp.success);
    assert_eq!(resp.message, "mongo_rs_add_member ok");
    assert_eq!(resp.payload["template"], "mongo_rs_add_member");
    let seen = runner.seen.borrow();
    assert_eq!(&seen[0][..3], ["exec", "member-1", "mongosh"]);
    assert!(seen[0][5].contains("priority:0,votes:0"));
    drop(seen);

    let failed = ScriptedRunner::new(&[(
        false,
        "MongoServerError: Found two member configurations with same host field",
    )]);
    let resp = run(&req, &failed);
    assert!(resp.success);
    assert_eq!(resp.message, "mongo_rs_add_member already_member");

    let not_primary = ScriptedRunner::new(&[(false, "MongoServerError: NotWritablePrimary")]);
    let resp = run(&req, &not_primary);
    assert!(!resp.success);
    assert_eq!(resp.message, "mongo_rs_add_member not_primary");
}

#[test]
fn mongo_reconfig_member_outcomes() {
    let req = request(
        TemplatedExecId::MongoRsReconfigMember,
        member(2, 1, true),
        vec![],
    );
    let ok = ScriptedRunner::new(&[(true, "")]);
    let resp = run(&req, &ok);
    assert!(resp.success);
    assert_eq!(resp.message, "mongo_rs_reconfig_member ok");
    assert!(ok.seen.borrow()[0][5].contains("rs.reconfig(c, {force:true})"));

    let missing = ScriptedRunner::new(&[(false, "Uncaught Error: member_not_found")]);
    let resp = run(&req, &missing);
    assert!(!resp.success);
    assert_eq!(resp.message, "mongo_rs_reconfig_member member_not_found");

    let other = ScriptedRunner::new(&[(false, "MongoNetworkError: connection refused")]);
    assert_eq!(run(&req, &other).message, "mongo_rs_reconfig_member failed");
}

// --- NATS dispatch ---

#[test]
fn nats_mirror_add_creates_with_password_in_env_file_only() {
    let runner = ScriptedRunner::new(&[(
        true,
        r#"{"type":"io.nats.jetstream.api.v1.stream_create_response","config":{"name":"orders"}}"#,
    )]);
    let req = request(
        TemplatedExecId::NatsStreamMirrorAdd,
        nats("orders", "", "cell-a", &[]),
        vec![SecretEnvVar {
            name: NATS_PASSWORD_ENV.into(),
            value: NATS_PW.into(),
        }],
    );
    let resp = run(&req, &runner);
    assert!(resp.success);
    assert_eq!(resp.message, "nats_stream_mirror_add ok");
    assert_eq!(resp.payload["outcome"], "created");
    assert_eq!(resp.payload["stream"], "orders");
    assert!(!resp.payload.to_string().contains(NATS_PW));

    let seen = runner.seen.borrow();
    let argv = &seen[0];
    assert_eq!(argv[0], "run");
    assert!(argv.contains(&"container:member-1".to_string()));
    assert!(argv.contains(&"--env-file".to_string()));
    assert!(!argv.iter().any(|a| a.contains(NATS_PW)));
    let subject_at = argv.len() - 2;
    assert_eq!(argv[subject_at], "$JS.API.STREAM.CREATE.orders");
    let body: serde_json::Value = serde_json::from_str(&argv[subject_at + 1]).expect("json");
    assert_eq!(body["mirror"]["name"], "orders");
    assert_eq!(body["mirror"]["external"]["api"], "$JS.cell-a.API");
}

#[test]
fn nats_mirror_add_is_idempotent_for_same_source() {
    let in_use = r#"{"error":{"code":400,"err_code":10058,"description":"stream name already in use with a different configuration"}}"#;
    let req = request(
        TemplatedExecId::NatsStreamMirrorAdd,
        nats("orders", "", "", &[]),
        vec![],
    );

    let same = ScriptedRunner::new(&[
        (true, in_use),
        (
            true,
            r#"{"config":{"name":"orders","mirror":{"name":"orders"}}}"#,
        ),
    ]);
    let resp = run(&req, &same);
    assert!(resp.success);
    assert_eq!(resp.message, "nats_stream_mirror_add already_mirrored");
    assert_eq!(resp.payload["outcome"], "already_mirrored");
    assert_eq!(
        same.seen.borrow()[1][same.seen.borrow()[1].len() - 2],
        "$JS.API.STREAM.INFO.orders"
    );

    let other = ScriptedRunner::new(&[
        (true, in_use),
        (
            true,
            r#"{"config":{"name":"orders","subjects":["orders.>"]}}"#,
        ),
    ]);
    let resp = run(&req, &other);
    assert!(!resp.success);
    assert_eq!(resp.message, "nats_stream_mirror_add stream_conflict");

    let down = ScriptedRunner::new(&[(false, "nats: error: no servers available")]);
    let resp = run(&req, &down);
    assert!(!resp.success);
    assert_eq!(resp.message, "nats_stream_mirror_add failed");
    assert_eq!(down.seen.borrow().len(), 1);
}

#[test]
fn nats_mirror_remove_updates_config_without_mirror() {
    let req = request(
        TemplatedExecId::NatsStreamMirrorRemove,
        nats("orders", "", "", &["orders.>"]),
        vec![],
    );
    let runner = ScriptedRunner::new(&[
        (
            true,
            r#"{"config":{"name":"orders","mirror":{"name":"orders"},"storage":"file"},"state":{}}"#,
        ),
        (
            true,
            r#"{"config":{"name":"orders","subjects":["orders.>"]}}"#,
        ),
    ]);
    let resp = run(&req, &runner);
    assert!(resp.success);
    assert_eq!(resp.message, "nats_stream_mirror_remove ok");
    assert_eq!(resp.payload["outcome"], "mirror_removed");
    let seen = runner.seen.borrow();
    let update = &seen[1];
    assert_eq!(update[update.len() - 2], "$JS.API.STREAM.UPDATE.orders");
    let body: serde_json::Value = serde_json::from_str(&update[update.len() - 1]).expect("json");
    assert!(body.get("mirror").is_none());
    assert_eq!(body["subjects"], serde_json::json!(["orders.>"]));
    assert_eq!(body["storage"], "file");
}

#[test]
fn nats_mirror_remove_other_outcomes() {
    let req = request(
        TemplatedExecId::NatsStreamMirrorRemove,
        nats("orders", "", "", &["orders.>"]),
        vec![],
    );
    let writable = ScriptedRunner::new(&[(
        true,
        r#"{"config":{"name":"orders","subjects":["orders.>"]}}"#,
    )]);
    let resp = run(&req, &writable);
    assert!(resp.success);
    assert_eq!(resp.message, "nats_stream_mirror_remove already_writable");
    assert_eq!(writable.seen.borrow().len(), 1);

    let refused = ScriptedRunner::new(&[
        (
            true,
            r#"{"config":{"name":"orders","mirror":{"name":"orders"}}}"#,
        ),
        (
            true,
            r#"{"error":{"code":400,"err_code":10055,"description":"stream mirror configuration can not be updated"}}"#,
        ),
    ]);
    let resp = run(&req, &refused);
    assert!(!resp.success);
    assert_eq!(resp.message, "nats_stream_mirror_remove update_refused");

    let missing = ScriptedRunner::new(&[(
        true,
        r#"{"error":{"code":404,"err_code":10059,"description":"stream not found"}}"#,
    )]);
    assert_eq!(
        run(&req, &missing).message,
        "nats_stream_mirror_remove stream_not_found"
    );

    let malformed = ScriptedRunner::new(&[(true, r#"{"type":"x"}"#)]);
    let resp = run(&req, &malformed);
    assert!(!resp.success);
    assert_eq!(resp.message, "nats_stream_mirror_remove failed");
}

// --- lag reads ---

#[test]
fn pg_replication_lag_returns_reading() {
    let req = request(
        TemplatedExecId::PgReplicationLag,
        TemplatedExecParams::default(),
        vec![],
    );
    let runner = ScriptedRunner::new(&[(true, "t|0/5000000|0/4000000|streaming|7")]);
    let resp = run(&req, &runner);
    assert!(resp.success);
    assert_eq!(resp.message, "pg_replication_lag ok");
    assert_eq!(resp.payload["in_recovery"], true);
    assert_eq!(resp.payload["lag_secs"], 7);
    assert_eq!(resp.payload["wal_receiver_status"], "streaming");
    assert_eq!(resp.payload["receive_lsn"], "0/5000000");
    let seen = runner.seen.borrow();
    assert_eq!(&seen[0][..5], ["exec", "member-1", "psql", "-U", "nucleus"]);
    drop(seen);

    let primary = ScriptedRunner::new(&[(true, "f||||")]);
    let resp = run(&req, &primary);
    assert!(resp.success);
    assert_eq!(resp.payload["in_recovery"], false);
    assert!(resp.payload["lag_secs"].is_null());

    let garbage = ScriptedRunner::new(&[(true, "psql: warning")]);
    let resp = run(&req, &garbage);
    assert!(!resp.success);
    assert_eq!(resp.message, "pg_replication_lag unparsable");
    assert!(resp.payload.get("lag_secs").is_none());

    let down = ScriptedRunner::new(&[(false, "psql: error: connection refused")]);
    let resp = run(&req, &down);
    assert!(!resp.success);
    assert_eq!(resp.message, "pg_replication_lag failed");
    assert!(!resp.payload.to_string().contains("connection refused"));
}

#[test]
fn redis_replication_lag_returns_reading() {
    let req = request(
        TemplatedExecId::RedisReplicationLag,
        TemplatedExecParams::default(),
        vec![],
    );
    let runner = ScriptedRunner::new(&[(
        true,
        "# Replication\r\nrole:slave\r\nmaster_link_status:up\r\nmaster_last_io_seconds_ago:1\r\nmaster_sync_in_progress:0\r\nslave_repl_offset:812",
    )]);
    let resp = run(&req, &runner);
    assert!(resp.success);
    assert_eq!(resp.message, "redis_replication_lag ok");
    assert_eq!(resp.payload["role"], "replica");
    assert_eq!(resp.payload["link_up"], true);
    assert_eq!(resp.payload["lag_secs"], 1);
    assert_eq!(resp.payload["repl_offset"], 812);
    assert_eq!(
        &runner.seen.borrow()[0],
        &["exec", "member-1", "redis-cli", "INFO", "replication"]
    );

    let noauth = ScriptedRunner::new(&[(true, "NOAUTH Authentication required.")]);
    let resp = run(&req, &noauth);
    assert!(!resp.success);
    assert_eq!(resp.message, "redis_replication_lag unparsable");
}

// --- wire ---

#[test]
fn cross_cell_templates_round_trip_wire_labels() {
    for t in CROSS_CELL_TEMPLATES {
        let wire = serde_json::to_value(t).expect("ser");
        assert_eq!(wire, serde_json::json!(t.as_str()));
        let back: TemplatedExecId = serde_json::from_value(wire).expect("de");
        assert_eq!(back, t);
    }
}

#[test]
fn params_wire_shape() {
    let old: TemplatedExecParams =
        serde_json::from_value(serde_json::json!({"primary_host": "10.0.0.1"})).expect("old");
    assert_eq!(old.mongo_member, None);
    assert_eq!(old.nats_stream, None);
    let old_out = serde_json::to_value(&old).expect("ser");
    assert!(old_out.get("mongo_member").is_none());
    assert!(old_out.get("nats_stream").is_none());

    let spec: TemplatedExecSpec = serde_json::from_value(serde_json::json!({
        "template": "mongo_rs_reconfig_member",
        "params": {"primary_host": "10.1.0.7", "mongo_member": {"priority": 2, "votes": 1}},
    }))
    .expect("spec");
    assert_eq!(
        spec.params.mongo_member,
        Some(MongoMemberParam {
            priority: 2,
            votes: 1,
            force: false
        })
    );
    let spec: TemplatedExecSpec = serde_json::from_value(serde_json::json!({
        "template": "nats_stream_mirror_remove",
        "params": {"nats_stream": {"stream": "orders", "subjects": ["orders.>"]}},
    }))
    .expect("spec");
    let s = spec.params.nats_stream.expect("stream");
    assert_eq!(s.stream, "orders");
    assert_eq!(s.subjects, vec!["orders.>".to_string()]);
}
