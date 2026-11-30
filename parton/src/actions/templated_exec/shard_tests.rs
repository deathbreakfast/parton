use super::*;
use crate::actions::types::{
    ShardKeyRangeParam, ShardTableRef, TemplatedExecParams, TemplatedExecSpec,
};
use runner::CommandOutput;
use std::cell::RefCell;

const PG_TEMPLATES: [TemplatedExecId; 7] = [
    TemplatedExecId::PgShardCatalogCheck,
    TemplatedExecId::PgShardRangeCopy,
    TemplatedExecId::PgShardRangeDigest,
    TemplatedExecId::PgShardTableRows,
    TemplatedExecId::PgShardFenceSet,
    TemplatedExecId::PgShardFenceLift,
    TemplatedExecId::PgShardSourceRangeDelete,
];

const CH_TEMPLATES: [TemplatedExecId; 7] = [
    TemplatedExecId::ChShardCatalogCheck,
    TemplatedExecId::ChShardRangeCopy,
    TemplatedExecId::ChShardRangeDigest,
    TemplatedExecId::ChShardTableRows,
    TemplatedExecId::ChShardFenceSet,
    TemplatedExecId::ChShardFenceLift,
    TemplatedExecId::ChShardSourceRangeDelete,
];

fn all_templates() -> impl Iterator<Item = TemplatedExecId> {
    PG_TEMPLATES.into_iter().chain(CH_TEMPLATES)
}

const HASH: ShardKeyRangeParam = ShardKeyRangeParam::Hash {
    modulus: 4,
    remainder: 3,
};

/// Replays scripted outputs in order and records every argv.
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
                    .map(|(ok, stdout)| CommandOutput {
                        status_success: *ok,
                        stdout: (*stdout).into(),
                        stderr: if *ok { String::new() } else { "ERROR".into() },
                    })
                    .collect(),
            ),
            seen: RefCell::new(vec![]),
        }
    }

    fn seen(&self) -> Vec<Vec<String>> {
        self.seen.borrow().clone()
    }

    fn left(&self) -> usize {
        self.outputs.borrow().len()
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

fn table() -> ShardTableRef {
    ShardTableRef {
        schema: "billing".into(),
        table: "invoices".into(),
        key_column: "tenant_id".into(),
    }
}

fn params(template: TemplatedExecId) -> TemplatedExecParams {
    let peer = template.requires_primary_conn();
    TemplatedExecParams {
        primary_host: if peer {
            "10.0.0.2".into()
        } else {
            String::new()
        },
        shard_table: Some(table()),
        key_range: Some(HASH),
        ..Default::default()
    }
}

fn request(template: TemplatedExecId, params: TemplatedExecParams) -> ContainerActionRequest {
    ContainerActionRequest {
        node_id: "n1".into(),
        container_ref: "db-1".into(),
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

fn run(template: TemplatedExecId, runner: &ScriptedRunner) -> ContainerActionResponse {
    run_templated_exec_with(&request(template, params(template)), runner).expect("response")
}

fn has(argv: &[String], needle: &str) -> bool {
    argv.iter().any(|a| a == needle)
}

fn joined(argv: &[String]) -> String {
    argv.join(" ")
}

#[test]
fn every_shard_template_rejects_bad_identifiers_before_running() {
    let long = "x".repeat(64);
    let bad = [
        "",
        "1abc",
        "a-b",
        "a b",
        "a;b",
        "a\"b",
        "a'b",
        "a.b",
        "naïve",
        long.as_str(),
    ];
    for template in all_templates() {
        for value in bad {
            for field in 0..3 {
                let mut t = table();
                match field {
                    0 => t.schema = value.into(),
                    1 => t.table = value.into(),
                    _ => t.key_column = value.into(),
                }
                let mut p = params(template);
                p.shard_table = Some(t);
                let runner = ScriptedRunner::new(&[]);
                let err = run_templated_exec_with(&request(template, p), &runner)
                    .expect_err("invalid identifier");
                assert_eq!(
                    err.to_string(),
                    "shard_ident_invalid",
                    "{template:?} {value:?}"
                );
                assert_eq!(runner.seen().len(), 0);
            }
        }
    }
}

#[test]
fn shard_templates_need_table_and_range() {
    for template in all_templates() {
        let mut p = params(template);
        p.shard_table = None;
        let err = p.validate_for(template).expect_err("no table");
        assert_eq!(err.to_string(), "shard_table_missing", "{template:?}");

        let mut p = params(template);
        p.key_range = None;
        let needs_range = !matches!(
            template,
            TemplatedExecId::PgShardCatalogCheck
                | TemplatedExecId::PgShardTableRows
                | TemplatedExecId::ChShardCatalogCheck
                | TemplatedExecId::ChShardTableRows
        );
        match p.validate_for(template) {
            Ok(v) => {
                assert!(!needs_range, "{template:?}");
                assert_eq!(v.shard.expect("target").range, None);
            }
            Err(e) => {
                assert!(needs_range, "{template:?}");
                assert_eq!(e.to_string(), "key_range_missing");
            }
        }

        let mut p = params(template);
        p.key_range = Some(ShardKeyRangeParam::Bounds { lo: 9, hi: 1 });
        if needs_range {
            assert_eq!(
                p.validate_for(template).expect_err("bad range").to_string(),
                "key_range_invalid"
            );
        }
    }
}

#[test]
fn copy_and_digest_need_a_peer() {
    for template in [
        TemplatedExecId::PgShardRangeCopy,
        TemplatedExecId::PgShardRangeDigest,
        TemplatedExecId::ChShardRangeCopy,
        TemplatedExecId::ChShardRangeDigest,
    ] {
        let mut p = params(template);
        p.primary_host = String::new();
        assert_eq!(
            p.validate_for(template).expect_err("peer").to_string(),
            "primary_host_empty"
        );
    }
    let v = params(TemplatedExecId::ChShardRangeCopy)
        .validate_for(TemplatedExecId::ChShardRangeCopy)
        .expect("ok");
    assert_eq!(v.primary_port, 9000);
    let v = params(TemplatedExecId::PgShardRangeCopy)
        .validate_for(TemplatedExecId::PgShardRangeCopy)
        .expect("ok");
    assert_eq!(v.primary_port, 5432);
}

#[test]
fn pg_shard_templates_default_user_and_reject_bad_user() {
    for template in PG_TEMPLATES {
        let v = params(template).validate_for(template).expect("ok");
        assert_eq!(v.user, "nucleus", "{template:?}");
        let mut p = params(template);
        p.user = "bad;user".into();
        assert_eq!(
            p.validate_for(template).expect_err("user").to_string(),
            "user_invalid"
        );
    }
}

#[test]
fn shard_params_wire_format_is_backward_compatible() {
    let old: TemplatedExecParams =
        serde_json::from_str(r#"{"primary_host":"h","primary_port":5432,"user":"u"}"#)
            .expect("old json");
    assert_eq!(old.shard_table, None);
    assert_eq!(old.key_range, None);
    let encoded = serde_json::to_value(TemplatedExecParams::default()).expect("encode");
    assert!(encoded.get("shard_table").is_none() && encoded.get("key_range").is_none());

    let p = params(TemplatedExecId::PgShardFenceSet);
    let encoded = serde_json::to_value(&p).expect("encode");
    assert_eq!(
        encoded["key_range"],
        serde_json::json!({"kind": "hash", "modulus": 4, "remainder": 3})
    );
    assert_eq!(encoded["shard_table"]["key_column"], "tenant_id");
    let back: TemplatedExecParams = serde_json::from_value(encoded).expect("decode");
    assert_eq!(back, p);
}

#[test]
fn wire_names_are_snake_case_and_unique() {
    let names: Vec<&str> = all_templates().map(TemplatedExecId::as_str).collect();
    for (i, name) in names.iter().enumerate() {
        assert!(!names[..i].contains(name), "{name}");
        let template: TemplatedExecId =
            serde_json::from_value(serde_json::json!(name)).expect("known");
        assert_eq!(template.as_str(), *name);
    }
}

#[test]
fn pg_catalog_check_reports_mismatch() {
    let runner = ScriptedRunner::new(&[(true, "key_nullable")]);
    let resp = run(TemplatedExecId::PgShardCatalogCheck, &runner);
    assert!(!resp.success);
    assert_eq!(
        resp.message,
        "pg_shard_catalog_check catalog_mismatch: key_nullable"
    );
    assert_eq!(resp.payload["catalog"], "key_nullable");
    let argv = &runner.seen()[0];
    assert!(has(argv, "psql") && !has(argv, "-h"));
    assert!(joined(argv).contains("information_schema.columns"));

    let runner = ScriptedRunner::new(&[(true, "ok")]);
    let resp = run(TemplatedExecId::PgShardCatalogCheck, &runner);
    assert!(resp.success);
    assert_eq!(resp.message, "pg_shard_catalog_check ok");

    let runner = ScriptedRunner::new(&[(false, "")]);
    let resp = run(TemplatedExecId::PgShardCatalogCheck, &runner);
    assert!(!resp.success);
    assert_eq!(resp.message, "pg_shard_catalog_check failed");
}

#[test]
fn pg_table_rows_returns_count() {
    let runner = ScriptedRunner::new(&[(true, "1234")]);
    let resp = run(TemplatedExecId::PgShardTableRows, &runner);
    assert!(resp.success);
    assert_eq!(resp.payload["rows"], 1234);
    assert!(joined(&runner.seen()[0]).contains(r#"SELECT count(*) FROM "billing"."invoices""#));

    let runner = ScriptedRunner::new(&[(true, "not a number")]);
    assert!(!run(TemplatedExecId::PgShardTableRows, &runner).success);
}

#[test]
fn pg_range_digest_reads_source_then_dest() {
    let runner = ScriptedRunner::new(&[(true, "10 -2"), (true, "10 18446744073709551614")]);
    let resp = run(TemplatedExecId::PgShardRangeDigest, &runner);
    assert!(resp.success);
    assert_eq!(resp.message, "pg_shard_range_digest ok");
    assert_eq!(resp.payload["source"]["rows"], 10);
    assert_eq!(resp.payload["source"]["key_checksum"], u64::MAX - 1);
    assert_eq!(resp.payload["dest"], resp.payload["source"]);
    let seen = runner.seen();
    assert!(!has(&seen[0], "-h"));
    assert!(has(&seen[1], "-h") && has(&seen[1], "10.0.0.2"));

    // A failed source digest never queries the destination.
    let runner = ScriptedRunner::new(&[(false, "")]);
    assert!(!run(TemplatedExecId::PgShardRangeDigest, &runner).success);
    assert_eq!(runner.seen().len(), 1);
}

#[test]
fn pg_range_copy_into_existing_table_replaces_range_in_one_transaction() {
    let runner = ScriptedRunner::new(&[(true, "t"), (true, ""), (true, ""), (true, "")]);
    let resp = run(TemplatedExecId::PgShardRangeCopy, &runner);
    assert!(resp.success);
    assert_eq!(resp.message, "pg_shard_range_copy ok");
    let seen = runner.seen();
    assert_eq!(seen.len(), 4);
    assert!(joined(&seen[0]).contains("to_regclass"));
    let out = joined(&seen[1]);
    assert!(!has(&seen[1], "-h"));
    assert!(out.contains(r#"\copy (SELECT * FROM "billing"."invoices" WHERE ((("tenant_id")::bigint % 4) + 4) % 4 = 3) TO '/tmp/parton_shard_billing_invoices.copy'"#));
    let load = &seen[2];
    assert!(has(load, "-h") && has(load, "-1"));
    let delete = load
        .iter()
        .position(|a| a.starts_with("DELETE FROM"))
        .expect("delete");
    let copy_in = load
        .iter()
        .position(|a| a.starts_with("\\copy"))
        .expect("copy in");
    assert!(delete < copy_in);
    assert_eq!(seen[3][2], "rm");
}

#[test]
fn pg_range_copy_creates_missing_table_from_schema_dump() {
    let runner = ScriptedRunner::new(&[
        (true, "f"),
        (true, ""),
        (true, ""),
        (true, ""),
        (true, ""),
        (true, ""),
        (true, ""),
        (true, ""),
    ]);
    let resp = run(TemplatedExecId::PgShardRangeCopy, &runner);
    assert!(resp.success);
    let seen = runner.seen();
    assert_eq!(seen.len(), 8);
    assert!(joined(&seen[1]).contains(r#"CREATE SCHEMA IF NOT EXISTS "billing""#));
    assert!(joined(&seen[1]).contains("nucleus_shard_fence()"));
    assert_eq!(seen[2][2], "pg_dump");
    assert!(has(&seen[2], "--schema-only") && has(&seen[2], r#""billing"."invoices""#));
    assert!(has(&seen[3], "-1") && has(&seen[3], "-f") && has(&seen[3], "-h"));
    assert!(joined(&seen[4]).contains("DROP TRIGGER IF EXISTS nucleus_fence_h4_3"));
    assert!(joined(&seen[5]).contains("\\copy (SELECT"));
    assert!(joined(&seen[6]).contains("DELETE FROM"));
    assert_eq!(seen[7][2], "rm");
}

#[test]
fn pg_range_copy_stops_before_touching_dest_rows_when_a_step_fails() {
    // Schema dump fails: no data copy, no delete on the destination, temp files still removed.
    let runner = ScriptedRunner::new(&[(true, "f"), (true, ""), (false, ""), (true, "")]);
    let resp = run(TemplatedExecId::PgShardRangeCopy, &runner);
    assert!(!resp.success);
    assert_eq!(resp.message, "pg_shard_range_copy failed");
    let seen = runner.seen();
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[3][2], "rm");
    assert!(!seen.iter().any(|a| joined(a).contains("DELETE FROM")));

    // Source copy-out fails: the destination range is left alone.
    let runner = ScriptedRunner::new(&[(true, "t"), (false, ""), (true, "")]);
    assert!(!run(TemplatedExecId::PgShardRangeCopy, &runner).success);
    let seen = runner.seen();
    assert_eq!(seen.len(), 3);
    assert!(!seen.iter().any(|a| joined(a).contains("DELETE FROM")));

    // Unexpected existence answer.
    let runner = ScriptedRunner::new(&[(true, "maybe"), (true, "")]);
    assert!(!run(TemplatedExecId::PgShardRangeCopy, &runner).success);
    assert_eq!(runner.left(), 0);
}

#[test]
fn pg_fence_and_source_delete_run_one_statement_each() {
    for (template, needle) in [
        (
            TemplatedExecId::PgShardFenceSet,
            "CREATE TRIGGER nucleus_fence_h4_3",
        ),
        (
            TemplatedExecId::PgShardFenceLift,
            "DROP TRIGGER IF EXISTS nucleus_fence_h4_3",
        ),
        (
            TemplatedExecId::PgShardSourceRangeDelete,
            "DELETE FROM \"billing\".\"invoices\"",
        ),
    ] {
        let runner = ScriptedRunner::new(&[(true, "")]);
        let resp = run(template, &runner);
        assert!(resp.success, "{template:?}");
        assert_eq!(resp.message, format!("{} ok", template.as_str()));
        let seen = runner.seen();
        assert_eq!(seen.len(), 1);
        assert!(!has(&seen[0], "-h"));
        assert!(joined(&seen[0]).contains(needle), "{template:?}");

        let runner = ScriptedRunner::new(&[(false, "")]);
        let resp = run(template, &runner);
        assert!(!resp.success);
        assert_eq!(resp.message, format!("{} failed", template.as_str()));
    }
}

#[test]
fn ch_catalog_rows_and_digest() {
    let runner = ScriptedRunner::new(&[(true, "table_missing")]);
    let resp = run(TemplatedExecId::ChShardCatalogCheck, &runner);
    assert!(!resp.success);
    assert_eq!(
        resp.message,
        "ch_shard_catalog_check catalog_mismatch: table_missing"
    );
    assert!(joined(&runner.seen()[0]).contains("system.columns"));

    let runner = ScriptedRunner::new(&[(true, "77")]);
    let resp = run(TemplatedExecId::ChShardTableRows, &runner);
    assert!(resp.success);
    assert_eq!(resp.payload["rows"], 77);

    let runner = ScriptedRunner::new(&[(true, "5\t99"), (true, "4\t98")]);
    let resp = run(TemplatedExecId::ChShardRangeDigest, &runner);
    assert!(resp.success);
    assert_eq!(resp.payload["source"]["rows"], 5);
    assert_eq!(resp.payload["dest"]["key_checksum"], 98);
    let seen = runner.seen();
    assert!(joined(&seen[0]).contains("sum(intHash64(\"tenant_id\"))"));
    assert!(has(&seen[1], "--port") && has(&seen[1], "9000"));
}

#[test]
fn ch_range_copy_clears_dest_range_then_pushes_rows() {
    let runner = ScriptedRunner::new(&[(true, "1"), (true, ""), (true, "")]);
    let resp = run(TemplatedExecId::ChShardRangeCopy, &runner);
    assert!(resp.success);
    assert_eq!(resp.message, "ch_shard_range_copy ok");
    let seen = runner.seen();
    assert_eq!(seen.len(), 3);
    assert!(has(&seen[0], "-h") && joined(&seen[0]).contains("EXISTS TABLE"));
    assert!(has(&seen[1], "-h"));
    assert!(joined(&seen[1]).contains("DELETE WHERE ((toInt64(\"tenant_id\") % toInt64(4))"));
    assert!(!has(&seen[2], "-h"));
    assert!(joined(&seen[2])
        .contains("INSERT INTO FUNCTION remote('10.0.0.2:9000', 'billing', 'invoices') SELECT *"));
}

#[test]
fn ch_range_copy_creates_missing_table_from_show_create() {
    let runner = ScriptedRunner::new(&[
        (true, "0"),
        (true, "CREATE TABLE billing.invoices\n(\n    `tenant_id` Int64\n)\nENGINE = MergeTree\nORDER BY tenant_id"),
        (true, ""),
        (true, ""),
        (true, ""),
        (true, ""),
        (true, ""),
    ]);
    let resp = run(TemplatedExecId::ChShardRangeCopy, &runner);
    assert!(resp.success);
    let seen = runner.seen();
    assert_eq!(seen.len(), 7);
    assert!(!has(&seen[1], "-h") && joined(&seen[1]).contains("SHOW CREATE TABLE"));
    assert!(joined(&seen[2]).contains("CREATE DATABASE IF NOT EXISTS \"billing\""));
    assert!(seen[3]
        .last()
        .expect("ddl")
        .starts_with("CREATE TABLE IF NOT EXISTS billing.invoices"));
    assert!(joined(&seen[4]).contains("DROP CONSTRAINT IF EXISTS nucleus_fence_h4_3"));
    assert!(joined(&seen[5]).contains("DELETE WHERE"));
    assert!(joined(&seen[6]).contains("INSERT INTO FUNCTION remote("));
}

#[test]
fn ch_range_copy_never_inserts_after_a_failed_clear() {
    let runner = ScriptedRunner::new(&[(true, "1"), (false, "")]);
    let resp = run(TemplatedExecId::ChShardRangeCopy, &runner);
    assert!(!resp.success);
    assert_eq!(runner.seen().len(), 2);

    // A non-table DDL from the source is refused.
    let runner = ScriptedRunner::new(&[
        (true, "0"),
        (true, "CREATE VIEW billing.invoices AS SELECT 1"),
    ]);
    assert!(!run(TemplatedExecId::ChShardRangeCopy, &runner).success);
    assert_eq!(runner.seen().len(), 2);
}

#[test]
fn ch_fence_set_and_lift() {
    let runner = ScriptedRunner::new(&[(true, "")]);
    assert!(run(TemplatedExecId::ChShardFenceSet, &runner).success);
    assert!(joined(&runner.seen()[0]).contains(
        "ADD CONSTRAINT IF NOT EXISTS nucleus_fence_h4_3 CHECK NOT (((toInt64(\"tenant_id\")"
    ));

    let runner = ScriptedRunner::new(&[(true, "")]);
    assert!(run(TemplatedExecId::ChShardFenceLift, &runner).success);
    assert!(joined(&runner.seen()[0]).contains("DROP CONSTRAINT IF EXISTS nucleus_fence_h4_3"));
}

#[test]
fn ch_source_delete_empties_range_before_dropping_fence() {
    let runner = ScriptedRunner::new(&[(true, ""), (true, "")]);
    let resp = run(TemplatedExecId::ChShardSourceRangeDelete, &runner);
    assert!(resp.success);
    let seen = runner.seen();
    assert!(
        joined(&seen[0]).contains("DELETE WHERE")
            && joined(&seen[0]).contains("mutations_sync = 2")
    );
    assert!(joined(&seen[1]).contains("DROP CONSTRAINT IF EXISTS nucleus_fence_h4_3"));

    // Delete fails: the fence stays.
    let runner = ScriptedRunner::new(&[(false, "")]);
    assert!(!run(TemplatedExecId::ChShardSourceRangeDelete, &runner).success);
    assert_eq!(runner.seen().len(), 1);
}

#[test]
fn shard_templates_carry_no_secret_env() {
    for template in all_templates() {
        assert!(template.rotation_secret_env().is_none());
        let mut req = request(template, params(template));
        req.secret_env_vars = vec![crate::SecretEnvVar {
            name: "X".into(),
            value: "y".into(),
        }];
        let err = run_templated_exec_with(&req, &ScriptedRunner::new(&[])).expect_err("secret");
        assert_eq!(err.to_string(), "secret_env_not_allowed");
    }
}
