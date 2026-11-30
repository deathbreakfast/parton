//! Shard templated execs (`PgShard*` / `ChShard*`) against real `postgres:16` and
//! `clickhouse/clickhouse-server` containers, through [`DockerCliActionExecutor`].
//!
//! The unit tests in `templated_exec/shard_tests.rs` check argv and SQL text against a scripted
//! runner. These tests run the same templates for real: `pg_dump` / `psql \copy`, the plpgsql
//! fence trigger, `ClickHouse` CHECK constraints, `ALTER … DELETE` with `mutations_sync`, and the
//! SQL hash predicate against [`shard_hash_bucket`] on negative and extreme keys.
//!
//! They need a local Docker daemon and pull images on first run, so they are `#[ignore]`d:
//!
//! ```text
//! cargo test -p parton --test shard_exec_docker_integration -- --ignored --test-threads=1
//! ```
//!
//! Each test starts a source and a destination container on a private network and removes both
//! (and the network) when it ends, pass or fail.

use std::collections::HashMap;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context};
use parton::{
    execute_container_action, shard_hash_bucket, ContainerActionKind, ContainerActionRequest,
    ContainerActionResponse, DockerCliActionExecutor, ShardKeyRangeParam, ShardTableRef,
    TemplatedExecId, TemplatedExecParams, TemplatedExecSpec,
};

const PG_IMAGE: &str = "postgres:16";
const CH_IMAGE: &str = "clickhouse/clickhouse-server:24.8";

const HASH: ShardKeyRangeParam = ShardKeyRangeParam::Hash {
    modulus: 4,
    remainder: 3,
};
const BOUNDS: ShardKeyRangeParam = ShardKeyRangeParam::Bounds { lo: -10, hi: 10 };

/// Fence trigger / constraint name Parton derives for [`HASH`].
const HASH_FENCE: &str = "nucleus_fence_h4_3";

/// Seeded keys: a run through zero plus the `i64` extremes, where a sign or overflow slip in the
/// modulo would show.
fn seed_keys() -> Vec<i64> {
    let mut keys: Vec<i64> = (-50..=50).collect();
    keys.extend([i64::MIN, i64::MIN + 1, i64::MAX]);
    keys.sort_unstable();
    keys
}

/// Whether `key` is in `range` by the Rust reference rule ([`shard_hash_bucket`] for hash).
fn in_range(range: ShardKeyRangeParam, key: i64) -> bool {
    match range {
        ShardKeyRangeParam::Hash { modulus, remainder } => {
            shard_hash_bucket(key, modulus) == Some(remainder)
        }
        ShardKeyRangeParam::Bounds { lo, hi } => (lo..=hi).contains(&key),
    }
}

/// Seeded keys inside `range`.
fn keys_in(range: ShardKeyRangeParam) -> Vec<i64> {
    seed_keys()
        .into_iter()
        .filter(|k| in_range(range, *k))
        .collect()
}

/// Seeded keys outside `range`.
fn keys_outside(range: ShardKeyRangeParam) -> Vec<i64> {
    seed_keys()
        .into_iter()
        .filter(|k| !in_range(range, *k))
        .collect()
}

/// A key above the seed (which stops at 50) in `HASH`: `51 % 4 == 3`.
const FRESH_IN_RANGE: i64 = 51;

/// A key above the seed outside `HASH`: `52 % 4 == 0`.
const FRESH_OUT_OF_RANGE: i64 = 52;

fn values_list(keys: &[i64]) -> String {
    keys.iter()
        .map(|k| format!("({k}, 'p{k}')"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_keys(stdout: &str) -> anyhow::Result<Vec<i64>> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| l.parse::<i64>().with_context(|| format!("key line {l:?}")))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Docker plumbing
// ---------------------------------------------------------------------------------------------

fn docker(args: &[&str]) -> anyhow::Result<Output> {
    Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("spawn docker")
}

/// Run `docker <args>` and return trimmed stdout, failing on a non-zero exit.
fn docker_ok(args: &[&str]) -> anyhow::Result<String> {
    let out = docker(args)?;
    if !out.status.success() {
        bail!(
            "docker {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Engine {
    Postgres,
    ClickHouse,
}

/// A source and a destination container on a private network, removed on drop.
struct Lab {
    engine: Engine,
    network: String,
    src: String,
    dst: String,
}

impl Lab {
    fn start(engine: Engine) -> anyhow::Result<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let tag = format!("parton-shard-it-{}-{nanos}", std::process::id());
        let lab = Self {
            engine,
            network: tag.clone(),
            src: format!("{tag}-src"),
            dst: format!("{tag}-dst"),
        };
        docker_ok(&["network", "create", &lab.network])?;
        for name in [&lab.src, &lab.dst] {
            lab.run_container(name)?;
        }
        for name in [&lab.src, &lab.dst] {
            lab.wait_ready(name)?;
        }
        Ok(lab)
    }

    fn run_container(&self, name: &str) -> anyhow::Result<()> {
        let mut args = vec!["run", "-d", "--name", name, "--network", &self.network];
        match self.engine {
            Engine::Postgres => args.extend([
                "-e",
                "POSTGRES_USER=nucleus",
                "-e",
                "POSTGRES_DB=nucleus",
                "-e",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                PG_IMAGE,
            ]),
            // Keep the passwordless `default` user reachable over the network: the templates
            // connect to the peer with `clickhouse-client -h` and `remote()` and send no password.
            Engine::ClickHouse => args.extend(["-e", "CLICKHOUSE_SKIP_USER_SETUP=1", CH_IMAGE]),
        }
        docker_ok(&args)?;
        Ok(())
    }

    /// Wait until the server answers a query over TCP from inside its own container. Postgres
    /// restarts once after `initdb`, so a socket-only probe can pass too early.
    fn wait_ready(&self, name: &str) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let probe = match self.engine {
                Engine::Postgres => docker(&[
                    "exec",
                    name,
                    "psql",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "nucleus",
                    "-d",
                    "nucleus",
                    "-c",
                    "SELECT 1",
                ])?,
                Engine::ClickHouse => {
                    docker(&["exec", name, "clickhouse-client", "-q", "SELECT 1"])?
                }
            };
            if probe.status.success() {
                return Ok(());
            }
            if Instant::now() > deadline {
                let logs = docker(&["logs", "--tail", "40", name])?;
                bail!(
                    "{name} not ready after 120s: {}{}",
                    String::from_utf8_lossy(&logs.stdout),
                    String::from_utf8_lossy(&logs.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Run SQL in `container` directly (not through Parton); returns the raw output.
    fn sql_output(&self, container: &str, sql: &str) -> anyhow::Result<Output> {
        match self.engine {
            Engine::Postgres => docker(&[
                "exec",
                container,
                "psql",
                "-U",
                "nucleus",
                "-d",
                "nucleus",
                "-X",
                "-q",
                "-A",
                "-t",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                sql,
            ]),
            Engine::ClickHouse => docker(&["exec", container, "clickhouse-client", "-q", sql]),
        }
    }

    /// Run SQL directly and return trimmed stdout, failing on error.
    fn sql(&self, container: &str, sql: &str) -> anyhow::Result<String> {
        let out = self.sql_output(container, sql)?;
        if !out.status.success() {
            bail!(
                "{sql:?} on {container} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// Run SQL directly that must fail; returns its stderr.
    fn sql_rejected(&self, container: &str, sql: &str) -> anyhow::Result<String> {
        let out = self.sql_output(container, sql)?;
        ensure!(
            !out.status.success(),
            "{sql:?} on {container} should have been rejected"
        );
        Ok(String::from_utf8_lossy(&out.stderr).to_string())
    }

    fn keys(&self, container: &str, table: &str, key: &str) -> anyhow::Result<Vec<i64>> {
        parse_keys(&self.sql(
            container,
            &format!("SELECT {key} FROM {table} ORDER BY {key}"),
        )?)
    }

    /// Run a shard template in the source container with the destination as peer.
    fn exec(
        &self,
        template: TemplatedExecId,
        table: ShardTableRef,
        range: Option<ShardKeyRangeParam>,
    ) -> anyhow::Result<ContainerActionResponse> {
        let request = templated_request(
            &self.src,
            TemplatedExecSpec {
                template,
                params: TemplatedExecParams {
                    primary_host: self.dst.clone(),
                    shard_table: Some(table),
                    key_range: range,
                    ..Default::default()
                },
            },
        );
        execute_container_action(&DockerCliActionExecutor, &request)
    }

    /// Like [`Lab::exec`], requiring success.
    fn exec_ok(
        &self,
        template: TemplatedExecId,
        table: ShardTableRef,
        range: Option<ShardKeyRangeParam>,
    ) -> anyhow::Result<ContainerActionResponse> {
        let resp = self.exec(template, table, range)?;
        ensure!(
            resp.success,
            "{} failed: {} {}",
            template.as_str(),
            resp.message,
            resp.payload
        );
        Ok(resp)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.src, &self.dst]);
        let _ = docker(&["network", "rm", &self.network]);
    }
}

fn templated_request(container_ref: &str, spec: TemplatedExecSpec) -> ContainerActionRequest {
    ContainerActionRequest {
        node_id: "node-it".to_string(),
        container_ref: container_ref.to_string(),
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
        labels: HashMap::new(),
        extra_hosts: vec![],
        network: None,
        diagnostic: None,
        wireguard_peer: None,
        grow_fs: None,
        templated_exec: Some(spec),
        expected_container_id: None,
    }
}

fn table_ref(schema: &str, table: &str, key_column: &str) -> ShardTableRef {
    ShardTableRef {
        schema: schema.into(),
        table: table.into(),
        key_column: key_column.into(),
    }
}

/// Run the catalog check and return what it found.
fn catalog(
    lab: &Lab,
    template: TemplatedExecId,
    table: ShardTableRef,
) -> anyhow::Result<(bool, String)> {
    let resp = lab.exec(template, table, None)?;
    let found = resp.payload["catalog"]
        .as_str()
        .with_context(|| format!("no catalog in {}", resp.payload))?
        .to_string();
    Ok((resp.success, found))
}

/// Digest on both sides must agree and count exactly the seeded keys in `range`.
fn assert_digest(
    lab: &Lab,
    template: TemplatedExecId,
    table: ShardTableRef,
    range: ShardKeyRangeParam,
) -> anyhow::Result<()> {
    let resp = lab.exec_ok(template, table, Some(range))?;
    let p = &resp.payload;
    ensure!(p["source"] == p["dest"], "digest mismatch after copy: {p}");
    ensure!(
        p["source"]["rows"].as_u64() == Some(keys_in(range).len() as u64),
        "digest rows {} != {} seeded keys in range",
        p["source"]["rows"],
        keys_in(range).len()
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Postgres
// ---------------------------------------------------------------------------------------------

fn pg_seed(lab: &Lab) -> anyhow::Result<()> {
    let keys = values_list(&seed_keys());
    lab.sql(
        &lab.src,
        &format!(
            "CREATE TABLE public.orders (id bigint NOT NULL PRIMARY KEY, payload text NOT NULL); \
             INSERT INTO public.orders VALUES {keys}; \
             CREATE TABLE public.events (k bigint NOT NULL, payload text NOT NULL); \
             INSERT INTO public.events VALUES {keys}; \
             CREATE TABLE public.nullable_key (id bigint, payload text); \
             CREATE TABLE public.text_key (id text NOT NULL, payload text);"
        ),
    )?;
    Ok(())
}

fn pg_catalog_checks(lab: &Lab) -> anyhow::Result<()> {
    let t = TemplatedExecId::PgShardCatalogCheck;
    for (table, column, want) in [
        ("orders", "id", "ok"),
        ("nullable_key", "id", "key_nullable"),
        ("text_key", "id", "key_not_integer"),
        ("orders", "nope", "column_missing"),
        ("missing", "id", "table_missing"),
    ] {
        let (ok, found) = catalog(lab, t, table_ref("public", table, column))?;
        ensure!(
            found == want,
            "{table}.{column}: catalog {found}, want {want}"
        );
        ensure!(ok == (want == "ok"), "{table}.{column}: success {ok}");
    }
    Ok(())
}

/// The fence trigger rejects every write that touches an in-range key and nothing else.
fn pg_fence_blocks_writes(lab: &Lab) -> anyhow::Result<()> {
    let inside = FRESH_IN_RANGE;
    let outside = FRESH_OUT_OF_RANGE;
    let moving = keys_in(HASH)[0];
    let staying = keys_outside(HASH)[0];
    for sql in [
        format!("INSERT INTO public.orders VALUES ({inside}, 'x')"),
        format!("UPDATE public.orders SET payload = 'x' WHERE id = {moving}"),
        format!("DELETE FROM public.orders WHERE id = {moving}"),
        format!("UPDATE public.orders SET id = {inside} WHERE id = {staying}"),
    ] {
        let err = lab.sql_rejected(&lab.src, &sql)?;
        ensure!(
            err.contains("nucleus shard fence"),
            "{sql:?} rejected for another reason: {err}"
        );
    }
    lab.sql(
        &lab.src,
        &format!(
            "INSERT INTO public.orders VALUES ({outside}, 'x'); \
             DELETE FROM public.orders WHERE id = {outside};"
        ),
    )?;
    Ok(())
}

fn pg_trigger_count(lab: &Lab, container: &str, name: &str) -> anyhow::Result<String> {
    lab.sql(
        container,
        &format!("SELECT count(*) FROM pg_trigger WHERE tgname = '{name}'"),
    )
}

#[test]
#[ignore = "needs docker; run with --ignored"]
fn pg_shard_hash_range_lifecycle() -> anyhow::Result<()> {
    let lab = Lab::start(Engine::Postgres)?;
    pg_seed(&lab)?;
    let orders = || table_ref("public", "orders", "id");

    pg_catalog_checks(&lab)?;

    lab.exec_ok(TemplatedExecId::PgShardFenceSet, orders(), Some(HASH))?;
    ensure!(pg_trigger_count(&lab, &lab.src, HASH_FENCE)? == "1");
    pg_fence_blocks_writes(&lab)?;

    // Destination table missing: schema dump, fence function, dumped trigger dropped, \copy.
    lab.exec_ok(TemplatedExecId::PgShardRangeCopy, orders(), Some(HASH))?;
    ensure!(
        pg_trigger_count(&lab, &lab.dst, HASH_FENCE)? == "0",
        "fence trigger came over with the schema dump"
    );
    ensure!(lab.keys(&lab.dst, "public.orders", "id")? == keys_in(HASH));
    // A second copy replaces the range instead of hitting the primary key.
    lab.exec_ok(TemplatedExecId::PgShardRangeCopy, orders(), Some(HASH))?;
    ensure!(
        lab.keys(&lab.dst, "public.orders", "id")? == keys_in(HASH),
        "SQL hash predicate disagrees with shard_hash_bucket"
    );

    assert_digest(&lab, TemplatedExecId::PgShardRangeDigest, orders(), HASH)?;

    let rows = lab.exec_ok(TemplatedExecId::PgShardTableRows, orders(), None)?;
    ensure!(rows.payload["rows"].as_u64() == Some(seed_keys().len() as u64));

    lab.exec_ok(TemplatedExecId::PgShardFenceLift, orders(), Some(HASH))?;
    ensure!(pg_trigger_count(&lab, &lab.src, HASH_FENCE)? == "0");
    let inside = FRESH_IN_RANGE;
    lab.sql(
        &lab.src,
        &format!(
            "INSERT INTO public.orders VALUES ({inside}, 'x'); \
             DELETE FROM public.orders WHERE id = {inside};"
        ),
    )?;

    lab.exec_ok(TemplatedExecId::PgShardFenceSet, orders(), Some(HASH))?;
    lab.exec_ok(
        TemplatedExecId::PgShardSourceRangeDelete,
        orders(),
        Some(HASH),
    )?;
    ensure!(lab.keys(&lab.src, "public.orders", "id")? == keys_outside(HASH));
    ensure!(pg_trigger_count(&lab, &lab.src, HASH_FENCE)? == "0");
    Ok(())
}

#[test]
#[ignore = "needs docker; run with --ignored"]
fn pg_shard_bounds_range_copy_and_digest() -> anyhow::Result<()> {
    let lab = Lab::start(Engine::Postgres)?;
    pg_seed(&lab)?;
    let events = || table_ref("public", "events", "k");

    lab.exec_ok(TemplatedExecId::PgShardRangeCopy, events(), Some(BOUNDS))?;
    ensure!(lab.keys(&lab.dst, "public.events", "k")? == keys_in(BOUNDS));
    assert_digest(&lab, TemplatedExecId::PgShardRangeDigest, events(), BOUNDS)?;

    lab.exec_ok(
        TemplatedExecId::PgShardSourceRangeDelete,
        events(),
        Some(BOUNDS),
    )?;
    ensure!(lab.keys(&lab.src, "public.events", "k")? == keys_outside(BOUNDS));
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// ClickHouse
// ---------------------------------------------------------------------------------------------

fn ch_seed(lab: &Lab) -> anyhow::Result<()> {
    let keys = values_list(&seed_keys());
    for sql in [
        "CREATE DATABASE shard_db".to_string(),
        "CREATE TABLE shard_db.orders (id Int64, payload String) ENGINE = MergeTree ORDER BY id"
            .to_string(),
        format!("INSERT INTO shard_db.orders VALUES {keys}"),
        "CREATE TABLE shard_db.events (k Int64, payload String) ENGINE = MergeTree ORDER BY k"
            .to_string(),
        format!("INSERT INTO shard_db.events VALUES {keys}"),
        "CREATE TABLE shard_db.nullable_key (id Nullable(Int64)) ENGINE = MergeTree ORDER BY tuple()"
            .to_string(),
        "CREATE TABLE shard_db.text_key (id String) ENGINE = MergeTree ORDER BY id".to_string(),
    ] {
        lab.sql(&lab.src, &sql)?;
    }
    Ok(())
}

fn ch_catalog_checks(lab: &Lab) -> anyhow::Result<()> {
    let t = TemplatedExecId::ChShardCatalogCheck;
    for (table, column, want) in [
        ("orders", "id", "ok"),
        ("nullable_key", "id", "key_nullable"),
        ("text_key", "id", "key_not_integer"),
        ("orders", "nope", "column_missing"),
        ("missing", "id", "table_missing"),
    ] {
        let (ok, found) = catalog(lab, t, table_ref("shard_db", table, column))?;
        ensure!(
            found == want,
            "{table}.{column}: catalog {found}, want {want}"
        );
        ensure!(ok == (want == "ok"), "{table}.{column}: success {ok}");
    }
    Ok(())
}

fn ch_has_fence(lab: &Lab, container: &str) -> anyhow::Result<bool> {
    let ddl = lab.sql(container, "SHOW CREATE TABLE shard_db.orders FORMAT TSVRaw")?;
    Ok(ddl.contains(HASH_FENCE))
}

/// The CHECK constraint rejects in-range inserts and lets the rest through.
fn ch_fence_blocks_inserts(lab: &Lab) -> anyhow::Result<()> {
    let inside = FRESH_IN_RANGE;
    let outside = FRESH_OUT_OF_RANGE;
    let err = lab.sql_rejected(
        &lab.src,
        &format!("INSERT INTO shard_db.orders VALUES ({inside}, 'x')"),
    )?;
    ensure!(
        err.contains(HASH_FENCE),
        "in-range insert rejected for another reason: {err}"
    );
    lab.sql(
        &lab.src,
        &format!("INSERT INTO shard_db.orders VALUES ({outside}, 'x')"),
    )?;
    lab.sql(
        &lab.src,
        &format!(
            "ALTER TABLE shard_db.orders DELETE WHERE id = {outside} SETTINGS mutations_sync = 2"
        ),
    )?;
    Ok(())
}

#[test]
#[ignore = "needs docker; run with --ignored"]
fn ch_shard_hash_range_lifecycle() -> anyhow::Result<()> {
    let lab = Lab::start(Engine::ClickHouse)?;
    ch_seed(&lab)?;
    let orders = || table_ref("shard_db", "orders", "id");

    ch_catalog_checks(&lab)?;

    lab.exec_ok(TemplatedExecId::ChShardFenceSet, orders(), Some(HASH))?;
    ensure!(ch_has_fence(&lab, &lab.src)?);
    ch_fence_blocks_inserts(&lab)?;

    // Destination table missing: SHOW CREATE TABLE replayed, its fence dropped, remote() insert.
    lab.exec_ok(TemplatedExecId::ChShardRangeCopy, orders(), Some(HASH))?;
    ensure!(
        !ch_has_fence(&lab, &lab.dst)?,
        "fence constraint came over with SHOW CREATE TABLE"
    );
    ensure!(lab.keys(&lab.dst, "shard_db.orders", "id")? == keys_in(HASH));
    // ClickHouse has no unique key: a second copy must clear the range first, not duplicate it.
    lab.exec_ok(TemplatedExecId::ChShardRangeCopy, orders(), Some(HASH))?;
    ensure!(
        lab.keys(&lab.dst, "shard_db.orders", "id")? == keys_in(HASH),
        "SQL hash predicate disagrees with shard_hash_bucket, or the copy duplicated rows"
    );

    assert_digest(&lab, TemplatedExecId::ChShardRangeDigest, orders(), HASH)?;

    let rows = lab.exec_ok(TemplatedExecId::ChShardTableRows, orders(), None)?;
    ensure!(rows.payload["rows"].as_u64() == Some(seed_keys().len() as u64));

    lab.exec_ok(TemplatedExecId::ChShardFenceLift, orders(), Some(HASH))?;
    ensure!(!ch_has_fence(&lab, &lab.src)?);
    let inside = FRESH_IN_RANGE;
    lab.sql(
        &lab.src,
        &format!("INSERT INTO shard_db.orders VALUES ({inside}, 'x')"),
    )?;
    lab.sql(
        &lab.src,
        &format!(
            "ALTER TABLE shard_db.orders DELETE WHERE id = {inside} SETTINGS mutations_sync = 2"
        ),
    )?;

    lab.exec_ok(TemplatedExecId::ChShardFenceSet, orders(), Some(HASH))?;
    lab.exec_ok(
        TemplatedExecId::ChShardSourceRangeDelete,
        orders(),
        Some(HASH),
    )?;
    // Read straight away, no polling: mutations_sync = 2 means the delete already finished.
    ensure!(lab.keys(&lab.src, "shard_db.orders", "id")? == keys_outside(HASH));
    ensure!(!ch_has_fence(&lab, &lab.src)?);
    Ok(())
}

#[test]
#[ignore = "needs docker; run with --ignored"]
fn ch_shard_bounds_range_copy_and_digest() -> anyhow::Result<()> {
    let lab = Lab::start(Engine::ClickHouse)?;
    ch_seed(&lab)?;
    let events = || table_ref("shard_db", "events", "k");

    lab.exec_ok(TemplatedExecId::ChShardRangeCopy, events(), Some(BOUNDS))?;
    ensure!(lab.keys(&lab.dst, "shard_db.events", "k")? == keys_in(BOUNDS));
    assert_digest(&lab, TemplatedExecId::ChShardRangeDigest, events(), BOUNDS)?;

    lab.exec_ok(
        TemplatedExecId::ChShardSourceRangeDelete,
        events(),
        Some(BOUNDS),
    )?;
    ensure!(lab.keys(&lab.src, "shard_db.events", "k")? == keys_outside(BOUNDS));
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Identifier rejection (no container needed)
// ---------------------------------------------------------------------------------------------

#[test]
fn shard_identifier_rejected_before_docker() {
    for template in [
        TemplatedExecId::PgShardRangeCopy,
        TemplatedExecId::ChShardRangeCopy,
    ] {
        for bad in [
            table_ref("public", "orders; DROP TABLE x", "id"),
            table_ref("public\"", "orders", "id"),
            table_ref("public", "orders", "1id"),
        ] {
            let request = templated_request(
                "no-such-container",
                TemplatedExecSpec {
                    template,
                    params: TemplatedExecParams {
                        primary_host: "peer".into(),
                        shard_table: Some(bad.clone()),
                        key_range: Some(HASH),
                        ..Default::default()
                    },
                },
            );
            let err = execute_container_action(&DockerCliActionExecutor, &request)
                .expect_err("invalid identifier must be rejected");
            assert!(
                !err.to_string().contains("docker"),
                "{bad:?} reached docker: {err}"
            );
        }
    }
}
