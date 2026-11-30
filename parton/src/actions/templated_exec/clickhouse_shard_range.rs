//! `ClickHouse` manifest-driven shard templates (`ChShard*`).
//!
//! Every step is a fixed `clickhouse-client -q <sql>` argv inside the source container.
//! Destination steps connect to the peer with `-h <host> --port <port>` (native protocol), and
//! the copy pushes rows with `INSERT INTO FUNCTION remote(…)`, like
//! [`TemplatedExecId::ChShardBulkCopy`](crate::TemplatedExecId::ChShardBulkCopy). `ClickHouse`
//! does not enforce unique keys, so the copy clears the destination range before inserting.

use super::super::types::{
    ShardEngine, ShardOp, ValidatedShardTarget, ValidatedTemplatedExecParams,
};
use super::runner::DockerCliRunner;
use super::shard_sql::{
    fence_name, ident_literal, parse_count, parse_digest, qualified_table, quote_ident,
    range_predicate, target_range, CatalogStatus, ShardRun,
};
use crate::ShardKeyRangeParam;

/// Key types whose every value fits `Int64`, so the hash predicate's `toInt64` never wraps.
const INTEGER_KEY_TYPES: &str = "'Int8', 'Int16', 'Int32', 'Int64', 'UInt8', 'UInt16', 'UInt32'";

/// Run one `ClickHouse` shard template.
pub(crate) fn run(
    op: ShardOp,
    container_ref: &str,
    params: &ValidatedTemplatedExecParams,
    target: &ValidatedShardTarget,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<ShardRun> {
    let ch = Client {
        container_ref,
        params,
    };
    let table = qualified_table(target);
    Ok(match op {
        ShardOp::CatalogCheck => {
            let out = runner.run(&ch.local(&catalog_sql(target)))?;
            match CatalogStatus::parse(&out.stdout) {
                Some(status) if out.status_success => ShardRun::Catalog(status),
                _ => ShardRun::Failed,
            }
        }
        ShardOp::TableRows => {
            let out = runner.run(&ch.local(&format!("SELECT count() FROM {table}")))?;
            match parse_count(&out.stdout) {
                Some(rows) if out.status_success => ShardRun::Rows(rows),
                _ => ShardRun::Failed,
            }
        }
        ShardOp::RangeDigest => {
            let sql = digest_sql(target, target_range(target)?);
            let src = runner.run(&ch.local(&sql))?;
            let Some(source) = parse_digest(&src.stdout).filter(|_| src.status_success) else {
                return Ok(ShardRun::Failed);
            };
            let dst = runner.run(&ch.peer(&sql))?;
            match parse_digest(&dst.stdout) {
                Some(dest) if dst.status_success => ShardRun::Digest { source, dest },
                _ => ShardRun::Failed,
            }
        }
        ShardOp::FenceSet => {
            let sql = fence_set_sql(target, target_range(target)?);
            done(runner.run(&ch.local(&sql))?.status_success)
        }
        ShardOp::FenceLift => {
            let sql = fence_lift_sql(target, target_range(target)?);
            done(runner.run(&ch.local(&sql))?.status_success)
        }
        ShardOp::SourceRangeDelete => {
            // Delete first, then drop the fence: CHECK constraints only gate inserts, so the
            // fence keeps rejecting new rows until the range is empty.
            let range = target_range(target)?;
            if !runner
                .run(&ch.local(&delete_range_sql(target, range)))?
                .status_success
            {
                return Ok(ShardRun::Failed);
            }
            done(
                runner
                    .run(&ch.local(&fence_lift_sql(target, range)))?
                    .status_success,
            )
        }
        ShardOp::RangeCopy => range_copy(&ch, target, target_range(target)?, runner)?,
    })
}

fn done(ok: bool) -> ShardRun {
    if ok {
        ShardRun::Done
    } else {
        ShardRun::Failed
    }
}

/// Create the destination table when missing, clear the range there, then push the source's
/// rows in the range.
fn range_copy(
    ch: &Client<'_>,
    target: &ValidatedShardTarget,
    range: ShardKeyRangeParam,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<ShardRun> {
    let table = qualified_table(target);
    let exists = runner.run(&ch.peer(&format!("EXISTS TABLE {table}")))?;
    if !exists.status_success {
        return Ok(ShardRun::Failed);
    }
    match exists.stdout.trim() {
        "1" => {}
        "0" => {
            if !create_dest_table(ch, target, range, runner)? {
                return Ok(ShardRun::Failed);
            }
        }
        _ => return Ok(ShardRun::Failed),
    }
    if !runner
        .run(&ch.peer(&delete_range_sql(target, range)))?
        .status_success
    {
        return Ok(ShardRun::Failed);
    }
    let insert = runner.run(&ch.local(&remote_insert_sql(ch.params, target, range)))?;
    Ok(done(insert.status_success))
}

/// Apply the source's `SHOW CREATE TABLE` on the destination as `CREATE TABLE IF NOT EXISTS`,
/// then drop this range's fence if the DDL carried it over.
fn create_dest_table(
    ch: &Client<'_>,
    target: &ValidatedShardTarget,
    range: ShardKeyRangeParam,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<bool> {
    let table = qualified_table(target);
    let show = runner.run(&ch.local(&format!("SHOW CREATE TABLE {table} FORMAT TSVRaw")))?;
    if !show.status_success {
        return Ok(false);
    }
    let Some(ddl) = create_if_not_exists(&show.stdout) else {
        return Ok(false);
    };
    let db = format!(
        "CREATE DATABASE IF NOT EXISTS {}",
        quote_ident(&target.schema)
    );
    for sql in [db, ddl, fence_lift_sql(target, range)] {
        if !runner.run(&ch.peer(&sql))?.status_success {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Turn `CREATE TABLE …` into `CREATE TABLE IF NOT EXISTS …`; `None` for any other statement.
fn create_if_not_exists(ddl: &str) -> Option<String> {
    let rest = ddl.trim().strip_prefix("CREATE TABLE ")?;
    if rest.starts_with("IF NOT EXISTS ") {
        return Some(format!("CREATE TABLE {rest}"));
    }
    Some(format!("CREATE TABLE IF NOT EXISTS {rest}"))
}

/// The first catalog difference as one word, or `ok`.
fn catalog_sql(target: &ValidatedShardTarget) -> String {
    let d = ident_literal(&target.schema);
    let t = ident_literal(&target.table);
    let k = ident_literal(&target.key_column);
    let col = format!("FROM system.columns WHERE database = {d} AND table = {t} AND name = {k}");
    format!(
        "SELECT multiIf(\
(SELECT count() FROM system.tables WHERE database = {d} AND name = {t}) = 0, 'table_missing', \
(SELECT count() {col}) = 0, 'column_missing', \
(SELECT count() {col} AND startsWith(type, 'Nullable(')) > 0, 'key_nullable', \
(SELECT count() {col} AND type IN ({INTEGER_KEY_TYPES})) = 0, 'key_not_integer', \
'ok')"
    )
}

/// `rows<TAB>checksum`; `sum` over `UInt64` wraps at 2^64.
fn digest_sql(target: &ValidatedShardTarget, range: ShardKeyRangeParam) -> String {
    format!(
        "SELECT count(), sum(intHash64({})) FROM {} WHERE {}",
        quote_ident(&target.key_column),
        qualified_table(target),
        range_predicate(ShardEngine::ClickHouse, &target.key_column, range)
    )
}

fn fence_set_sql(target: &ValidatedShardTarget, range: ShardKeyRangeParam) -> String {
    format!(
        "ALTER TABLE {} ADD CONSTRAINT IF NOT EXISTS {} CHECK NOT ({})",
        qualified_table(target),
        fence_name(range),
        range_predicate(ShardEngine::ClickHouse, &target.key_column, range)
    )
}

fn fence_lift_sql(target: &ValidatedShardTarget, range: ShardKeyRangeParam) -> String {
    format!(
        "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {}",
        qualified_table(target),
        fence_name(range)
    )
}

/// Synchronous mutation, so the next step sees the range empty.
fn delete_range_sql(target: &ValidatedShardTarget, range: ShardKeyRangeParam) -> String {
    format!(
        "ALTER TABLE {} DELETE WHERE {} SETTINGS mutations_sync = 2",
        qualified_table(target),
        range_predicate(ShardEngine::ClickHouse, &target.key_column, range)
    )
}

fn remote_insert_sql(
    params: &ValidatedTemplatedExecParams,
    target: &ValidatedShardTarget,
    range: ShardKeyRangeParam,
) -> String {
    format!(
        "INSERT INTO FUNCTION remote('{}:{}', {}, {}) SELECT * FROM {} WHERE {}",
        params.primary_host,
        params.primary_port,
        ident_literal(&target.schema),
        ident_literal(&target.table),
        qualified_table(target),
        range_predicate(ShardEngine::ClickHouse, &target.key_column, range)
    )
}

/// `clickhouse-client` argv builders for one container.
struct Client<'a> {
    container_ref: &'a str,
    params: &'a ValidatedTemplatedExecParams,
}

impl Client<'_> {
    fn local(&self, sql: &str) -> Vec<String> {
        vec![
            "exec".into(),
            self.container_ref.into(),
            "clickhouse-client".into(),
            "-q".into(),
            sql.into(),
        ]
    }

    fn peer(&self, sql: &str) -> Vec<String> {
        vec![
            "exec".into(),
            self.container_ref.into(),
            "clickhouse-client".into(),
            "-h".into(),
            self.params.primary_host.clone(),
            "--port".into(),
            self.params.primary_port.to_string(),
            "-q".into(),
            sql.into(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> ValidatedShardTarget {
        ValidatedShardTarget {
            schema: "analytics".into(),
            table: "events".into(),
            key_column: "user_id".into(),
            range: Some(BOUNDS),
        }
    }

    const BOUNDS: ShardKeyRangeParam = ShardKeyRangeParam::Bounds { lo: 100, hi: 199 };

    #[test]
    fn catalog_sql_reads_system_columns() {
        let sql = catalog_sql(&target());
        assert!(sql.contains("system.tables WHERE database = 'analytics' AND name = 'events'"));
        assert!(sql.contains("AND name = 'user_id'"));
        assert!(sql.contains("startsWith(type, 'Nullable(')"));
        assert!(sql.contains("'UInt32'") && !sql.contains("'UInt64'"));
    }

    #[test]
    fn digest_sql_sums_int_hash() {
        assert_eq!(
            digest_sql(&target(), BOUNDS),
            r#"SELECT count(), sum(intHash64("user_id")) FROM "analytics"."events" WHERE "user_id" BETWEEN 100 AND 199"#
        );
    }

    #[test]
    fn fence_is_negated_check_constraint() {
        assert_eq!(
            fence_set_sql(&target(), BOUNDS),
            r#"ALTER TABLE "analytics"."events" ADD CONSTRAINT IF NOT EXISTS nucleus_fence_b100_199 CHECK NOT ("user_id" BETWEEN 100 AND 199)"#
        );
        assert_eq!(
            fence_lift_sql(&target(), BOUNDS),
            r#"ALTER TABLE "analytics"."events" DROP CONSTRAINT IF EXISTS nucleus_fence_b100_199"#
        );
    }

    #[test]
    fn delete_is_synchronous() {
        assert!(delete_range_sql(&target(), BOUNDS).ends_with("SETTINGS mutations_sync = 2"));
    }

    #[test]
    fn create_if_not_exists_rewrites_only_create_table() {
        assert_eq!(
            create_if_not_exists("CREATE TABLE analytics.events\n(\n `user_id` Int64\n)\nENGINE = MergeTree"),
            Some("CREATE TABLE IF NOT EXISTS analytics.events\n(\n `user_id` Int64\n)\nENGINE = MergeTree".into())
        );
        assert_eq!(
            create_if_not_exists("CREATE TABLE IF NOT EXISTS a.b (x Int8) ENGINE = Log"),
            Some("CREATE TABLE IF NOT EXISTS a.b (x Int8) ENGINE = Log".into())
        );
        assert_eq!(create_if_not_exists("CREATE VIEW a.b AS SELECT 1"), None);
        assert_eq!(create_if_not_exists(""), None);
    }
}
