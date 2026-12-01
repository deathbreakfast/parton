//! Postgres manifest-driven shard templates (`PgShard*`).
//!
//! Every step is a fixed `psql` / `pg_dump` argv inside the source container; statements built
//! by [`shard_sql`](super::shard_sql) travel as one `-c` argument, with no shell in between.
//! Destination steps connect to the peer with `psql -h <host> -p <port>`, like
//! [`TemplatedExecId::PgShardBulkCopy`](crate::TemplatedExecId::PgShardBulkCopy).

use super::super::types::{
    ShardEngine, ShardOp, ValidatedShardTarget, ValidatedTemplatedExecParams,
};
use super::runner::DockerCliRunner;
use super::shard_sql::{
    fence_name, ident_literal, parse_count, parse_digest, qualified_table, quote_ident,
    range_predicate, target_range, CatalogStatus, ShardRun,
};
use crate::ShardKeyRangeParam;

/// Database name inside the Postgres image (same as the lab templates).
const DB: &str = "nucleus";

/// Shared trigger function a fence trigger calls, created in the table's schema.
///
/// Trigger arguments: key column, `hash` or `bounds`, then modulus and remainder or lo and hi.
/// It rejects a row when its new key (insert, update) or old key (update, delete) is in range.
/// The `CASE` sits in parentheses: plpgsql ends an `IF` condition at the first `THEN` outside
/// them, which would otherwise be the `WHEN … THEN` inside the `CASE`.
fn fence_function_sql(schema: &str) -> String {
    let schema = quote_ident(schema);
    format!(
        r"CREATE OR REPLACE FUNCTION {schema}.nucleus_shard_fence() RETURNS trigger LANGUAGE plpgsql AS $fn$
DECLARE
  keys bigint[] := ARRAY[]::bigint[];
  k bigint;
  a bigint := TG_ARGV[2]::bigint;
  b bigint := TG_ARGV[3]::bigint;
BEGIN
  IF TG_OP <> 'DELETE' THEN keys := keys || (to_jsonb(NEW) ->> TG_ARGV[0])::bigint; END IF;
  IF TG_OP <> 'INSERT' THEN keys := keys || (to_jsonb(OLD) ->> TG_ARGV[0])::bigint; END IF;
  FOREACH k IN ARRAY keys LOOP
    IF k IS NOT NULL AND (CASE TG_ARGV[1]
         WHEN 'hash' THEN ((k % a) + a) % a = b
         ELSE k BETWEEN a AND b
       END) THEN
      RAISE EXCEPTION 'nucleus shard fence: key % of %.% is in a moving or moved range', k, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'check_violation';
    END IF;
  END LOOP;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END
$fn$"
    )
}

/// Run one Postgres shard template.
pub(crate) fn run(
    op: ShardOp,
    container_ref: &str,
    params: &ValidatedTemplatedExecParams,
    target: &ValidatedShardTarget,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<ShardRun> {
    let psql = Psql {
        container_ref,
        params,
    };
    let table = qualified_table(target);
    Ok(match op {
        ShardOp::CatalogCheck => {
            let out = runner.run(&psql.local(&["-c", &catalog_sql(target)]))?;
            match CatalogStatus::parse(&out.stdout) {
                Some(status) if out.status_success => ShardRun::Catalog(status),
                _ => ShardRun::Failed,
            }
        }
        ShardOp::TableRows => {
            let sql = format!("SELECT count(*) FROM {table}");
            let out = runner.run(&psql.local(&["-c", &sql]))?;
            match parse_count(&out.stdout) {
                Some(rows) if out.status_success => ShardRun::Rows(rows),
                _ => ShardRun::Failed,
            }
        }
        ShardOp::RangeDigest => {
            let sql = digest_sql(target, target_range(target)?);
            let src = runner.run(&psql.local(&["-c", &sql]))?;
            let Some(source) = parse_digest(&src.stdout).filter(|_| src.status_success) else {
                return Ok(ShardRun::Failed);
            };
            let dst = runner.run(&psql.peer(&["-c", &sql]))?;
            match parse_digest(&dst.stdout) {
                Some(dest) if dst.status_success => ShardRun::Digest { source, dest },
                _ => ShardRun::Failed,
            }
        }
        ShardOp::FenceSet => {
            let sql = fence_set_sql(target, target_range(target)?);
            done(runner.run(&psql.local(&["-c", &sql]))?.status_success)
        }
        ShardOp::FenceLift => {
            let name = fence_name(target_range(target)?);
            let sql = format!("DROP TRIGGER IF EXISTS {name} ON {table}");
            done(runner.run(&psql.local(&["-c", &sql]))?.status_success)
        }
        ShardOp::SourceRangeDelete => {
            let sql = source_delete_sql(target, target_range(target)?);
            done(runner.run(&psql.local(&["-c", &sql]))?.status_success)
        }
        ShardOp::RangeCopy => range_copy(&psql, target, target_range(target)?, runner)?,
    })
}

fn done(ok: bool) -> ShardRun {
    if ok {
        ShardRun::Done
    } else {
        ShardRun::Failed
    }
}

/// Destination table from `pg_dump --schema-only` when missing, then replace the range's rows.
///
/// The range moves through a file in the source container: streaming `COPY TO STDOUT` straight
/// into the destination would commit a short copy if the source side failed partway.
fn range_copy(
    psql: &Psql<'_>,
    target: &ValidatedShardTarget,
    range: ShardKeyRangeParam,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<ShardRun> {
    let table = qualified_table(target);
    let pred = range_predicate(ShardEngine::Postgres, &target.key_column, range);
    let (schema_path, data_path) = temp_paths(target);

    let exists_sql = format!(
        "SELECT to_regclass('{}') IS NOT NULL",
        table.replace('\'', "''")
    );
    let exists = runner.run(&psql.peer(&["-c", &exists_sql]))?;
    if !exists.status_success {
        return Ok(ShardRun::Failed);
    }
    let result = match exists.stdout.trim() {
        "t" => copy_rows(psql, &table, &pred, &data_path, runner),
        "f" => create_dest_table(psql, target, range, &schema_path, runner).and_then(|created| {
            if created {
                copy_rows(psql, &table, &pred, &data_path, runner)
            } else {
                Ok(false)
            }
        }),
        _ => Ok(false),
    };
    // Best effort: a leftover file is overwritten on the next run.
    let _ = runner.run(&psql.rm(&[&schema_path, &data_path]));
    Ok(done(result?))
}

/// Create the schema and the shared fence function on the destination, apply the source's
/// schema dump in one transaction, then drop this range's fence trigger if the dump carried it
/// over. The function has to exist first, or a dumped fence trigger fails to apply.
fn create_dest_table(
    psql: &Psql<'_>,
    target: &ValidatedShardTarget,
    range: ShardKeyRangeParam,
    schema_path: &str,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<bool> {
    let prep = format!(
        "CREATE SCHEMA IF NOT EXISTS {}; {}",
        quote_ident(&target.schema),
        fence_function_sql(&target.schema)
    );
    if !runner.run(&psql.peer(&["-c", &prep]))?.status_success {
        return Ok(false);
    }
    if !runner
        .run(&psql.pg_dump_schema(target, schema_path))?
        .status_success
    {
        return Ok(false);
    }
    if !runner
        .run(&psql.peer(&["-1", "-f", schema_path]))?
        .status_success
    {
        return Ok(false);
    }
    let drop_fence = format!(
        "DROP TRIGGER IF EXISTS {} ON {}",
        fence_name(range),
        qualified_table(target)
    );
    Ok(runner.run(&psql.peer(&["-c", &drop_fence]))?.status_success)
}

/// Dump the range to a file, then delete and reload it on the destination in one transaction.
fn copy_rows(
    psql: &Psql<'_>,
    table: &str,
    pred: &str,
    data_path: &str,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<bool> {
    let out = format!("\\copy (SELECT * FROM {table} WHERE {pred}) TO '{data_path}'");
    if !runner.run(&psql.local(&["-c", &out]))?.status_success {
        return Ok(false);
    }
    let delete = format!("DELETE FROM {table} WHERE {pred}");
    let load = format!("\\copy {table} FROM '{data_path}'");
    Ok(runner
        .run(&psql.peer(&["-1", "-c", &delete, "-c", &load]))?
        .status_success)
}

/// Temp files in the source container, one pair per table.
fn temp_paths(target: &ValidatedShardTarget) -> (String, String) {
    let base = format!("/tmp/parton_shard_{}_{}", target.schema, target.table);
    (format!("{base}.schema.sql"), format!("{base}.copy"))
}

/// The first catalog difference as one word, or `ok`.
fn catalog_sql(target: &ValidatedShardTarget) -> String {
    let s = ident_literal(&target.schema);
    let t = ident_literal(&target.table);
    let k = ident_literal(&target.key_column);
    let col = format!(
        "FROM information_schema.columns WHERE table_schema = {s} AND table_name = {t} AND column_name = {k}"
    );
    format!(
        "SELECT CASE \
WHEN NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = {s} AND table_name = {t}) THEN 'table_missing' \
WHEN NOT EXISTS (SELECT 1 {col}) THEN 'column_missing' \
WHEN EXISTS (SELECT 1 {col} AND is_nullable = 'YES') THEN 'key_nullable' \
WHEN NOT EXISTS (SELECT 1 {col} AND data_type IN ('smallint', 'integer', 'bigint')) THEN 'key_not_integer' \
ELSE 'ok' END"
    )
}

/// `rows checksum`, where the checksum is the sum of `hashint8extended(key, 0)` as `numeric`.
fn digest_sql(target: &ValidatedShardTarget, range: ShardKeyRangeParam) -> String {
    let k = quote_ident(&target.key_column);
    format!(
        "SELECT count(*) || ' ' || coalesce(sum(hashint8extended(({k})::bigint, 0)::numeric), 0) FROM {} WHERE {}",
        qualified_table(target),
        range_predicate(ShardEngine::Postgres, &target.key_column, range)
    )
}

/// Replace the fence function and this range's trigger in one transaction.
fn fence_set_sql(target: &ValidatedShardTarget, range: ShardKeyRangeParam) -> String {
    let name = fence_name(range);
    let table = qualified_table(target);
    let (kind, a, b) = match range {
        ShardKeyRangeParam::Hash { modulus, remainder } => {
            ("hash", i64::from(modulus), i64::from(remainder))
        }
        ShardKeyRangeParam::Bounds { lo, hi } => ("bounds", lo, hi),
    };
    format!(
        "BEGIN; {func}; DROP TRIGGER IF EXISTS {name} ON {table}; \
CREATE TRIGGER {name} BEFORE INSERT OR UPDATE OR DELETE ON {table} FOR EACH ROW \
EXECUTE FUNCTION {schema}.nucleus_shard_fence('{key}', '{kind}', '{a}', '{b}'); COMMIT;",
        func = fence_function_sql(&target.schema),
        schema = quote_ident(&target.schema),
        key = target.key_column,
    )
}

/// Drop the fence, then delete the range, in one transaction. `DROP TRIGGER` locks the table
/// until commit, so no write lands between the two.
fn source_delete_sql(target: &ValidatedShardTarget, range: ShardKeyRangeParam) -> String {
    let table = qualified_table(target);
    format!(
        "BEGIN; DROP TRIGGER IF EXISTS {name} ON {table}; DELETE FROM {table} WHERE {pred}; COMMIT;",
        name = fence_name(range),
        pred = range_predicate(ShardEngine::Postgres, &target.key_column, range)
    )
}

/// `psql` / `pg_dump` argv builders for one container.
struct Psql<'a> {
    container_ref: &'a str,
    params: &'a ValidatedTemplatedExecParams,
}

impl Psql<'_> {
    fn base(&self, peer: bool) -> Vec<String> {
        let mut argv: Vec<String> = vec!["exec".into(), self.container_ref.into(), "psql".into()];
        if peer {
            argv.extend([
                "-h".into(),
                self.params.primary_host.clone(),
                "-p".into(),
                self.params.primary_port.to_string(),
            ]);
        }
        argv.extend(
            [
                "-U",
                self.params.user.as_str(),
                "-d",
                DB,
                "-X",
                "-q",
                "-A",
                "-t",
                "-v",
                "ON_ERROR_STOP=1",
            ]
            .map(String::from),
        );
        argv
    }

    /// `psql` against this container's server.
    fn local(&self, args: &[&str]) -> Vec<String> {
        let mut argv = self.base(false);
        argv.extend(args.iter().map(|a| (*a).to_string()));
        argv
    }

    /// `psql -h <dest> -p <port>` from this container.
    fn peer(&self, args: &[&str]) -> Vec<String> {
        let mut argv = self.base(true);
        argv.extend(args.iter().map(|a| (*a).to_string()));
        argv
    }

    fn pg_dump_schema(&self, target: &ValidatedShardTarget, path: &str) -> Vec<String> {
        vec![
            "exec".into(),
            self.container_ref.into(),
            "pg_dump".into(),
            "-U".into(),
            self.params.user.clone(),
            "-d".into(),
            DB.into(),
            "--schema-only".into(),
            "--no-owner".into(),
            "--no-privileges".into(),
            "-t".into(),
            qualified_table(target),
            "-f".into(),
            path.into(),
        ]
    }

    fn rm(&self, paths: &[&str]) -> Vec<String> {
        let mut argv: Vec<String> = vec![
            "exec".into(),
            self.container_ref.into(),
            "rm".into(),
            "-f".into(),
        ];
        argv.extend(paths.iter().map(|p| (*p).to_string()));
        argv
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(range: Option<ShardKeyRangeParam>) -> ValidatedShardTarget {
        ValidatedShardTarget {
            schema: "billing".into(),
            table: "invoices".into(),
            key_column: "tenant_id".into(),
            range,
        }
    }

    const HASH: ShardKeyRangeParam = ShardKeyRangeParam::Hash {
        modulus: 4,
        remainder: 1,
    };

    #[test]
    fn catalog_sql_checks_table_column_nullability_and_type() {
        let sql = catalog_sql(&target(None));
        assert!(sql.contains("table_schema = 'billing' AND table_name = 'invoices'"));
        assert!(sql.contains("column_name = 'tenant_id'"));
        for word in [
            "table_missing",
            "column_missing",
            "key_nullable",
            "key_not_integer",
        ] {
            assert!(sql.contains(word), "{word}");
        }
        assert!(sql.contains("'smallint', 'integer', 'bigint'"));
    }

    #[test]
    fn digest_sql_sums_key_hashes_over_range() {
        let sql = digest_sql(&target(Some(HASH)), HASH);
        assert!(sql.contains(r#"hashint8extended(("tenant_id")::bigint, 0)"#));
        assert!(sql.contains(
            r#"FROM "billing"."invoices" WHERE ((("tenant_id")::bigint % 4) + 4) % 4 = 1"#
        ));
    }

    #[test]
    fn fence_set_replaces_trigger_in_one_transaction() {
        let sql = fence_set_sql(&target(Some(HASH)), HASH);
        assert!(
            sql.starts_with("BEGIN; CREATE OR REPLACE FUNCTION \"billing\".nucleus_shard_fence()")
        );
        assert!(
            sql.contains(r#"DROP TRIGGER IF EXISTS nucleus_fence_h4_1 ON "billing"."invoices""#)
        );
        assert!(sql.contains("BEFORE INSERT OR UPDATE OR DELETE"));
        assert!(sql.contains("nucleus_shard_fence('tenant_id', 'hash', '4', '1')"));
        assert!(sql.ends_with("COMMIT;"));
        let bounds = ShardKeyRangeParam::Bounds { lo: -10, hi: 10 };
        let sql = fence_set_sql(&target(Some(bounds)), bounds);
        assert!(sql.contains("nucleus_fence_bn10_10"));
        assert!(sql.contains("nucleus_shard_fence('tenant_id', 'bounds', '-10', '10')"));
    }

    #[test]
    fn fence_function_matches_hash_rule() {
        let f = fence_function_sql("billing");
        assert!(f.contains("WHEN 'hash' THEN ((k % a) + a) % a = b"));
        assert!(f.contains("ELSE k BETWEEN a AND b"));
        assert!(f.contains("AND (CASE TG_ARGV[1]") && f.contains("END) THEN"));
        assert!(f.contains("TG_OP <> 'DELETE'") && f.contains("TG_OP <> 'INSERT'"));
    }

    #[test]
    fn source_delete_drops_fence_before_delete() {
        let sql = source_delete_sql(&target(Some(HASH)), HASH);
        let drop = sql
            .find("DROP TRIGGER IF EXISTS nucleus_fence_h4_1")
            .expect("drop");
        let delete = sql.find("DELETE FROM").expect("delete");
        assert!(sql.starts_with("BEGIN;") && sql.ends_with("COMMIT;"));
        assert!(drop < delete);
    }

    #[test]
    fn temp_paths_are_per_table() {
        let (schema, data) = temp_paths(&target(None));
        assert_eq!(schema, "/tmp/parton_shard_billing_invoices.schema.sql");
        assert_eq!(data, "/tmp/parton_shard_billing_invoices.copy");
    }
}
