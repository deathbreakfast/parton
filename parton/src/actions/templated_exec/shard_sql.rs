//! Shared SQL pieces and the dispatcher for the manifest-driven shard templates.
//!
//! Every identifier reaching these builders was checked by
//! [`ValidatedShardTarget::new`](crate::actions::types::ValidatedShardTarget) against
//! `[A-Za-z_][A-Za-z0-9_]{0,62}`, and every number comes from a typed field, so the SQL is built
//! from fixed text, quoted identifiers and integer literals only. Statements go to `psql -c` /
//! `clickhouse-client -q` as one argv entry each; no shell parses them.

use super::super::types::{
    ShardEngine, ShardKeyRangeParam, TemplatedExecId, ValidatedShardTarget,
    ValidatedTemplatedExecParams,
};
use super::clickhouse_shard_range;
use super::postgres_shard_range;
use super::registry::classify_promote_outcome;
use super::runner::DockerCliRunner;

/// Rows and key checksum for one side of a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RangeDigest {
    pub rows: u64,
    pub key_checksum: u64,
}

impl RangeDigest {
    fn to_json(self) -> serde_json::Value {
        serde_json::json!({ "rows": self.rows, "key_checksum": self.key_checksum })
    }
}

/// What the catalog check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatalogStatus {
    Ok,
    TableMissing,
    ColumnMissing,
    KeyNullable,
    KeyNotInteger,
}

impl CatalogStatus {
    /// Parse the single word the catalog query prints; `None` for anything else.
    pub(crate) fn parse(stdout: &str) -> Option<Self> {
        Some(match stdout.trim() {
            "ok" => Self::Ok,
            "table_missing" => Self::TableMissing,
            "column_missing" => Self::ColumnMissing,
            "key_nullable" => Self::KeyNullable,
            "key_not_integer" => Self::KeyNotInteger,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::TableMissing => "table_missing",
            Self::ColumnMissing => "column_missing",
            Self::KeyNullable => "key_nullable",
            Self::KeyNotInteger => "key_not_integer",
        }
    }

    fn mismatch_message(self, engine: ShardEngine) -> &'static str {
        match (engine, self) {
            (_, Self::Ok) => "catalog ok",
            (ShardEngine::Postgres, Self::TableMissing) => {
                "pg_shard_catalog_check catalog_mismatch: table_missing"
            }
            (ShardEngine::Postgres, Self::ColumnMissing) => {
                "pg_shard_catalog_check catalog_mismatch: column_missing"
            }
            (ShardEngine::Postgres, Self::KeyNullable) => {
                "pg_shard_catalog_check catalog_mismatch: key_nullable"
            }
            (ShardEngine::Postgres, Self::KeyNotInteger) => {
                "pg_shard_catalog_check catalog_mismatch: key_not_integer"
            }
            (ShardEngine::ClickHouse, Self::TableMissing) => {
                "ch_shard_catalog_check catalog_mismatch: table_missing"
            }
            (ShardEngine::ClickHouse, Self::ColumnMissing) => {
                "ch_shard_catalog_check catalog_mismatch: column_missing"
            }
            (ShardEngine::ClickHouse, Self::KeyNullable) => {
                "ch_shard_catalog_check catalog_mismatch: key_nullable"
            }
            (ShardEngine::ClickHouse, Self::KeyNotInteger) => {
                "ch_shard_catalog_check catalog_mismatch: key_not_integer"
            }
        }
    }
}

/// Result of one shard template run, before it becomes a response.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum ShardRun {
    /// Every step exited 0 (copy, fence set / lift, source delete).
    Done,
    /// A step failed or printed something unparseable.
    Failed,
    /// The catalog query answered.
    Catalog(CatalogStatus),
    /// Whole-table row count.
    Rows(u64),
    /// Range digest on this member and on the destination peer.
    Digest {
        source: RangeDigest,
        dest: RangeDigest,
    },
}

/// Run a shard template and turn its result into `(success, message, payload)`.
///
/// # Errors
///
/// `shard_table_missing` when validation left no target (not reachable through
/// [`validate_for`](crate::TemplatedExecParams::validate_for)), or a docker spawn failure.
pub(crate) fn run_shard_exec(
    container_ref: &str,
    template: TemplatedExecId,
    params: &ValidatedTemplatedExecParams,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<(bool, &'static str, serde_json::Value)> {
    let (engine, op) = template
        .shard_exec()
        .ok_or_else(|| anyhow::anyhow!("not a shard template"))?;
    let target = params
        .shard
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("shard_table_missing"))?;
    let run = match engine {
        ShardEngine::Postgres => {
            postgres_shard_range::run(op, container_ref, params, target, runner)?
        }
        ShardEngine::ClickHouse => {
            clickhouse_shard_range::run(op, container_ref, params, target, runner)?
        }
    };
    let mut payload = serde_json::json!({ "template": template.as_str() });
    let ok = match run {
        ShardRun::Done => true,
        ShardRun::Failed => false,
        ShardRun::Catalog(status) => {
            payload["catalog"] = status.as_str().into();
            if status != CatalogStatus::Ok {
                payload["status_success"] = false.into();
                return Ok((false, status.mismatch_message(engine), payload));
            }
            true
        }
        ShardRun::Rows(rows) => {
            payload["rows"] = rows.into();
            true
        }
        ShardRun::Digest { source, dest } => {
            payload["source"] = source.to_json();
            payload["dest"] = dest.to_json();
            true
        }
    };
    payload["status_success"] = ok.into();
    let (success, message) = classify_promote_outcome(template, ok, "");
    Ok((success, message, payload))
}

/// `"name"`. Both engines accept double-quoted identifiers.
pub(crate) fn quote_ident(ident: &str) -> String {
    format!("\"{ident}\"")
}

/// `"schema"."table"`.
pub(crate) fn qualified_table(target: &ValidatedShardTarget) -> String {
    format!(
        "{}.{}",
        quote_ident(&target.schema),
        quote_ident(&target.table)
    )
}

/// `'text'` for a validated identifier used as a string literal (catalog lookups).
pub(crate) fn ident_literal(ident: &str) -> String {
    format!("'{ident}'")
}

/// SQL predicate selecting the rows of `range` by the quoted key column.
///
/// Hash ranges evaluate `((key % m) + m) % m = r` in 64-bit signed arithmetic, the rule
/// [`shard_hash_bucket`](crate::shard_hash_bucket) documents.
pub(crate) fn range_predicate(
    engine: ShardEngine,
    key_column: &str,
    range: ShardKeyRangeParam,
) -> String {
    let k = quote_ident(key_column);
    match range {
        ShardKeyRangeParam::Hash { modulus, remainder } => match engine {
            ShardEngine::Postgres => {
                format!("((({k})::bigint % {modulus}) + {modulus}) % {modulus} = {remainder}")
            }
            ShardEngine::ClickHouse => format!(
                "((toInt64({k}) % toInt64({modulus})) + toInt64({modulus})) % toInt64({modulus}) = {remainder}"
            ),
        },
        ShardKeyRangeParam::Bounds { lo, hi } => format!("{k} BETWEEN {lo} AND {hi}"),
    }
}

/// Fence trigger / constraint name for `range`: `nucleus_fence_h<m>_<r>` or
/// `nucleus_fence_b<lo>_<hi>`, with `n` in place of a minus sign. At most 56 characters.
pub(crate) fn fence_name(range: ShardKeyRangeParam) -> String {
    fn signed(v: i64) -> String {
        if v < 0 {
            format!("n{}", v.unsigned_abs())
        } else {
            v.to_string()
        }
    }
    match range {
        ShardKeyRangeParam::Hash { modulus, remainder } => {
            format!("nucleus_fence_h{modulus}_{remainder}")
        }
        ShardKeyRangeParam::Bounds { lo, hi } => {
            format!("nucleus_fence_b{}_{}", signed(lo), signed(hi))
        }
    }
}

/// The range a validated target carries.
///
/// # Errors
///
/// `key_range_missing` (validation requires a range for every template that calls this).
pub(crate) fn target_range(target: &ValidatedShardTarget) -> anyhow::Result<ShardKeyRangeParam> {
    target
        .range
        .ok_or_else(|| anyhow::anyhow!("key_range_missing"))
}

/// One unsigned count on its own (`count(*)` output).
pub(crate) fn parse_count(stdout: &str) -> Option<u64> {
    stdout.trim().parse().ok()
}

/// `rows checksum` separated by whitespace. The checksum may be any integer (Postgres sums
/// signed hashes as `numeric`); it is reduced mod 2^64.
pub(crate) fn parse_digest(stdout: &str) -> Option<RangeDigest> {
    let mut parts = stdout.split_whitespace();
    let rows = parts.next()?.parse().ok()?;
    let sum: i128 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let key_checksum = u64::try_from(sum.rem_euclid(1_i128 << 64)).ok()?;
    Some(RangeDigest { rows, key_checksum })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_predicate_uses_non_negative_modulo() {
        let range = ShardKeyRangeParam::Hash {
            modulus: 4,
            remainder: 1,
        };
        assert_eq!(
            range_predicate(ShardEngine::Postgres, "id", range),
            r#"((("id")::bigint % 4) + 4) % 4 = 1"#
        );
        assert_eq!(
            range_predicate(ShardEngine::ClickHouse, "id", range),
            r#"((toInt64("id") % toInt64(4)) + toInt64(4)) % toInt64(4) = 1"#
        );
    }

    #[test]
    fn bounds_predicate_keeps_negative_bounds() {
        let range = ShardKeyRangeParam::Bounds {
            lo: i64::MIN,
            hi: -1,
        };
        for engine in [ShardEngine::Postgres, ShardEngine::ClickHouse] {
            assert_eq!(
                range_predicate(engine, "Tenant_Id", range),
                r#""Tenant_Id" BETWEEN -9223372036854775808 AND -1"#
            );
        }
    }

    #[test]
    fn qualified_table_quotes_each_part() {
        let t = ValidatedShardTarget {
            schema: "Billing".into(),
            table: "invoice_items".into(),
            key_column: "id".into(),
            range: None,
        };
        assert_eq!(qualified_table(&t), r#""Billing"."invoice_items""#);
    }

    #[test]
    fn fence_names_are_stable_and_fit_identifier_limit() {
        assert_eq!(
            fence_name(ShardKeyRangeParam::Hash {
                modulus: 8,
                remainder: 3
            }),
            "nucleus_fence_h8_3"
        );
        assert_eq!(
            fence_name(ShardKeyRangeParam::Bounds { lo: -5, hi: 10 }),
            "nucleus_fence_bn5_10"
        );
        let widest = fence_name(ShardKeyRangeParam::Bounds {
            lo: i64::MIN,
            hi: i64::MIN,
        });
        assert_eq!(widest.len(), 56);
        assert!(crate::actions::shard_params::is_valid_identifier(&widest));
    }

    #[test]
    fn digest_parse_reduces_signed_sums() {
        assert_eq!(
            parse_digest("3 -1"),
            Some(RangeDigest {
                rows: 3,
                key_checksum: u64::MAX
            })
        );
        assert_eq!(
            parse_digest("0\t0"),
            Some(RangeDigest {
                rows: 0,
                key_checksum: 0
            })
        );
        // 2^64 + 5 wraps to 5.
        assert_eq!(
            parse_digest("2 18446744073709551621"),
            Some(RangeDigest {
                rows: 2,
                key_checksum: 5
            })
        );
        for bad in ["", "3", "x 1", "1 y", "1 2 3", "-1 2"] {
            assert_eq!(parse_digest(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn count_and_catalog_parse() {
        assert_eq!(parse_count(" 42 "), Some(42));
        assert_eq!(parse_count("-1"), None);
        assert_eq!(parse_count(""), None);
        assert_eq!(CatalogStatus::parse("ok\n"), Some(CatalogStatus::Ok));
        assert_eq!(
            CatalogStatus::parse("key_nullable"),
            Some(CatalogStatus::KeyNullable)
        );
        assert_eq!(CatalogStatus::parse("ERROR"), None);
    }
}
