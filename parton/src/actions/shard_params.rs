//! Parameters for the manifest-driven shard templates (`Pg*Shard*` / `Ch*Shard*`).
//!
//! A caller names a table by three identifiers and a key range by integers. Parton checks each
//! identifier against `[A-Za-z_][A-Za-z0-9_]{0,62}` and quotes it itself, so no SQL text crosses
//! the boundary.
//!
//! # Hash routing
//!
//! A hash range holds the rows whose integer key `k` satisfies
//! `((k % modulus) + modulus) % modulus == remainder`: plain modulo with a non-negative result
//! and no seed ([`shard_hash_bucket`]). The router that sends writes to shards must use the same
//! rule, or rows land on a shard the router never reads. Sequential ids spread evenly; keys that
//! cluster or share a stride with `modulus` (for example only even ids with an even modulus) can
//! leave some buckets much fuller than others.

use serde::{Deserialize, Serialize};

/// Longest identifier accepted (Postgres `NAMEDATALEN - 1`).
const MAX_IDENT_LEN: usize = 63;

/// Table a shard template works on.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardTableRef {
    /// Postgres schema, or `ClickHouse` database.
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Integer column that routes a row to a shard.
    pub key_column: String,
}

/// The slice of a table's key space a shard template works on.
///
/// Matches nucleus `ShardKeyRange`. On the wire:
/// `{"kind":"hash","modulus":4,"remainder":1}` or `{"kind":"bounds","lo":100,"hi":199}`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShardKeyRangeParam {
    /// Rows where [`shard_hash_bucket`]`(key, modulus) == remainder`.
    Hash {
        /// Shard count after the rebalance (`> 0`).
        modulus: u32,
        /// Target shard index (`< modulus`).
        remainder: u32,
    },
    /// Rows with `lo <= key <= hi`.
    Bounds {
        /// Inclusive lower bound.
        lo: i64,
        /// Inclusive upper bound (`>= lo`).
        hi: i64,
    },
}

impl ShardKeyRangeParam {
    /// Whether `key` falls in this range (the same test the SQL predicate makes).
    #[must_use]
    pub fn contains(&self, key: i64) -> bool {
        match *self {
            Self::Hash { modulus, remainder } => shard_hash_bucket(key, modulus) == Some(remainder),
            Self::Bounds { lo, hi } => (lo..=hi).contains(&key),
        }
    }

    /// # Errors
    ///
    /// `key_range_invalid` for a zero modulus, a remainder outside it, or `lo` above `hi`.
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        let ok = match *self {
            Self::Hash { modulus, remainder } => modulus > 0 && remainder < modulus,
            Self::Bounds { lo, hi } => lo <= hi,
        };
        if !ok {
            anyhow::bail!("key_range_invalid");
        }
        Ok(())
    }
}

/// Hash bucket of `key` for `modulus` shards: `((key % modulus) + modulus) % modulus`.
///
/// This is the routing rule for [`ShardKeyRangeParam::Hash`]; the shard templates' SQL evaluates
/// the same expression. Returns `None` when `modulus` is `0`.
///
/// ```
/// use parton::shard_hash_bucket;
///
/// assert_eq!(shard_hash_bucket(10, 4), Some(2));
/// assert_eq!(shard_hash_bucket(-1, 4), Some(3));
/// assert_eq!(shard_hash_bucket(7, 0), None);
/// ```
#[must_use]
pub fn shard_hash_bucket(key: i64, modulus: u32) -> Option<u32> {
    if modulus == 0 {
        return None;
    }
    // `rem_euclid` is non-negative and below `modulus`, so it fits in `u32`.
    u32::try_from(key.rem_euclid(i64::from(modulus))).ok()
}

/// Engine a shard template runs against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShardEngine {
    Postgres,
    ClickHouse,
}

/// What a shard template does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShardOp {
    CatalogCheck,
    RangeCopy,
    RangeDigest,
    TableRows,
    FenceSet,
    FenceLift,
    SourceRangeDelete,
}

impl ShardOp {
    /// Whether the template needs a `key_range`.
    pub(crate) fn needs_key_range(self) -> bool {
        !matches!(self, Self::CatalogCheck | Self::TableRows)
    }
}

/// Shard table and key range after validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedShardTarget {
    /// Schema (Postgres) or database (`ClickHouse`).
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Key column.
    pub key_column: String,
    /// Key range (`None` for the catalog check and the whole-table row count).
    pub range: Option<ShardKeyRangeParam>,
}

impl ValidatedShardTarget {
    /// # Errors
    ///
    /// `shard_ident_invalid` when an identifier does not match `[A-Za-z_][A-Za-z0-9_]{0,62}`.
    pub(crate) fn new(
        table: &ShardTableRef,
        range: Option<ShardKeyRangeParam>,
    ) -> anyhow::Result<Self> {
        for ident in [&table.schema, &table.table, &table.key_column] {
            if !is_valid_identifier(ident) {
                anyhow::bail!("shard_ident_invalid");
            }
        }
        Ok(Self {
            schema: table.schema.clone(),
            table: table.table.clone(),
            key_column: table.key_column.clone(),
            range,
        })
    }
}

/// `[A-Za-z_][A-Za-z0-9_]{0,62}`.
pub(crate) fn is_valid_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    s.len() <= MAX_IDENT_LEN
        && (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_pattern_accepts_plain_names() {
        for ok in ["a", "_", "Invoices", "invoice_items_2", &"x".repeat(63)] {
            assert!(is_valid_identifier(ok), "{ok}");
        }
    }

    #[test]
    fn identifier_pattern_rejects_everything_else() {
        let long = "x".repeat(64);
        for bad in [
            "",
            long.as_str(),
            "1abc",
            "a-b",
            "a b",
            "a;b",
            "a\"b",
            "a'b",
            "a.b",
            "a`b",
            "a$b",
            "naïve",
            "a\n",
        ] {
            assert!(!is_valid_identifier(bad), "{bad:?}");
        }
    }

    #[test]
    fn hash_bucket_is_non_negative_modulo() {
        let cases: &[(i64, u32, u32)] = &[
            (0, 4, 0),
            (1, 4, 1),
            (10, 4, 2),
            (-1, 4, 3),
            (-4, 4, 0),
            (-5, 4, 3),
            (7, 1, 0),
            (i64::MAX, 4, 3),
            (i64::MIN, 4, 0),
            (i64::MIN, 3, 1),
            (i64::MAX, u32::MAX, 2_147_483_647),
            (-1, u32::MAX, u32::MAX - 1),
        ];
        for &(key, m, want) in cases {
            assert_eq!(shard_hash_bucket(key, m), Some(want), "key={key} m={m}");
            // The documented formula, in i128 so the reference itself cannot overflow.
            let (k, m128) = (i128::from(key), i128::from(m));
            assert_eq!(((k % m128) + m128) % m128, i128::from(want));
        }
        assert_eq!(shard_hash_bucket(5, 0), None);
    }

    #[test]
    fn range_validate_rejects_bad_ranges() {
        for bad in [
            ShardKeyRangeParam::Hash {
                modulus: 0,
                remainder: 0,
            },
            ShardKeyRangeParam::Hash {
                modulus: 4,
                remainder: 4,
            },
            ShardKeyRangeParam::Bounds { lo: 2, hi: 1 },
        ] {
            assert_eq!(
                bad.validate().expect_err("invalid").to_string(),
                "key_range_invalid"
            );
        }
        for ok in [
            ShardKeyRangeParam::Hash {
                modulus: 1,
                remainder: 0,
            },
            ShardKeyRangeParam::Bounds {
                lo: i64::MIN,
                hi: i64::MAX,
            },
            ShardKeyRangeParam::Bounds { lo: 5, hi: 5 },
        ] {
            ok.validate().expect("valid");
        }
    }

    #[test]
    fn range_contains_matches_predicate() {
        let h = ShardKeyRangeParam::Hash {
            modulus: 3,
            remainder: 2,
        };
        assert!(h.contains(2) && h.contains(-1) && h.contains(5));
        assert!(!h.contains(0) && !h.contains(-2));
        let b = ShardKeyRangeParam::Bounds { lo: -5, hi: 5 };
        assert!(b.contains(-5) && b.contains(5) && !b.contains(6) && !b.contains(-6));
    }

    #[test]
    fn range_wire_shape_matches_nucleus() {
        let h: ShardKeyRangeParam =
            serde_json::from_str(r#"{"kind":"hash","modulus":4,"remainder":1}"#).expect("hash");
        assert_eq!(
            h,
            ShardKeyRangeParam::Hash {
                modulus: 4,
                remainder: 1
            }
        );
        let b: ShardKeyRangeParam =
            serde_json::from_str(r#"{"kind":"bounds","lo":-3,"hi":9}"#).expect("bounds");
        assert_eq!(b, ShardKeyRangeParam::Bounds { lo: -3, hi: 9 });
        assert!(
            serde_json::from_str::<ShardKeyRangeParam>(r#"{"kind":"sql","where":"1=1"}"#).is_err()
        );
    }
}
