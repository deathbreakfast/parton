//! [`TemplatedExecId::PgReplicationLag`] and [`TemplatedExecId::RedisReplicationLag`].
//!
//! Each runs one fixed read-only command in the member's container and returns parsed fields in
//! the response payload. Raw engine output never reaches the response.
//!
//! [`TemplatedExecId::PgReplicationLag`]: crate::TemplatedExecId::PgReplicationLag
//! [`TemplatedExecId::RedisReplicationLag`]: crate::TemplatedExecId::RedisReplicationLag

use super::super::types::{TemplatedExecId, ValidatedTemplatedExecParams};
use super::runner::DockerCliRunner;

/// One row: `in_recovery | receive_lsn | replay_lsn | wal_receiver_status | lag_secs`.
///
/// `lag_secs` is `0` while the WAL receiver streams and replay has caught up with what it
/// received; otherwise the seconds since the last replayed transaction (`NULL` before any, and on
/// a primary).
pub(crate) const PG_LAG_SQL: &str = "SELECT pg_is_in_recovery(), \
COALESCE(pg_last_wal_receive_lsn()::text, ''), \
COALESCE(pg_last_wal_replay_lsn()::text, ''), \
COALESCE((SELECT status FROM pg_stat_wal_receiver LIMIT 1), ''), \
CASE WHEN NOT pg_is_in_recovery() THEN NULL \
WHEN EXISTS (SELECT 1 FROM pg_stat_wal_receiver WHERE status = 'streaming') \
AND pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn() THEN 0 \
ELSE floor(GREATEST(0, EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp()))))::bigint END";

/// Lag reading parsed from [`PG_LAG_SQL`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PgLagReading {
    pub in_recovery: bool,
    pub receive_lsn: Option<String>,
    pub replay_lsn: Option<String>,
    pub wal_receiver_status: Option<String>,
    pub lag_secs: Option<u64>,
}

/// `psql -At` argv for [`PG_LAG_SQL`] as the validated `user`.
#[must_use]
pub(crate) fn pg_replication_lag_argv(container_ref: &str, user: &str) -> Vec<String> {
    vec![
        "exec".into(),
        container_ref.to_string(),
        "psql".into(),
        "-U".into(),
        user.to_string(),
        "-v".into(),
        "ON_ERROR_STOP=1".into(),
        "-At".into(),
        "-F".into(),
        "|".into(),
        "-c".into(),
        PG_LAG_SQL.into(),
    ]
}

fn non_empty(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// Parse the last non-empty line of `psql -At -F '|'` output; `None` when it isn't one row.
#[must_use]
pub(crate) fn parse_pg_lag(stdout: &str) -> Option<PgLagReading> {
    let line = stdout.lines().rev().find(|l| !l.trim().is_empty())?;
    let cols: Vec<&str> = line.trim().split('|').collect();
    let [recovery, receive, replay, status, lag] = cols.as_slice() else {
        return None;
    };
    let in_recovery = match *recovery {
        "t" => true,
        "f" => false,
        _ => return None,
    };
    let lag_secs = match lag.trim() {
        "" => None,
        n => Some(n.parse::<u64>().ok()?),
    };
    Some(PgLagReading {
        in_recovery,
        receive_lsn: non_empty(receive),
        replay_lsn: non_empty(replay),
        wal_receiver_status: non_empty(status),
        lag_secs,
    })
}

/// [`TemplatedExecId::PgReplicationLag`].
pub(crate) fn run_pg_replication_lag(
    container_ref: &str,
    params: &ValidatedTemplatedExecParams,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<(bool, &'static str, serde_json::Value)> {
    let template = TemplatedExecId::PgReplicationLag;
    let output = runner.run(&pg_replication_lag_argv(container_ref, &params.user))?;
    let reading = output
        .status_success
        .then(|| parse_pg_lag(&output.stdout))
        .flatten();
    Ok(match reading {
        Some(r) => (
            true,
            "pg_replication_lag ok",
            serde_json::json!({
                "template": template.as_str(),
                "status_success": output.status_success,
                "in_recovery": r.in_recovery,
                "receive_lsn": r.receive_lsn,
                "replay_lsn": r.replay_lsn,
                "wal_receiver_status": r.wal_receiver_status,
                "lag_secs": r.lag_secs,
            }),
        ),
        None => (
            false,
            if output.status_success {
                "pg_replication_lag unparsable"
            } else {
                "pg_replication_lag failed"
            },
            serde_json::json!({
                "template": template.as_str(),
                "status_success": output.status_success,
            }),
        ),
    })
}

/// Replication state parsed from `INFO replication`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RedisLagReading {
    /// `master` or `replica`.
    pub role: &'static str,
    pub link_up: bool,
    pub sync_in_progress: bool,
    pub repl_offset: Option<u64>,
    pub lag_secs: Option<u64>,
}

/// `redis-cli INFO replication` argv.
#[must_use]
pub(crate) fn redis_replication_lag_argv(container_ref: &str) -> Vec<String> {
    vec![
        "exec".into(),
        container_ref.to_string(),
        "redis-cli".into(),
        "INFO".into(),
        "replication".into(),
    ]
}

/// Parse `INFO replication`; `None` when it has no known `role:` line (e.g. `NOAUTH`).
#[must_use]
pub(crate) fn parse_redis_lag(stdout: &str) -> Option<RedisLagReading> {
    let field = |key: &str| {
        stdout.lines().find_map(|l| {
            let (k, v) = l.trim().split_once(':')?;
            (k == key).then(|| v.trim())
        })
    };
    let role = match field("role")? {
        "master" => "master",
        "slave" | "replica" => "replica",
        _ => return None,
    };
    if role == "master" {
        return Some(RedisLagReading {
            role,
            link_up: false,
            sync_in_progress: false,
            repl_offset: field("master_repl_offset").and_then(|v| v.parse().ok()),
            lag_secs: None,
        });
    }
    let link_up = field("master_link_status") == Some("up");
    let last_io = field("master_last_io_seconds_ago").and_then(|v| v.parse::<u64>().ok());
    Some(RedisLagReading {
        role,
        link_up,
        sync_in_progress: field("master_sync_in_progress") == Some("1"),
        repl_offset: field("slave_repl_offset").and_then(|v| v.parse().ok()),
        lag_secs: if link_up { last_io } else { None },
    })
}

/// [`TemplatedExecId::RedisReplicationLag`].
pub(crate) fn run_redis_replication_lag(
    container_ref: &str,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<(bool, &'static str, serde_json::Value)> {
    let template = TemplatedExecId::RedisReplicationLag;
    let output = runner.run(&redis_replication_lag_argv(container_ref))?;
    let reading = output
        .status_success
        .then(|| parse_redis_lag(&output.stdout))
        .flatten();
    Ok(match reading {
        Some(r) => (
            true,
            "redis_replication_lag ok",
            serde_json::json!({
                "template": template.as_str(),
                "status_success": output.status_success,
                "role": r.role,
                "link_up": r.link_up,
                "sync_in_progress": r.sync_in_progress,
                "repl_offset": r.repl_offset,
                "lag_secs": r.lag_secs,
            }),
        ),
        None => (
            false,
            if output.status_success {
                "redis_replication_lag unparsable"
            } else {
                "redis_replication_lag failed"
            },
            serde_json::json!({
                "template": template.as_str(),
                "status_success": output.status_success,
            }),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_argv_is_fixed_psql() {
        let argv = pg_replication_lag_argv("pg-1", "nucleus");
        assert_eq!(&argv[..5], ["exec", "pg-1", "psql", "-U", "nucleus"]);
        assert_eq!(argv.last().map(String::as_str), Some(PG_LAG_SQL));
        assert!(argv.windows(2).any(|w| w == ["-F", "|"]));
    }

    #[test]
    fn pg_parse_streaming_standby() {
        let r = parse_pg_lag("t|0/3000060|0/3000060|streaming|0").expect("row");
        assert!(r.in_recovery);
        assert_eq!(r.receive_lsn.as_deref(), Some("0/3000060"));
        assert_eq!(r.replay_lsn.as_deref(), Some("0/3000060"));
        assert_eq!(r.wal_receiver_status.as_deref(), Some("streaming"));
        assert_eq!(r.lag_secs, Some(0));
    }

    #[test]
    fn pg_parse_lagging_standby_and_primary() {
        let r = parse_pg_lag("t|0/5000000|0/4000000||42\n").expect("row");
        assert_eq!(r.lag_secs, Some(42));
        assert_eq!(r.wal_receiver_status, None);

        let p = parse_pg_lag("f||||").expect("row");
        assert!(!p.in_recovery);
        assert_eq!(p.lag_secs, None);
        assert_eq!(p.receive_lsn, None);
    }

    #[test]
    fn pg_parse_rejects_malformed() {
        assert_eq!(parse_pg_lag(""), None);
        assert_eq!(parse_pg_lag("t|0/1|0/1|streaming"), None);
        assert_eq!(parse_pg_lag("x|||| "), None);
        assert_eq!(parse_pg_lag("t||||-3"), None);
    }

    #[test]
    fn redis_parse_replica_link_up() {
        let info = "# Replication\r\nrole:slave\r\nmaster_host:10.0.0.1\r\nmaster_port:6379\r\nmaster_link_status:up\r\nmaster_last_io_seconds_ago:2\r\nmaster_sync_in_progress:0\r\nslave_repl_offset:4242\r\n";
        let r = parse_redis_lag(info).expect("reading");
        assert_eq!(r.role, "replica");
        assert!(r.link_up);
        assert!(!r.sync_in_progress);
        assert_eq!(r.repl_offset, Some(4242));
        assert_eq!(r.lag_secs, Some(2));
    }

    #[test]
    fn redis_parse_replica_link_down_has_no_lag() {
        let info = "role:slave\nmaster_link_status:down\nmaster_last_io_seconds_ago:-1\nmaster_sync_in_progress:1\nslave_repl_offset:10\n";
        let r = parse_redis_lag(info).expect("reading");
        assert!(!r.link_up);
        assert!(r.sync_in_progress);
        assert_eq!(r.lag_secs, None);
    }

    #[test]
    fn redis_parse_master_and_garbage() {
        let m = parse_redis_lag(
            "# Replication\nrole:master\nconnected_slaves:1\nmaster_repl_offset:99\n",
        )
        .expect("reading");
        assert_eq!(m.role, "master");
        assert_eq!(m.lag_secs, None);
        assert_eq!(m.repl_offset, Some(99));
        assert_eq!(parse_redis_lag("NOAUTH Authentication required."), None);
        assert_eq!(parse_redis_lag("role:sentinel"), None);
    }
}
