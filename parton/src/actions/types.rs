//! Typed request/response contracts for container / host actions.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub use super::shard_params::{shard_hash_bucket, ShardKeyRangeParam, ShardTableRef};
pub(crate) use super::shard_params::{ShardEngine, ShardOp, ValidatedShardTarget};

/// The supported container lifecycle and inspection operations.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerActionKind {
    /// `docker start <container_ref>`.
    Start,
    /// `docker stop <container_ref>`.
    Stop,
    /// `docker restart <container_ref>`.
    Restart,
    /// `docker logs --tail <n> <container_ref>`.
    Logs,
    /// `docker inspect <container_ref>`.
    Inspect,
    /// `docker run -d …` to create a detached container.
    Deploy,
    /// Idempotent `docker network inspect || docker network create` using `container_ref` as the network name.
    EnsureNetwork,
    /// Native host hardware probe executed by the Parton agent process.
    ProbeHost,
    /// Network reachability from the agent host (TCP connect / sampled latency). Use [`ContainerActionRequest::diagnostic`].
    Diagnostic,
    /// Apply a Wireguard peer stanza on the host agent via `wg set` (see [`WireguardPeerSpec`]).
    WireguardPeer,
    /// Ensure a Docker image exists locally: `docker image inspect` then `docker pull` on miss.
    ///
    /// Requires non-empty [`ContainerActionRequest::image_ref`] (stable `container_ref` may be a log label only).
    EnsureDockerImage,
    /// Grow the filesystem on a host mount after cloud block-volume expand.
    ///
    /// Requires [`ContainerActionRequest::grow_fs`]. Host-native (not Docker); shares the
    /// deploy capability gate on the control plane.
    GrowFs,
    /// Allowlisted in-container engine op (`pg_promote`, standby bootstrap/follow, …).
    ///
    /// Requires [`ContainerActionRequest::templated_exec`]. Fixed argv templates only
    /// (no free-text shell). Shares the deploy capability gate on the control plane.
    TemplatedExec,
}

/// Mode for [`ContainerActionKind::Diagnostic`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticMode {
    /// Single TCP connect reachability probe.
    TcpProbe,
    /// Repeated TCP connect timing (`samples` connects, default 5).
    Latency {
        /// Number of TCP connect samples to take (clamped to 1..=32 at execution).
        samples: u8,
    },
}

/// Target for a diagnostic action (interpreted on the agent).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticSpec {
    /// Target host name or IP to probe from the agent.
    pub target_host: String,
    /// Target TCP port.
    pub port: u16,
    /// Probe mode (single connect or repeated latency sampling).
    pub mode: DiagnosticMode,
}

/// Spec for [`ContainerActionKind::GrowFs`] — grow the filesystem under `mount_path`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrowFsSpec {
    /// Absolute host mount path (e.g. `/var/lib/registry`). Must not contain `..`.
    pub mount_path: String,
}

/// Compile-time catalog of in-container engine operations (no free-text shell).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[must_use]
pub enum TemplatedExecId {
    /// `pg_basebackup -R -X stream` into PGDATA, then start the container.
    PgStandbyBootstrap,
    /// Stop → rewind or resync → start as standby of a new primary.
    PgStandbyFollow,
    /// `SELECT pg_promote();` via `psql` (former `EnginePromote` / Postgres).
    ///
    /// Database `user` defaults to `nucleus` when empty (the Postgres image's `POSTGRES_USER` is expected to match).
    PgPromote,
    /// `REPLICAOF NO ONE` via `redis-cli` (former `EnginePromote` / Redis).
    RedisReplicaofNoOne,
    /// `REPLICAOF <host> <port>` via `redis-cli` (classic replica follow).
    RedisReplicaof,
    /// `CLUSTER MEET <host> <port>` via `redis-cli`.
    RedisClusterMeet,
    /// `CLUSTER REPLICATE <node-id>` via `redis-cli`.
    RedisClusterReplicate,
    /// `CLUSTER ADDSLOTS` for a bounded slot range via `redis-cli`.
    RedisClusterSlotsAssign,
    /// `CLUSTER SETSLOT <slot> NODE <node-id>` (ownership handoff; one slot per call).
    RedisClusterMigrate,
    /// `CLUSTER MYID` — capture node id in response payload (`cluster_node_id` field).
    RedisClusterMyId,
    /// `CLUSTER SETSLOT <slot> IMPORTING <node-id>` on the destination (one slot).
    RedisClusterSetslotImporting,
    /// `CLUSTER SETSLOT <slot> MIGRATING <node-id>` on the source (one slot).
    RedisClusterSetslotMigrating,
    /// `CLUSTER GETKEYSINSLOT` then `MIGRATE` keys to peer (one slot; peer host/port required).
    RedisClusterMigrateSlotKeys,
    /// Shard bulk copy: dump fixed table `nucleus_rebalance_lab` on source → apply on dest peer.
    ///
    /// Requires peer `primary_host` / `primary_port` (destination) and database `user` (default `nucleus`).
    PgShardBulkCopy,
    /// `ClickHouse` RMT replica readiness / join check (`clickhouse-client` SELECT 1).
    ///
    /// Requires Keeper/peer `primary_host` / `primary_port` (default port `9181`).
    ChRmtBootstrap,
    /// `ClickHouse` demoted-follow / rejoin heal (`clickhouse-client` SELECT 1).
    ///
    /// Requires new primary `primary_host` / `primary_port` (default port `8123`).
    ChRmtFollow,
    /// `ClickHouse` promote readiness (`clickhouse-client` SELECT 1; the control plane / orchestrator owns role swap).
    ChPromote,
    /// Apply `remote_servers` topology (runs `SYSTEM RELOAD CONFIG` after validated peers).
    ///
    /// Requires non-empty `topology_peers` (`shard@host:port` comma-separated) and cluster name in `user`.
    ChRemoteServersApply,
    /// Apply Keeper quorum peer list (readiness check is `SELECT 1` with validated peers).
    ///
    /// Requires non-empty `topology_peers` (`host:port` comma-separated).
    ChKeeperQuorumApply,
    /// Distributed table ensure (`CREATE TABLE IF NOT EXISTS … ENGINE = Distributed`).
    ///
    /// Requires cluster name in `user` (restricted charset).
    ChDistributedEnsure,
    /// Shard bulk copy: ensure fixed `MergeTree` `default.nucleus_rebalance_lab` on dest
    /// peer, then `INSERT INTO FUNCTION remote(…) SELECT *` from the source container.
    ///
    /// Requires peer `primary_host` / `primary_port` (destination native protocol; default `9000`).
    /// No-auth (default user). Multi-step; fail-closed.
    ChShardBulkCopy,
    /// `MongoDB` `rs.initiate` via `mongosh --eval` (no-auth).
    ///
    /// Requires this member's advertise `primary_host` / `primary_port` (default `27017`).
    /// `user` carries the replica-set name (default `rs0` when empty; same charset as PG user).
    MongoRsInitiate,
    /// `MongoDB` `rs.add("host:port")` via `mongosh --eval` (run on primary).
    ///
    /// Requires peer `primary_host` / `primary_port` (default `27017`).
    MongoRsAdd,
    /// `MongoDB` `rs.stepDown()` via `mongosh --eval` (promote path; the control plane / orchestrator owns role swap).
    MongoRsStepDown,
    /// Config-server replica-set `rs.initiate` with `configsvr: true` (no-auth).
    ///
    /// Requires advertise `primary_host` / `primary_port` (default `27017`).
    /// `user` carries the config RS name (default `cfg0` when empty).
    MongoConfigRsInitiate,
    /// Config-server `rs.add("host:port")` via `mongosh --eval` (run on CSRS primary).
    ///
    /// Requires peer `primary_host` / `primary_port` (default `27017`).
    MongoConfigRsAdd,
    /// Readiness: confirm this `mongod` was started with `--shardsvr` (after orchestrator recreate).
    MongoShardsvrEnable,
    /// `sh.addShard("rsName/host:port")` via `mongosh` on a `mongos` (no-auth).
    ///
    /// Requires shard seed `primary_host` / `primary_port` and RS name in `user`.
    MongoAddShard,
    /// `sh.moveChunk` for fixed `nucleus_rebalance.nucleus_rebalance_lab` (shard key `sk`).
    ///
    /// Run on `mongos`. `user` is the target shard name (replica-set name).
    /// `slot_start` is the key value to move (default `0`).
    MongoMoveChunk,
    /// Set a new password on the `nucleus` and `nucleus_repl` roles (run on the primary).
    ///
    /// `psql` reads the new password with `\getenv` from the
    /// [`ROTATE_NEW_PASSWORD_ENV`] secret env var, so it never appears in argv. The
    /// `nucleus_repl` change is skipped when that role does not exist.
    PgRotatePassword,
    /// `CONFIG SET masterauth` then `CONFIG SET requirepass` via `redis-cli -x` (run on every member).
    ///
    /// Logs in with [`ROTATE_OLD_PASSWORD_ENV`] through `REDISCLI_AUTH` and pipes
    /// [`ROTATE_NEW_PASSWORD_ENV`] on stdin. `requirepass` also replaces the `default` ACL
    /// user's password.
    RedisRotatePassword,
    /// `changeUserPassword('nucleus', …)` via `mongosh --eval` (run on the primary).
    ///
    /// Authenticates as `nucleus` with [`ROTATE_OLD_PASSWORD_ENV`] and reads both passwords
    /// from `process.env`. On a sharded cluster, run it on the config replica-set primary too.
    MongoChangeUserPassword,
    /// Override the `default` user's password with a `users.d` file that `ClickHouse` reloads.
    ///
    /// The official image defines `default` in read-only users.xml storage, so `ALTER USER`
    /// cannot change it. The script hashes [`ROTATE_NEW_PASSWORD_ENV`] in the container and writes
    /// only `<password_sha256_hex>`, so the file at rest holds no plaintext.
    ChRotatePassword,
    /// `nats-server --signal reload=1`: re-read the server config (auth block included).
    ///
    /// Takes no secret env; the config the server reloads is written outside the container by
    /// [`NatsAuthConfigWrite`](Self::NatsAuthConfigWrite).
    NatsAuthReload,
    /// Write the NATS auth config into a host dir the NATS container bind-mounts.
    ///
    /// Runs on the host, not in the container (the NATS image is scratch). `config_dir` must be
    /// `/var/lib/nucleus/<stack>/<member>/nats-auth`, and absolute host writes need
    /// `PARTON_ALLOW_HOST_MOUNTS=1`, the same opt-in the bind mount itself needs. Without secret
    /// env it creates `nats-auth.conf` when missing, with the password read from the container's
    /// `$NATS_PASSWORD`. With [`ROTATE_NEW_PASSWORD_ENV`] it replaces the file with a bcrypt hash
    /// of the new password, so the file never holds plaintext. Follow it with
    /// [`NatsAuthReload`](Self::NatsAuthReload).
    NatsAuthConfigWrite,
    /// Whole-database `pg_dump -Fc` of `nucleus`, uploaded with a plain `PUT` to `object_url`.
    ///
    /// `object_url` is a presigned URL (query-signed, `UNSIGNED-PAYLOAD`), so no storage key
    /// goes into the payload. The response payload reports `size_bytes`, the lowercase hex
    /// `sha256` of the uploaded bytes and the server's `server_version`. `user` defaults to
    /// `nucleus`.
    PgLogicalDump,
    /// Download a [`PgLogicalDump`](Self::PgLogicalDump) object with a plain `GET` from
    /// `object_url`, check it against `expected_sha256`, then `pg_restore --clean` it into
    /// `nucleus`.
    ///
    /// A checksum mismatch fails without touching the database. The response payload reports the
    /// `sha256` it read either way. `user` defaults to `nucleus`.
    PgLogicalRestore,
    /// Check a manifest table on this member: the table and key column exist, and the key is a
    /// `NOT NULL` `smallint` / `integer` / `bigint` (`information_schema`).
    ///
    /// Requires `shard_table`. Fails with `catalog_mismatch: …` naming the first difference.
    PgShardCatalogCheck,
    /// Make the destination peer's rows in `key_range` equal this member's, replacing what is
    /// there. Creates the destination table from `pg_dump --schema-only` when it is missing, then
    /// deletes the range and loads `COPY (SELECT … WHERE <range>)` in one transaction.
    ///
    /// Requires `shard_table`, `key_range` and the destination `primary_host` / `primary_port`.
    PgShardRangeCopy,
    /// Row count and key checksum of `key_range` on this member and on the destination peer.
    ///
    /// The checksum is the sum of `hashint8extended(key, 0)` over the range, mod 2^64, so it does
    /// not depend on row order. Requires `shard_table`, `key_range` and the destination peer.
    PgShardRangeDigest,
    /// `count(*)` of a whole table on this member (rebalance load probe). Requires `shard_table`.
    PgShardTableRows,
    /// Reject inserts, updates and deletes of rows in `key_range` with a trigger. Setting a fence
    /// that is already set succeeds. Requires `shard_table` and `key_range`.
    PgShardFenceSet,
    /// Drop the fence trigger [`Self::PgShardFenceSet`] made. Succeeds when none is set.
    PgShardFenceLift,
    /// Drop the range's fence and delete its rows in one transaction, after routing has moved
    /// the range away. Safe to repeat. Requires `shard_table` and `key_range`.
    PgShardSourceRangeDelete,
    /// Check a manifest table on this member: the table and key column exist, and the key is a
    /// non-`Nullable` `Int8`–`Int64` / `UInt8`–`UInt32` (`system.columns`).
    ///
    /// `shard_table.schema` is the database. Fails with `catalog_mismatch: …`.
    ChShardCatalogCheck,
    /// Make the destination peer's rows in `key_range` equal this member's: create the
    /// destination table from `SHOW CREATE TABLE` when it is missing, clear the range with a
    /// synchronous `ALTER TABLE … DELETE`, then `INSERT INTO FUNCTION remote(…) SELECT … WHERE
    /// <range>` from this member.
    ///
    /// Requires `shard_table`, `key_range` and the destination peer (native port, default `9000`).
    ChShardRangeCopy,
    /// Row count and key checksum (`sum(intHash64(key))`, wrapping at 2^64) of `key_range` on
    /// this member and on the destination peer.
    ChShardRangeDigest,
    /// `count()` of a whole table on this member (rebalance load probe). Requires `shard_table`.
    ChShardTableRows,
    /// Reject inserts into `key_range` with a `CHECK NOT (<range>)` constraint. Setting a fence
    /// that is already set succeeds. Requires `shard_table` and `key_range`.
    ChShardFenceSet,
    /// Drop the constraint [`Self::ChShardFenceSet`] added. Succeeds when none is set.
    ChShardFenceLift,
    /// Delete the range's rows (synchronous `ALTER TABLE … DELETE`), then drop its fence. Safe
    /// to repeat. Requires `shard_table` and `key_range`.
    ChShardSourceRangeDelete,
    /// `rs.add({host, priority, votes})` via `mongosh --eval` (run on the primary).
    ///
    /// Adds a member with the priority and votes in [`TemplatedExecParams::mongo_member`], e.g. a
    /// peer-cell member at priority 0 and 0 votes. Requires peer `primary_host` / `primary_port`
    /// (default `27017`). A host that is already a member succeeds with `already_member`; use
    /// [`MongoRsReconfigMember`](Self::MongoRsReconfigMember) to change its settings.
    MongoRsAddMember,
    /// Set one member's priority and votes with `rs.reconfig` (the cross-cell promote step).
    ///
    /// `primary_host` / `primary_port` name the member to change. Without
    /// [`MongoMemberParam::force`] it runs on the primary. With `force` it runs
    /// `rs.reconfig(conf, {force: true})` on the member it targets, for when the primary's cell is
    /// gone and no majority is left. Fails with `member_not_found` when the host is not in
    /// `rs.conf()`; a member that already has these settings succeeds unchanged.
    MongoRsReconfigMember,
    /// Create a `JetStream` stream that mirrors a stream, through a peer-cell NATS server.
    ///
    /// Runs the `nats` CLI from a one-shot [`NATS_HELPER_IMAGE`] container that shares the NATS
    /// container's network namespace (the NATS image is scratch), and sends a raw
    /// `$JS.API.STREAM.CREATE` request built from [`TemplatedExecParams::nats_stream`]. An existing
    /// stream that already mirrors the same source succeeds with `already_mirrored`. Optional
    /// [`NATS_PASSWORD_ENV`] secret env logs in as `nucleus`.
    NatsStreamMirrorAdd,
    /// Remove a stream's mirror config so it takes writes on `subjects` (the cross-cell switch).
    ///
    /// Reads the stream config, drops `mirror`, sets `subjects` and sends
    /// `$JS.API.STREAM.UPDATE`. A stream with no mirror succeeds with `already_writable`. Servers
    /// that refuse to change a mirror config fail with `update_refused`. Same helper and secret
    /// env as [`NatsStreamMirrorAdd`](Self::NatsStreamMirrorAdd).
    NatsStreamMirrorRemove,
    /// Read this Postgres member's replication lag with one fixed `psql` query.
    ///
    /// The response payload carries `in_recovery`, `wal_receiver_status`, `receive_lsn`,
    /// `replay_lsn` and `lag_secs`. `lag_secs` is `0` when the WAL receiver is streaming and
    /// replay has caught up with what it received, otherwise the seconds since the last replayed
    /// transaction, and `null` on a primary. `user` defaults to `nucleus`.
    PgReplicationLag,
    /// Read this Redis member's replication state from `INFO replication`.
    ///
    /// The response payload carries `role` (`master` / `replica`), `link_up`,
    /// `sync_in_progress`, `repl_offset` and `lag_secs`. Redis has no "seconds behind" figure, so
    /// `lag_secs` is `master_last_io_seconds_ago` while the link is up and `null` otherwise.
    RedisReplicationLag,
    /// Write a NATS leafnode / `JetStream` domain config into a host dir the container bind-mounts.
    ///
    /// Runs on the host, not in the container (the NATS image is scratch). `config_dir` must be
    /// `/var/lib/nucleus/<stack>/<member>/nats-leaf`, and absolute host writes need
    /// `PARTON_ALLOW_HOST_MOUNTS=1`, the same opt-in the bind mount itself needs. Writes
    /// `nats-leaf.conf` from [`TemplatedExecParams::nats_leaf`]: the server's `JetStream` domain
    /// plus either a leafnode listener (the primary cell's cluster) or leafnode remotes (a
    /// standalone peer-cell server dialing that cluster). Replaces the file atomically when its
    /// content changed; takes no secret env.
    NatsLeafConfigWrite,
}

/// Secret env var carrying the password an engine should accept after a rotation template.
pub const ROTATE_NEW_PASSWORD_ENV: &str = "PARTON_ROTATE_NEW_PASSWORD";

/// Optional secret env var on the Postgres standby templates: the replication role's password.
///
/// `pg_basebackup` and `pg_rewind` read it from the helper container's environment.
pub const STANDBY_REPL_PASSWORD_ENV: &str = "PGPASSWORD";

/// Secret env var carrying the password the engine accepts now (used to authenticate).
pub const ROTATE_OLD_PASSWORD_ENV: &str = "PARTON_ROTATE_OLD_PASSWORD";

/// Optional secret env var on the NATS mirror templates: the `nucleus` user's current password.
///
/// The `nats` CLI in the helper container reads it from its environment.
pub const NATS_PASSWORD_ENV: &str = "NATS_PASSWORD";

/// Image the NATS mirror templates run the `nats` CLI from (the NATS server image is scratch).
pub const NATS_HELPER_IMAGE: &str = "docker.io/natsio/nats-box:0.20.2";

impl TemplatedExecId {
    /// Stable wire / log label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PgStandbyBootstrap => "pg_standby_bootstrap",
            Self::PgStandbyFollow => "pg_standby_follow",
            Self::PgPromote => "pg_promote",
            Self::RedisReplicaofNoOne => "redis_replicaof_no_one",
            Self::RedisReplicaof => "redis_replicaof",
            Self::RedisClusterMeet => "redis_cluster_meet",
            Self::RedisClusterReplicate => "redis_cluster_replicate",
            Self::RedisClusterSlotsAssign => "redis_cluster_slots_assign",
            Self::RedisClusterMigrate => "redis_cluster_migrate",
            Self::RedisClusterMyId => "redis_cluster_myid",
            Self::RedisClusterSetslotImporting => "redis_cluster_setslot_importing",
            Self::RedisClusterSetslotMigrating => "redis_cluster_setslot_migrating",
            Self::RedisClusterMigrateSlotKeys => "redis_cluster_migrate_slot_keys",
            Self::PgShardBulkCopy => "pg_shard_bulk_copy",
            Self::ChRmtBootstrap => "ch_rmt_bootstrap",
            Self::ChRmtFollow => "ch_rmt_follow",
            Self::ChPromote => "ch_promote",
            Self::ChRemoteServersApply => "ch_remote_servers_apply",
            Self::ChKeeperQuorumApply => "ch_keeper_quorum_apply",
            Self::ChDistributedEnsure => "ch_distributed_ensure",
            Self::ChShardBulkCopy => "ch_shard_bulk_copy",
            Self::MongoRsInitiate => "mongo_rs_initiate",
            Self::MongoRsAdd => "mongo_rs_add",
            Self::MongoRsStepDown => "mongo_rs_step_down",
            Self::MongoConfigRsInitiate => "mongo_config_rs_initiate",
            Self::MongoConfigRsAdd => "mongo_config_rs_add",
            Self::MongoShardsvrEnable => "mongo_shardsvr_enable",
            Self::MongoAddShard => "mongo_add_shard",
            Self::MongoMoveChunk => "mongo_move_chunk",
            Self::PgRotatePassword => "pg_rotate_password",
            Self::RedisRotatePassword => "redis_rotate_password",
            Self::MongoChangeUserPassword => "mongo_change_user_password",
            Self::ChRotatePassword => "ch_rotate_password",
            Self::NatsAuthReload => "nats_auth_reload",
            Self::NatsAuthConfigWrite => "nats_auth_config_write",
            Self::PgLogicalDump => "pg_logical_dump",
            Self::PgLogicalRestore => "pg_logical_restore",
            Self::PgShardCatalogCheck => "pg_shard_catalog_check",
            Self::PgShardRangeCopy => "pg_shard_range_copy",
            Self::PgShardRangeDigest => "pg_shard_range_digest",
            Self::PgShardTableRows => "pg_shard_table_rows",
            Self::PgShardFenceSet => "pg_shard_fence_set",
            Self::PgShardFenceLift => "pg_shard_fence_lift",
            Self::PgShardSourceRangeDelete => "pg_shard_source_range_delete",
            Self::ChShardCatalogCheck => "ch_shard_catalog_check",
            Self::ChShardRangeCopy => "ch_shard_range_copy",
            Self::ChShardRangeDigest => "ch_shard_range_digest",
            Self::ChShardTableRows => "ch_shard_table_rows",
            Self::ChShardFenceSet => "ch_shard_fence_set",
            Self::ChShardFenceLift => "ch_shard_fence_lift",
            Self::ChShardSourceRangeDelete => "ch_shard_source_range_delete",
            Self::MongoRsAddMember => "mongo_rs_add_member",
            Self::MongoRsReconfigMember => "mongo_rs_reconfig_member",
            Self::NatsStreamMirrorAdd => "nats_stream_mirror_add",
            Self::NatsStreamMirrorRemove => "nats_stream_mirror_remove",
            Self::PgReplicationLag => "pg_replication_lag",
            Self::RedisReplicationLag => "redis_replication_lag",
            Self::NatsLeafConfigWrite => "nats_leaf_config_write",
        }
    }

    /// Engine and operation for the manifest-driven shard templates; `None` for every other one.
    #[must_use]
    pub(crate) fn shard_exec(self) -> Option<(ShardEngine, ShardOp)> {
        use ShardEngine::{ClickHouse, Postgres};
        Some(match self {
            Self::PgShardCatalogCheck => (Postgres, ShardOp::CatalogCheck),
            Self::PgShardRangeCopy => (Postgres, ShardOp::RangeCopy),
            Self::PgShardRangeDigest => (Postgres, ShardOp::RangeDigest),
            Self::PgShardTableRows => (Postgres, ShardOp::TableRows),
            Self::PgShardFenceSet => (Postgres, ShardOp::FenceSet),
            Self::PgShardFenceLift => (Postgres, ShardOp::FenceLift),
            Self::PgShardSourceRangeDelete => (Postgres, ShardOp::SourceRangeDelete),
            Self::ChShardCatalogCheck => (ClickHouse, ShardOp::CatalogCheck),
            Self::ChShardRangeCopy => (ClickHouse, ShardOp::RangeCopy),
            Self::ChShardRangeDigest => (ClickHouse, ShardOp::RangeDigest),
            Self::ChShardTableRows => (ClickHouse, ShardOp::TableRows),
            Self::ChShardFenceSet => (ClickHouse, ShardOp::FenceSet),
            Self::ChShardFenceLift => (ClickHouse, ShardOp::FenceLift),
            Self::ChShardSourceRangeDelete => (ClickHouse, ShardOp::SourceRangeDelete),
            _ => return None,
        })
    }

    /// Secret env allowlist for templates that take secret env: `(required, optional)` names.
    ///
    /// Credential-rotation templates, the Postgres standby templates (optional
    /// `STANDBY_REPL_PASSWORD_ENV`) and the NATS mirror templates (optional [`NATS_PASSWORD_ENV`]).
    /// Returns `None` for every other template, which must not carry secret env.
    #[must_use]
    pub fn rotation_secret_env(self) -> Option<(&'static [&'static str], &'static [&'static str])> {
        const NEW: &[&str] = &[ROTATE_NEW_PASSWORD_ENV];
        const OLD: &[&str] = &[ROTATE_OLD_PASSWORD_ENV];
        const BOTH: &[&str] = &[ROTATE_NEW_PASSWORD_ENV, ROTATE_OLD_PASSWORD_ENV];
        const REPL: &[&str] = &[STANDBY_REPL_PASSWORD_ENV];
        const NATS: &[&str] = &[NATS_PASSWORD_ENV];
        match self {
            Self::PgStandbyBootstrap | Self::PgStandbyFollow => Some((&[], REPL)),
            Self::PgRotatePassword | Self::ChRotatePassword => Some((NEW, OLD)),
            Self::RedisRotatePassword | Self::MongoChangeUserPassword => Some((BOTH, &[])),
            Self::NatsAuthReload => Some((&[], &[])),
            Self::NatsAuthConfigWrite => Some((&[], NEW)),
            Self::NatsStreamMirrorAdd | Self::NatsStreamMirrorRemove => Some((&[], NATS)),
            _ => None,
        }
    }

    /// Whether [`TemplatedExecParams`] must include a non-empty `primary_host`.
    #[must_use]
    pub fn requires_primary_conn(self) -> bool {
        matches!(
            self,
            Self::PgStandbyBootstrap
                | Self::PgStandbyFollow
                | Self::RedisReplicaof
                | Self::RedisClusterMeet
                | Self::RedisClusterMigrateSlotKeys
                | Self::PgShardBulkCopy
                | Self::ChShardBulkCopy
                | Self::ChRmtBootstrap
                | Self::ChRmtFollow
                | Self::MongoRsInitiate
                | Self::MongoRsAdd
                | Self::MongoRsAddMember
                | Self::MongoRsReconfigMember
                | Self::MongoConfigRsInitiate
                | Self::MongoConfigRsAdd
                | Self::MongoAddShard
                | Self::PgShardRangeCopy
                | Self::PgShardRangeDigest
                | Self::ChShardRangeCopy
                | Self::ChShardRangeDigest
        )
    }

    /// Whether [`TemplatedExecParams`] must include a presigned `object_url`.
    #[must_use]
    pub fn requires_object_url(self) -> bool {
        matches!(self, Self::PgLogicalDump | Self::PgLogicalRestore)
    }

    /// Whether [`TemplatedExecParams`] must include [`TemplatedExecParams::mongo_member`].
    #[must_use]
    pub fn requires_mongo_member(self) -> bool {
        matches!(self, Self::MongoRsAddMember | Self::MongoRsReconfigMember)
    }

    /// Whether [`TemplatedExecParams`] must include [`TemplatedExecParams::nats_stream`].
    #[must_use]
    pub fn requires_nats_stream(self) -> bool {
        matches!(
            self,
            Self::NatsStreamMirrorAdd | Self::NatsStreamMirrorRemove
        )
    }

    /// Whether [`TemplatedExecParams`] must include [`TemplatedExecParams::nats_leaf`].
    #[must_use]
    pub fn requires_nats_leaf(self) -> bool {
        matches!(self, Self::NatsLeafConfigWrite)
    }

    /// Whether `user` carries a Mongo replica-set / shard name (restricted charset).
    #[must_use]
    pub fn requires_mongo_rs_name(self) -> bool {
        matches!(
            self,
            Self::MongoRsInitiate
                | Self::MongoConfigRsInitiate
                | Self::MongoAddShard
                | Self::MongoMoveChunk
        )
    }

    /// Whether [`TemplatedExecParams`] must include a non-empty `cluster_node_id`.
    #[must_use]
    pub fn requires_cluster_node_id(self) -> bool {
        matches!(
            self,
            Self::RedisClusterReplicate
                | Self::RedisClusterMigrate
                | Self::RedisClusterSetslotImporting
                | Self::RedisClusterSetslotMigrating
        )
    }

    /// Whether [`TemplatedExecParams`] must include a valid slot range.
    #[must_use]
    pub fn requires_slot_range(self) -> bool {
        matches!(
            self,
            Self::RedisClusterSlotsAssign
                | Self::RedisClusterMigrate
                | Self::RedisClusterSetslotImporting
                | Self::RedisClusterSetslotMigrating
                | Self::RedisClusterMigrateSlotKeys
        )
    }

    /// Whether [`TemplatedExecParams`] must include a non-empty validated `topology_peers`.
    #[must_use]
    pub fn requires_topology_peers(self) -> bool {
        matches!(self, Self::ChRemoteServersApply | Self::ChKeeperQuorumApply)
    }

    /// Whether [`TemplatedExecParams`] must include a cluster name in `user`.
    #[must_use]
    pub fn requires_ch_cluster_name(self) -> bool {
        matches!(self, Self::ChRemoteServersApply | Self::ChDistributedEnsure)
    }

    /// Default primary port when `primary_port` is `0` for templates that need a host.
    #[must_use]
    pub fn default_primary_port(self) -> u16 {
        match self {
            Self::RedisReplicaof | Self::RedisClusterMeet | Self::RedisClusterMigrateSlotKeys => {
                6379
            }
            Self::ChRmtBootstrap | Self::ChKeeperQuorumApply => 9181,
            Self::ChRmtFollow => 8123,
            Self::ChRemoteServersApply
            | Self::ChShardBulkCopy
            | Self::ChShardRangeCopy
            | Self::ChShardRangeDigest => 9000,
            Self::MongoRsInitiate
            | Self::MongoRsAdd
            | Self::MongoRsAddMember
            | Self::MongoRsReconfigMember
            | Self::MongoConfigRsInitiate
            | Self::MongoConfigRsAdd
            | Self::MongoAddShard => 27017,
            _ => 5432,
        }
    }
}

/// Max slots included in one `CLUSTER ADDSLOTS` / SETSLOT batch argv.
pub const TEMPLATED_EXEC_MAX_SLOT_BATCH: u16 = 64;

/// Max length of a presigned [`TemplatedExecParams::object_url`].
const OBJECT_URL_MAX_LEN: usize = 8192;

/// Presigned object URL for the logical dump / restore templates.
///
/// The query string is a bearer credential until it expires, so `Debug` prints `<redacted>`
/// and Parton keeps the value out of logs, errors and responses.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct PresignedObjectUrl(pub String);

impl PresignedObjectUrl {
    /// The URL as sent on the wire.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether no URL was given.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl std::fmt::Debug for PresignedObjectUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_empty() {
            f.write_str("PresignedObjectUrl(\"\")")
        } else {
            f.write_str("PresignedObjectUrl(<redacted>)")
        }
    }
}

impl From<String> for PresignedObjectUrl {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for PresignedObjectUrl {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

/// Max priority [`MongoMemberParam::priority`] accepts (`MongoDB`'s own limit).
pub const MONGO_MEMBER_MAX_PRIORITY: u16 = 1000;

/// Member settings for [`TemplatedExecId::MongoRsAddMember`] and
/// [`TemplatedExecId::MongoRsReconfigMember`].
///
/// `priority` is `0..=1000` and `votes` is `0` or `1`. A member with a priority above `0` must
/// vote, as `MongoDB` requires.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MongoMemberParam {
    /// Election priority (`0` never becomes primary).
    pub priority: u16,
    /// Votes (`0` or `1`).
    pub votes: u8,
    /// Reconfig only: `rs.reconfig(conf, {force: true})` on the targeted member, for when no
    /// majority is left. Rejected on add.
    #[serde(default)]
    pub force: bool,
}

impl MongoMemberParam {
    fn validate(self, template: TemplatedExecId) -> anyhow::Result<Self> {
        if self.priority > MONGO_MEMBER_MAX_PRIORITY
            || self.votes > 1
            || (self.priority > 0 && self.votes == 0)
            || (self.force && !matches!(template, TemplatedExecId::MongoRsReconfigMember))
        {
            anyhow::bail!("mongo_member_invalid");
        }
        Ok(self)
    }
}

/// Max subjects [`NatsStreamParam::subjects`] accepts.
const NATS_MAX_SUBJECTS: usize = 64;

/// Stream names for the NATS mirror templates.
///
/// Names and `domain` are `[A-Za-z0-9_-]`, at most 64 characters. `subjects` tokens are
/// `[A-Za-z0-9_-]`, `*`, or a final `>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatsStreamParam {
    /// Stream on this server: the mirror to create, or the mirror to make writable.
    pub stream: String,
    /// Add only: stream to mirror (defaults to `stream`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Add only: `JetStream` domain of the source server (mirror `external.api` is
    /// `$JS.<domain>.API`). Empty means the source is in this server's domain.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    /// Remove only (required there): subjects the stream takes writes on once it is no longer a
    /// mirror. Must be empty on add, since a mirror has no subjects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<String>,
}

impl NatsStreamParam {
    fn validate(&self, template: TemplatedExecId) -> anyhow::Result<Self> {
        let stream = self.stream.trim();
        if !nats_name_allowed(stream) {
            anyhow::bail!("nats_stream_invalid");
        }
        let add = matches!(template, TemplatedExecId::NatsStreamMirrorAdd);
        let source = self.source.trim();
        let domain = self.domain.trim();
        let (source, domain) = if add {
            let source = if source.is_empty() { stream } else { source };
            if !nats_name_allowed(source) || (!domain.is_empty() && !nats_name_allowed(domain)) {
                anyhow::bail!("nats_stream_invalid");
            }
            (source.to_string(), domain.to_string())
        } else {
            if !source.is_empty() || !domain.is_empty() {
                anyhow::bail!("nats_stream_invalid");
            }
            (String::new(), String::new())
        };
        let subjects: Vec<String> = self.subjects.iter().map(|s| s.trim().to_string()).collect();
        let subjects_ok = if add {
            subjects.is_empty()
        } else {
            !subjects.is_empty()
                && subjects.len() <= NATS_MAX_SUBJECTS
                && subjects.iter().all(|s| nats_subject_allowed(s))
        };
        if !subjects_ok {
            anyhow::bail!("nats_subjects_invalid");
        }
        Ok(Self {
            stream: stream.to_string(),
            source,
            domain,
            subjects,
        })
    }
}

fn nats_name_allowed(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn nats_subject_allowed(subject: &str) -> bool {
    if subject.is_empty() || subject.len() > 255 {
        return false;
    }
    let tokens: Vec<&str> = subject.split('.').collect();
    let last = tokens.len() - 1;
    tokens.iter().enumerate().all(|(i, t)| {
        *t == "*"
            || (*t == ">" && i == last)
            || (!t.is_empty()
                && t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    })
}

/// Max leafnode remote URLs [`NatsLeafParam::remotes`] accepts.
pub const NATS_LEAF_MAX_REMOTES: usize = 8;

/// Leafnode settings for [`TemplatedExecId::NatsLeafConfigWrite`].
///
/// Set exactly one of `listen_port` (a server in the primary cell's cluster that accepts
/// leafnode connections) and `remotes` (a standalone peer-cell server that dials that cluster).
/// `domain` is the server's `JetStream` domain, `[A-Za-z0-9_-]` and at most 64 characters; a
/// peer mirrors with `external.api = $JS.<hub domain>.API`. `remotes` are
/// `nats-leaf://host:port` or `nats://host:port` with a plain host name or IPv4 address.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatsLeafParam {
    /// `JetStream` domain of this server.
    pub domain: String,
    /// Leafnode listen port (hub mode); `0` when this server dials out instead.
    #[serde(default)]
    pub listen_port: u16,
    /// Leafnode remote URLs (peer mode); empty in hub mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remotes: Vec<String>,
}

impl NatsLeafParam {
    fn validate(&self) -> anyhow::Result<Self> {
        let domain = self.domain.trim();
        if !nats_name_allowed(domain) {
            anyhow::bail!("nats_leaf_invalid");
        }
        let remotes: Vec<String> = self.remotes.iter().map(|r| r.trim().to_string()).collect();
        let hub = self.listen_port != 0;
        let peer = !remotes.is_empty();
        if hub == peer
            || remotes.len() > NATS_LEAF_MAX_REMOTES
            || !remotes.iter().all(|r| nats_leaf_remote_allowed(r))
        {
            anyhow::bail!("nats_leaf_invalid");
        }
        Ok(Self {
            domain: domain.to_string(),
            listen_port: self.listen_port,
            remotes,
        })
    }
}

/// `nats-leaf://host:port` or `nats://host:port`; host `[A-Za-z0-9.-]`, port `1..=65535`.
fn nats_leaf_remote_allowed(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("nats-leaf://")
        .or_else(|| url.strip_prefix("nats://"))
    else {
        return false;
    };
    let Some((host, port)) = rest.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['.', '-'])
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

/// Typed parameters for standby / Redis / CLUSTER templates.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemplatedExecParams {
    /// Primary / peer hostname or IP (required for PG standby, Redis REPLICAOF, CLUSTER MEET).
    #[serde(default)]
    pub primary_host: String,
    /// Primary / peer port (`0` → template default: `5432` PG, `6379` Redis).
    #[serde(default)]
    pub primary_port: u16,
    /// Replication / DB user (defaults to `nucleus` when empty for PG standby / `PgPromote`).
    #[serde(default)]
    pub user: String,
    /// Redis Cluster node id (required for REPLICATE / MIGRATE).
    #[serde(default)]
    pub cluster_node_id: String,
    /// Inclusive slot range start (`0..=16383`).
    #[serde(default)]
    pub slot_start: u16,
    /// Inclusive slot range end (`0..=16383`).
    #[serde(default)]
    pub slot_end: u16,
    /// Bounded topology peer list for `ClickHouse` Distributed / Keeper quorum.
    ///
    /// Keeper: `host:port,host:port`. Remote servers: `shard@host:port,shard@host:port`.
    #[serde(default)]
    pub topology_peers: String,
    /// Presigned `PUT` (dump) or `GET` (restore) URL for the logical dump / restore templates.
    #[serde(default)]
    pub object_url: PresignedObjectUrl,
    /// Lowercase hex SHA-256 the restore template expects the downloaded object to have.
    #[serde(default)]
    pub expected_sha256: String,
    /// Table a `Pg*Shard*` / `Ch*Shard*` template works on (identifiers only, quoted by Parton).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_table: Option<ShardTableRef>,
    /// Key range for the shard range templates (copy, digest, fence, source delete).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_range: Option<ShardKeyRangeParam>,
    /// Host dir [`TemplatedExecId::NatsAuthConfigWrite`] writes `nats-auth.conf` into, or
    /// [`TemplatedExecId::NatsLeafConfigWrite`] writes `nats-leaf.conf` into.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub config_dir: String,
    /// Member priority and votes for the Mongo add-member / reconfig-member templates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mongo_member: Option<MongoMemberParam>,
    /// Stream names for the NATS mirror templates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nats_stream: Option<NatsStreamParam>,
    /// Leafnode / domain settings for [`TemplatedExecId::NatsLeafConfigWrite`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nats_leaf: Option<NatsLeafParam>,
}

impl TemplatedExecParams {
    /// Validate and normalize params for `template`.
    ///
    /// # Errors
    ///
    /// `primary_host_empty` / `primary_host_invalid` / `user_invalid` /
    /// `cluster_node_id_empty` / `cluster_node_id_invalid` / `slot_range_invalid` /
    /// `object_url_empty` / `object_url_invalid` / `expected_sha256_invalid` /
    /// `mongo_member_missing` / `mongo_member_invalid` / `nats_stream_missing` /
    /// `nats_stream_invalid` / `nats_subjects_invalid` / `nats_leaf_missing` /
    /// `nats_leaf_invalid` / `config_dir_empty` / `config_dir_invalid`.
    pub fn validate_for(
        &self,
        template: TemplatedExecId,
    ) -> anyhow::Result<ValidatedTemplatedExecParams> {
        let (primary_host, primary_port, mut user) = self.validate_primary_conn(template)?;
        let mut slot_start = 0u16;
        let mut slot_end = 0u16;

        if matches!(template, TemplatedExecId::MongoMoveChunk) {
            let u = self.user.trim();
            if u.is_empty() || !templated_user_allowed(u) {
                anyhow::bail!("user_invalid");
            }
            user = u.to_string();
            slot_start = self.slot_start;
        }

        let cluster_node_id = self.validate_cluster_node_id(template)?;
        if template.requires_slot_range() {
            (slot_start, slot_end) = self.validate_slot_range(template)?;
        }
        let topology_peers = self.validate_topology_peers(template)?;

        if template.requires_ch_cluster_name() {
            let u = self.user.trim();
            if u.is_empty() || !templated_user_allowed(u) {
                anyhow::bail!("user_invalid");
            }
            user = u.to_string();
        }

        let object_url = self.validate_object_url(template)?;
        let expected_sha256 = self.validate_expected_sha256(template)?;
        let shard = self.validate_shard_target(template)?;
        let config_dir = self.validate_config_dir(template)?;
        let mongo_member = if template.requires_mongo_member() {
            let member = self
                .mongo_member
                .ok_or_else(|| anyhow::anyhow!("mongo_member_missing"))?;
            Some(member.validate(template)?)
        } else {
            None
        };
        let nats_stream = if template.requires_nats_stream() {
            let stream = self
                .nats_stream
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("nats_stream_missing"))?;
            Some(stream.validate(template)?)
        } else {
            None
        };
        let nats_leaf = if template.requires_nats_leaf() {
            let leaf = self
                .nats_leaf
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("nats_leaf_missing"))?;
            Some(leaf.validate()?)
        } else {
            None
        };

        // Testing Postgres promote, logical dump / restore and the Postgres shard templates: same
        // default user as standby (`nucleus`); allow override.
        if matches!(
            template,
            TemplatedExecId::PgPromote
                | TemplatedExecId::PgLogicalDump
                | TemplatedExecId::PgLogicalRestore
                | TemplatedExecId::PgReplicationLag
        ) || matches!(template.shard_exec(), Some((ShardEngine::Postgres, _)))
        {
            let u = self.user.trim();
            if u.is_empty() {
                user = "nucleus".to_string();
            } else if !templated_user_allowed(u) {
                anyhow::bail!("user_invalid");
            } else {
                user = u.to_string();
            }
        }

        Ok(ValidatedTemplatedExecParams {
            primary_host,
            primary_port,
            user,
            cluster_node_id,
            slot_start,
            slot_end,
            topology_peers,
            object_url,
            expected_sha256,
            shard,
            config_dir,
            mongo_member,
            nats_stream,
            nats_leaf,
        })
    }

    fn validate_config_dir(&self, template: TemplatedExecId) -> anyhow::Result<String> {
        let last = match template {
            TemplatedExecId::NatsAuthConfigWrite => NATS_AUTH_CONFIG_DIR_NAME,
            TemplatedExecId::NatsLeafConfigWrite => NATS_LEAF_CONFIG_DIR_NAME,
            _ => return Ok(String::new()),
        };
        let dir = self.config_dir.trim();
        if dir.is_empty() {
            anyhow::bail!("config_dir_empty");
        }
        if !nats_config_dir_allowed(dir, last) {
            anyhow::bail!("config_dir_invalid");
        }
        Ok(dir.to_string())
    }

    /// Syntax checks only; the SSRF host check runs when the transfer starts.
    fn validate_object_url(&self, template: TemplatedExecId) -> anyhow::Result<PresignedObjectUrl> {
        if !template.requires_object_url() {
            return Ok(PresignedObjectUrl::default());
        }
        let raw = self.object_url.as_str().trim();
        if raw.is_empty() {
            anyhow::bail!("object_url_empty");
        }
        if raw.len() > OBJECT_URL_MAX_LEN {
            anyhow::bail!("object_url_invalid");
        }
        // Parse errors echo the input, so they are dropped rather than wrapped.
        let Ok(url) = reqwest::Url::parse(raw) else {
            anyhow::bail!("object_url_invalid");
        };
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none_or(str::is_empty)
            || !url.username().is_empty()
            || url.password().is_some()
        {
            anyhow::bail!("object_url_invalid");
        }
        Ok(PresignedObjectUrl(raw.to_string()))
    }

    fn validate_expected_sha256(&self, template: TemplatedExecId) -> anyhow::Result<String> {
        if !matches!(template, TemplatedExecId::PgLogicalRestore) {
            return Ok(String::new());
        }
        let hex = self.expected_sha256.trim();
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            anyhow::bail!("expected_sha256_invalid");
        }
        Ok(hex.to_ascii_lowercase())
    }

    fn validate_shard_target(
        &self,
        template: TemplatedExecId,
    ) -> anyhow::Result<Option<ValidatedShardTarget>> {
        let Some((_, op)) = template.shard_exec() else {
            return Ok(None);
        };
        let table = self
            .shard_table
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("shard_table_missing"))?;
        let range = if op.needs_key_range() {
            let range = self
                .key_range
                .ok_or_else(|| anyhow::anyhow!("key_range_missing"))?;
            range.validate()?;
            Some(range)
        } else {
            None
        };
        Ok(Some(ValidatedShardTarget::new(table, range)?))
    }

    fn validate_primary_conn(
        &self,
        template: TemplatedExecId,
    ) -> anyhow::Result<(String, u16, String)> {
        let mut primary_host = String::new();
        let mut primary_port = template.default_primary_port();
        let mut user = String::new();

        if !template.requires_primary_conn() {
            return Ok((primary_host, primary_port, user));
        }

        let host = self.primary_host.trim();
        if host.is_empty() {
            anyhow::bail!("primary_host_empty");
        }
        if !templated_host_allowed(host) {
            anyhow::bail!("primary_host_invalid");
        }
        primary_host = host.to_string();
        primary_port = if self.primary_port == 0 {
            template.default_primary_port()
        } else {
            self.primary_port
        };
        // PG standby / bulk-copy: database user. Mongo initiate: replica-set name in `user`.
        if matches!(
            template,
            TemplatedExecId::PgStandbyBootstrap
                | TemplatedExecId::PgStandbyFollow
                | TemplatedExecId::PgShardBulkCopy
        ) {
            let u = self.user.trim();
            if u.is_empty() {
                user = "nucleus".to_string();
            } else if !templated_user_allowed(u) {
                anyhow::bail!("user_invalid");
            } else {
                user = u.to_string();
            }
        } else if template.requires_mongo_rs_name()
            && !matches!(template, TemplatedExecId::MongoMoveChunk)
        {
            let u = self.user.trim();
            let default = if matches!(template, TemplatedExecId::MongoConfigRsInitiate) {
                "cfg0"
            } else {
                "rs0"
            };
            if u.is_empty() {
                user = default.to_string();
            } else if !templated_user_allowed(u) {
                anyhow::bail!("user_invalid");
            } else {
                user = u.to_string();
            }
        }

        Ok((primary_host, primary_port, user))
    }

    fn validate_cluster_node_id(&self, template: TemplatedExecId) -> anyhow::Result<String> {
        if !template.requires_cluster_node_id() {
            return Ok(String::new());
        }
        let id = self.cluster_node_id.trim();
        if id.is_empty() {
            anyhow::bail!("cluster_node_id_empty");
        }
        if !templated_cluster_node_id_allowed(id) {
            anyhow::bail!("cluster_node_id_invalid");
        }
        Ok(id.to_string())
    }

    fn validate_slot_range(&self, template: TemplatedExecId) -> anyhow::Result<(u16, u16)> {
        let slot_start = self.slot_start;
        let slot_end = self.slot_end;
        if slot_start > 16_383 || slot_end > 16_383 || slot_start > slot_end {
            anyhow::bail!("slot_range_invalid");
        }
        let count = u32::from(slot_end - slot_start) + 1;
        if matches!(
            template,
            TemplatedExecId::RedisClusterMigrate
                | TemplatedExecId::RedisClusterSetslotImporting
                | TemplatedExecId::RedisClusterSetslotMigrating
                | TemplatedExecId::RedisClusterMigrateSlotKeys
        ) {
            // One slot per docker exec; the control plane / orchestrator batches via multiple enqueues.
            if slot_start != slot_end {
                anyhow::bail!("slot_range_invalid");
            }
        } else if count > u32::from(TEMPLATED_EXEC_MAX_SLOT_BATCH) {
            anyhow::bail!("slot_range_invalid");
        }
        Ok((slot_start, slot_end))
    }

    fn validate_topology_peers(&self, template: TemplatedExecId) -> anyhow::Result<String> {
        if !template.requires_topology_peers() {
            return Ok(String::new());
        }
        let raw = self.topology_peers.trim();
        if raw.is_empty() {
            anyhow::bail!("topology_peers_empty");
        }
        if raw.len() > 4096 {
            anyhow::bail!("topology_peers_too_long");
        }
        let parts: Vec<&str> = raw.split(',').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            anyhow::bail!("topology_peers_empty");
        }
        if parts.len() > 64 {
            anyhow::bail!("topology_peers_too_many");
        }
        let shard_form = matches!(template, TemplatedExecId::ChRemoteServersApply);
        for part in &parts {
            if shard_form {
                let Some((shard, hostport)) = part.split_once('@') else {
                    anyhow::bail!("topology_peers_invalid");
                };
                if shard.is_empty() || !shard.chars().all(|c| c.is_ascii_digit()) || shard.len() > 8
                {
                    anyhow::bail!("topology_peers_invalid");
                }
                let Some((host, port)) = hostport.rsplit_once(':') else {
                    anyhow::bail!("topology_peers_invalid");
                };
                if !templated_host_allowed(host) {
                    anyhow::bail!("topology_peers_invalid");
                }
                if port.parse::<u16>().is_err() {
                    anyhow::bail!("topology_peers_invalid");
                }
            } else {
                let Some((host, port)) = part.rsplit_once(':') else {
                    anyhow::bail!("topology_peers_invalid");
                };
                if !templated_host_allowed(host) {
                    anyhow::bail!("topology_peers_invalid");
                }
                if port.parse::<u16>().is_err() {
                    anyhow::bail!("topology_peers_invalid");
                }
            }
        }
        Ok(parts.join(","))
    }
}

/// Normalized params after [`TemplatedExecParams::validate_for`].
#[derive(Debug, Clone)]
pub struct ValidatedTemplatedExecParams {
    /// Validated primary / peer host.
    pub primary_host: String,
    /// Validated primary / peer port.
    pub primary_port: u16,
    /// Validated DB / replication user (empty for Redis templates).
    pub user: String,
    /// Validated Redis Cluster node id (empty when unused).
    pub cluster_node_id: String,
    /// Inclusive slot range start.
    pub slot_start: u16,
    /// Inclusive slot range end.
    pub slot_end: u16,
    /// Validated topology peer list (empty when unused).
    pub topology_peers: String,
    /// Validated presigned object URL (empty when unused).
    pub object_url: PresignedObjectUrl,
    /// Validated lowercase hex SHA-256 the restore expects (empty when unused).
    pub expected_sha256: String,
    /// Validated shard table and key range (shard templates only).
    pub shard: Option<ValidatedShardTarget>,
    /// Validated NATS auth or leaf config dir (empty when unused).
    pub config_dir: String,
    /// Validated member settings (Mongo add-member / reconfig-member only).
    pub mongo_member: Option<MongoMemberParam>,
    /// Validated stream names, `source` defaulted (NATS mirror templates only).
    pub nats_stream: Option<NatsStreamParam>,
    /// Validated leafnode settings (NATS leaf config write only).
    pub nats_leaf: Option<NatsLeafParam>,
}

/// Host root every NATS config-write `config_dir` sits under.
pub(crate) const NATS_AUTH_CONFIG_ROOT: &str = "/var/lib/nucleus";

/// Last path segment of a NATS auth config dir.
pub(crate) const NATS_AUTH_CONFIG_DIR_NAME: &str = "nats-auth";

/// Last path segment of a NATS leaf config dir.
pub(crate) const NATS_LEAF_CONFIG_DIR_NAME: &str = "nats-leaf";

/// `true` only for `/var/lib/nucleus/<seg>/<seg>/nats-auth` with `[A-Za-z0-9_-]` segments.
#[cfg(test)]
pub(crate) fn nats_auth_config_dir_allowed(dir: &str) -> bool {
    nats_config_dir_allowed(dir, NATS_AUTH_CONFIG_DIR_NAME)
}

/// `true` only for `/var/lib/nucleus/<seg>/<seg>/<last>` with `[A-Za-z0-9_-]` segments.
///
/// That shape is the whole carve-out for host writes: no `.` / `..`, no other root, no extra
/// depth, and the file name is fixed by the template.
pub(crate) fn nats_config_dir_allowed(dir: &str, last_segment: &str) -> bool {
    let Some(rest) = dir
        .strip_prefix(NATS_AUTH_CONFIG_ROOT)
        .and_then(|r| r.strip_prefix('/'))
    else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let [stack, member, last] = parts.as_slice() else {
        return false;
    };
    let seg_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };
    seg_ok(stack) && seg_ok(member) && *last == last_segment
}

fn templated_host_allowed(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.contains([
            ' ', '\t', '\n', '\r', ';', '|', '&', '$', '`', '(', ')', '<', '>', '"', '\'', '\\',
            '\0',
        ])
}

fn templated_user_allowed(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 63
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn templated_cluster_node_id_allowed(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_hexdigit())
}

/// Spec for [`ContainerActionKind::TemplatedExec`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemplatedExecSpec {
    /// Allowlisted template id (enum; unknown wire values fail deserialize).
    pub template: TemplatedExecId,
    /// Typed params (host/port/user for standby templates).
    #[serde(default)]
    pub params: TemplatedExecParams,
}

impl ContainerActionKind {
    /// Stable lowercase wire string for this action kind (matches the queue `action_kind`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Logs => "logs",
            Self::Inspect => "inspect",
            Self::Deploy => "deploy",
            Self::EnsureNetwork => "ensure_network",
            Self::ProbeHost => "probe_host",
            Self::Diagnostic => "diagnostic",
            Self::WireguardPeer => "wireguard_peer",
            Self::EnsureDockerImage => "ensure_docker_image",
            Self::GrowFs => "grow_fs",
            Self::TemplatedExec => "templated_exec",
        }
    }
}

/// `WireGuard` peer parameters for [`ContainerActionKind::WireguardPeer`] (`wg set` on the host).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireguardPeerSpec {
    /// Peer's Wireguard public key.
    pub peer_public_key: String,
    /// Peer endpoint (`host:port`).
    pub endpoint: String,
    /// Comma-separated allowed IPs / CIDRs routed to the peer.
    pub allowed_ips: String,
}

/// Bind mount for `docker run -v`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeMount {
    /// Absolute host path to mount.
    pub host_path: String,
    /// Mount target path inside the container.
    pub container_path: String,
    /// When `true`, the mount is read-only (`:ro`).
    #[serde(default)]
    pub read_only: bool,
}

/// Container resource limits applied at `docker run`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Memory limit in mebibytes (`--memory`); `0` disables the limit.
    pub memory_mb: u32,
    /// CPU shares (`--cpu-shares`); `0` disables the setting.
    pub cpu_shares: u32,
}

/// Resolved secret env var for deploy; injected with `docker run --env-file` (never `-e NAME=value`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretEnvVar {
    /// Env var name (`[A-Z_][A-Z0-9_]*`).
    pub name: String,
    /// Resolved secret value (must not contain newlines).
    pub value: String,
}

/// Docker `--health-cmd` wiring (HTTP check inside the container network namespace).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerHealthCheck {
    /// HTTP path probed inside the container (leading `/` optional).
    pub endpoint: String,
    /// Port the health check connects to on `127.0.0.1` inside the container.
    pub internal_port: u16,
    /// Interval between health checks in seconds.
    pub interval_secs: u32,
    /// Per-check timeout in seconds.
    pub timeout_secs: u32,
}

/// Request payload for a container action invocation on a specific node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerActionRequest {
    /// Target node id (used to guard node-scoped handoff payloads).
    pub node_id: String,
    /// Container name or id the action targets (also used as a log label for some kinds).
    pub container_ref: String,
    /// The lifecycle / inspection operation to perform.
    pub action: ContainerActionKind,
    /// For [`ContainerActionKind::Logs`], the number of trailing log lines to fetch.
    pub tail_lines: Option<u32>,
    /// Registry image reference (required for deploy and `ensure_docker_image`).
    #[serde(default)]
    pub image_ref: Option<String>,
    /// Non-secret `NAME=value` env vars passed via `-e`.
    #[serde(default)]
    pub env_vars: Vec<String>,
    /// Deploy-only: passed via a short-lived `--env-file` so values never appear in `-e` args.
    #[serde(default)]
    pub secret_env_vars: Vec<SecretEnvVar>,
    /// Port mappings (`host:container` or `bind:host:container`) passed via `-p`.
    #[serde(default)]
    pub port_mappings: Vec<String>,
    /// Each entry is passed to `docker run --add-host …` (e.g. `host.docker.internal:host-gateway`).
    #[serde(default)]
    pub extra_hosts: Vec<String>,
    /// When set, `docker run --entrypoint …` is emitted before the image ref.
    #[serde(default)]
    pub entrypoint: Option<String>,
    /// Arguments after the image ref (replaces image CMD), e.g. `-c` and a shell script.
    /// Each entry is usually a JSON string. Non-string values (e.g. pre-claim `{"$secret_ref":…}`)
    /// are rejected at execution: the control plane should resolve before Parton runs the command.
    #[serde(default)]
    pub command: Vec<serde_json::Value>,
    /// When set (e.g. `unless-stopped`), passed to `docker run --restart …`.
    #[serde(default)]
    pub restart_policy: Option<String>,
    /// Bind mounts passed via `-v`.
    #[serde(default)]
    pub volume_mounts: Vec<VolumeMount>,
    /// Optional CPU / memory limits.
    #[serde(default)]
    pub resource_limits: Option<ResourceLimits>,
    /// Optional Docker health check wiring.
    #[serde(default)]
    pub health_check: Option<ContainerHealthCheck>,
    /// Docker labels applied via `--label`.
    #[serde(default)]
    pub labels: HashMap<String, String>,
    /// When set, `docker run --network …` is emitted for [`ContainerActionKind::Deploy`].
    #[serde(default)]
    pub network: Option<String>,
    /// When [`ContainerActionKind::Diagnostic`] is selected, must be set.
    #[serde(default)]
    pub diagnostic: Option<DiagnosticSpec>,
    /// When [`ContainerActionKind::WireguardPeer`] is selected, must be set.
    #[serde(default)]
    pub wireguard_peer: Option<WireguardPeerSpec>,
    /// When [`ContainerActionKind::GrowFs`] is selected, must be set.
    #[serde(default)]
    pub grow_fs: Option<GrowFsSpec>,
    /// When [`ContainerActionKind::TemplatedExec`] is selected, must be set.
    #[serde(default)]
    pub templated_exec: Option<TemplatedExecSpec>,
    /// When set, destructive actions (`Stop`, `Restart`, deploy pre-cleanup) only apply if
    /// `docker inspect` reports this container id for `container_ref`. Prevents a
    /// stale stop or redeploy request from killing a newer container that reused the same name.
    #[serde(default)]
    pub expected_container_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_promote_validate_defaults_user_to_nucleus() {
        let v = TemplatedExecParams::default()
            .validate_for(TemplatedExecId::PgPromote)
            .expect("ok");
        assert_eq!(v.user, "nucleus");
    }

    #[test]
    fn pg_promote_validate_keeps_custom_user() {
        let v = TemplatedExecParams {
            user: "postgres".into(),
            ..Default::default()
        }
        .validate_for(TemplatedExecId::PgPromote)
        .expect("ok");
        assert_eq!(v.user, "postgres");
    }

    #[test]
    fn pg_promote_validate_rejects_invalid_user() {
        let err = TemplatedExecParams {
            user: "bad;user".into(),
            ..Default::default()
        }
        .validate_for(TemplatedExecId::PgPromote)
        .expect_err("user_invalid");
        assert!(err.to_string().contains("user_invalid"));
    }
}

/// Normalized response shape returned by action executors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContainerActionResponse {
    /// Action kind that was dispatched (echo of the request).
    pub action: ContainerActionKind,
    /// Container name, network name, or host label the action targeted.
    pub container_ref: String,
    /// `true` when the backend completed successfully; `false` for skipped/failed outcomes
    /// that still return a structured response (see `message` / `payload`).
    pub success: bool,
    /// Short operator-facing summary (e.g. `restart succeeded`, skip reason).
    pub message: String,
    /// Structured, action-specific result (logs text, inspect JSON, probe metrics, …).
    pub payload: serde_json::Value,
}
