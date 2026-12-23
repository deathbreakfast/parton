//! Allowlisted in-container engine ops (`TemplatedExec`).
//!
//! Builds fixed `docker` argv vectors from [`TemplatedExecId`](crate::TemplatedExecId) and runs
//! them inside the target container. Promote paths treat not-in-recovery and already-master as
//! idempotent success. Redis coverage includes `REPLICAOF` follow, cluster meet / replicate /
//! slot assign / migrate, and slot-key `MIGRATE`. Postgres shard copy uses
//! [`TemplatedExecId::PgShardBulkCopy`] on `nucleus_rebalance_lab`; `ClickHouse` shard copy uses
//! [`TemplatedExecId::ChShardBulkCopy`] on `default.nucleus_rebalance_lab`. `MongoDB` replica-set
//! and sharded templates run `mongosh --eval` scripts. `ClickHouse` distributed / Keeper quorum
//! templates apply remote-server and quorum configuration inside the container.
//!
//! Manifest-driven shard templates (`PgShard*` / `ChShard*`) work on one table named by
//! [`ShardTableRef`](crate::ShardTableRef) and, except the catalog check and row count, one
//! [`ShardKeyRangeParam`](crate::ShardKeyRangeParam). They check the catalog, copy a key range to
//! a peer (replacing what the peer holds there), digest a range on both sides, count a table's
//! rows, set and lift a write fence, and delete a moved range from the source. Hash ranges use
//! plain modulo, `((key % modulus) + modulus) % modulus`, with no seed
//! ([`shard_hash_bucket`](crate::shard_hash_bucket)). Sequential keys spread evenly, but keys that
//! cluster or share a stride with the modulus can fill some buckets far more than others.
//!
//! Credential-rotation templates ([`TemplatedExecId::PgRotatePassword`],
//! [`TemplatedExecId::RedisRotatePassword`], [`TemplatedExecId::MongoChangeUserPassword`],
//! [`TemplatedExecId::ChRotatePassword`], [`TemplatedExecId::NatsAuthReload`],
//! [`TemplatedExecId::NatsAuthConfigWrite`]) change the password a running engine accepts. Apart
//! from the Postgres standby and NATS mirror templates, they are the only templates that take
//! `secret_env_vars`, and only the names [`TemplatedExecId::rotation_secret_env`] allows. Parton hands the values to
//! `docker exec --env-file` through a short-lived `0600` file, so they never reach argv. The
//! exception is [`TemplatedExecId::NatsAuthConfigWrite`], which runs on the host: it writes the
//! NATS auth config into the dir the scratch NATS image bind-mounts, storing only a bcrypt hash
//! of the new password, and [`TemplatedExecId::NatsAuthReload`] then makes the server re-read it.
//!
//! [`TemplatedExecId::PgStandbyBootstrap`] and [`TemplatedExecId::PgStandbyFollow`] accept an
//! optional `PGPASSWORD` secret env var. When present, it reaches the `pg_basebackup` /
//! `pg_rewind` helper containers through `docker run --env-file` and `--no-password` is dropped,
//! so a standby can authenticate to a password-only primary.
//!
//! Logical backup templates ([`TemplatedExecId::PgLogicalDump`],
//! [`TemplatedExecId::PgLogicalRestore`]) move a whole-database `pg_dump -Fc` object through a
//! presigned URL in `object_url`. Parton streams the bytes between `docker exec` and a plain HTTP
//! `PUT` / `GET` on the host, hashing them on the way, so the payload carries no storage key and
//! the Postgres image needs no HTTP client. The URL never reaches logs, errors or responses.
//!
//! Cross-cell templates: [`TemplatedExecId::MongoRsAddMember`] adds a replica-set member with a
//! given priority and votes (a peer-cell member at priority 0 and 0 votes), and
//! [`TemplatedExecId::MongoRsReconfigMember`] raises them on a cross-cell promote, with an
//! optional forced reconfig when the primary's cell has no majority left.
//! [`TemplatedExecId::NatsStreamMirrorAdd`] creates a `JetStream` mirror through a peer-cell NATS
//! server and [`TemplatedExecId::NatsStreamMirrorRemove`] removes the mirror config so the stream
//! takes writes. Both run the `nats` CLI from a one-shot
//! [`NATS_HELPER_IMAGE`](crate::NATS_HELPER_IMAGE) container on the NATS container's network, with
//! an optional [`NATS_PASSWORD_ENV`](crate::NATS_PASSWORD_ENV) secret env var.
//! [`TemplatedExecId::NatsLeafConfigWrite`] runs on the host like the auth config write: it
//! writes the leafnode / `JetStream` domain config a cross-cell NATS setup needs (a leafnode
//! listener on the primary cell's cluster, or a remote on the standalone peer-cell server) into
//! the dir the NATS container bind-mounts.
//! [`TemplatedExecId::PgReplicationLag`] and [`TemplatedExecId::RedisReplicationLag`] read a
//! member's replication lag and return parsed fields, `lag_secs` among them, in the response
//! payload.
//!
//! The control plane / orchestrator owns role swap and reconcile orchestration; deploy,
//! [`GrowFs`](crate::GrowFsSpec), and diagnostic action kinds live in sibling modules.
//!
//! # Examples
//!
//! Testing Postgres promote (`user` defaults to `nucleus` when empty):
//!
//! ```no_run
//! use parton::{TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let promote = TemplatedExecSpec {
//!     template: TemplatedExecId::PgPromote,
//!     params: TemplatedExecParams {
//!         user: "nucleus".into(),
//!         ..Default::default()
//!     },
//! };
//! let _ = promote;
//! ```
//!
//! Redis follow (default port `6379` when `primary_port` is `0`):
//!
//! ```no_run
//! use parton::{TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let follow = TemplatedExecSpec {
//!     template: TemplatedExecId::RedisReplicaof,
//!     params: TemplatedExecParams {
//!         primary_host: "10.0.0.5".into(),
//!         primary_port: 0,
//!         ..Default::default()
//!     },
//! };
//! let _ = follow;
//! ```
//!
//! `MongoDB` `rs.initiate` (replica-set name in `user`; default port `27017`):
//!
//! ```no_run
//! use parton::{TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let initiate = TemplatedExecSpec {
//!     template: TemplatedExecId::MongoRsInitiate,
//!     params: TemplatedExecParams {
//!         primary_host: "10.0.0.1".into(),
//!         primary_port: 27017,
//!         user: "rs-docs".into(),
//!         ..Default::default()
//!     },
//! };
//! let _ = initiate;
//! ```
//!
//! Cluster meet then assign an initial slot batch (the control plane / orchestrator owns ordering):
//!
//! ```no_run
//! use parton::{TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let meet = TemplatedExecSpec {
//!     template: TemplatedExecId::RedisClusterMeet,
//!     params: TemplatedExecParams {
//!         primary_host: "10.0.0.1".into(),
//!         primary_port: 6379,
//!         ..Default::default()
//!     },
//! };
//! let slots = TemplatedExecSpec {
//!     template: TemplatedExecId::RedisClusterSlotsAssign,
//!     params: TemplatedExecParams {
//!         slot_start: 8192,
//!         slot_end: 8255,
//!         ..Default::default()
//!     },
//! };
//! let _ = (meet, slots);
//! ```
//!
//! Testing Postgres shard bulk copy to a peer (rebalance Moving tick):
//!
//! ```no_run
//! use parton::{TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let copy = TemplatedExecSpec {
//!     template: TemplatedExecId::PgShardBulkCopy,
//!     params: TemplatedExecParams {
//!         primary_host: "10.0.0.2".into(),
//!         primary_port: 5432,
//!         user: "nucleus".into(),
//!         ..Default::default()
//!     },
//! };
//! let _ = copy;
//! ```
//!
//! `ClickHouse` shard bulk copy to a peer (rebalance Moving tick; native port `9000`):
//!
//! ```no_run
//! use parton::{TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let copy = TemplatedExecSpec {
//!     template: TemplatedExecId::ChShardBulkCopy,
//!     params: TemplatedExecParams {
//!         primary_host: "10.0.0.2".into(),
//!         primary_port: 9000,
//!         ..Default::default()
//!     },
//! };
//! let _ = copy;
//! ```
//!
//! Copy one hash bucket of a manifest table to a Postgres peer, then compare both sides:
//!
//! ```no_run
//! use parton::{
//!     ShardKeyRangeParam, ShardTableRef, TemplatedExecId, TemplatedExecParams, TemplatedExecSpec,
//! };
//!
//! let params = TemplatedExecParams {
//!     primary_host: "10.0.0.2".into(),
//!     primary_port: 5432,
//!     shard_table: Some(ShardTableRef {
//!         schema: "public".into(),
//!         table: "invoices".into(),
//!         key_column: "tenant_id".into(),
//!     }),
//!     key_range: Some(ShardKeyRangeParam::Hash { modulus: 4, remainder: 3 }),
//!     ..Default::default()
//! };
//! let copy = TemplatedExecSpec {
//!     template: TemplatedExecId::PgShardRangeCopy,
//!     params: params.clone(),
//! };
//! // The response payload carries `source` and `dest`, each `{ rows, key_checksum }`.
//! let digest = TemplatedExecSpec {
//!     template: TemplatedExecId::PgShardRangeDigest,
//!     params,
//! };
//! let _ = (copy, digest);
//! ```
//!
//! Rotate a Postgres primary's `nucleus` / `nucleus_repl` password. The control plane resolves
//! the Neutrino refs at claim time; the request carries only the resolved secret env:
//!
//! ```no_run
//! use parton::{
//!     SecretEnvVar, TemplatedExecId, TemplatedExecParams, TemplatedExecSpec,
//!     ROTATE_NEW_PASSWORD_ENV,
//! };
//!
//! let rotate = TemplatedExecSpec {
//!     template: TemplatedExecId::PgRotatePassword,
//!     params: TemplatedExecParams::default(),
//! };
//! let secret_env_vars = vec![SecretEnvVar {
//!     name: ROTATE_NEW_PASSWORD_ENV.into(),
//!     value: "resolved-at-claim".into(),
//! }];
//! let _ = (rotate, secret_env_vars);
//! ```
//!
//! Dump the `nucleus` database to a URL Nucleus presigned for `PUT`. The response payload
//! carries `size_bytes`, `sha256` and `server_version`; pass that `sha256` back as
//! `expected_sha256` on [`TemplatedExecId::PgLogicalRestore`]:
//!
//! ```no_run
//! use parton::{TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let dump = TemplatedExecSpec {
//!     template: TemplatedExecId::PgLogicalDump,
//!     params: TemplatedExecParams {
//!         object_url: "https://backups.example/stack-1/pg.dump?X-Amz-Signature=…".into(),
//!         ..Default::default()
//!     },
//! };
//! let _ = dump;
//! ```
//!
//! Add a peer-cell `MongoDB` member that can neither vote nor become primary, then raise it on a
//! cross-cell promote:
//!
//! ```no_run
//! use parton::{MongoMemberParam, TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let add = TemplatedExecSpec {
//!     template: TemplatedExecId::MongoRsAddMember,
//!     params: TemplatedExecParams {
//!         primary_host: "10.1.0.7".into(),
//!         mongo_member: Some(MongoMemberParam { priority: 0, votes: 0, force: false }),
//!         ..Default::default()
//!     },
//! };
//! let promote = TemplatedExecSpec {
//!     template: TemplatedExecId::MongoRsReconfigMember,
//!     params: TemplatedExecParams {
//!         primary_host: "10.1.0.7".into(),
//!         mongo_member: Some(MongoMemberParam { priority: 2, votes: 1, force: true }),
//!         ..Default::default()
//!     },
//! };
//! let _ = (add, promote);
//! ```
//!
//! Mirror the `orders` stream into a peer-cell server, then make the mirror writable:
//!
//! ```no_run
//! use parton::{NatsStreamParam, TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let mirror = TemplatedExecSpec {
//!     template: TemplatedExecId::NatsStreamMirrorAdd,
//!     params: TemplatedExecParams {
//!         nats_stream: Some(NatsStreamParam {
//!             stream: "orders".into(),
//!             domain: "cell-a".into(),
//!             ..Default::default()
//!         }),
//!         ..Default::default()
//!     },
//! };
//! let writable = TemplatedExecSpec {
//!     template: TemplatedExecId::NatsStreamMirrorRemove,
//!     params: TemplatedExecParams {
//!         nats_stream: Some(NatsStreamParam {
//!             stream: "orders".into(),
//!             subjects: vec!["orders.>".into()],
//!             ..Default::default()
//!         }),
//!         ..Default::default()
//!     },
//! };
//! let _ = (mirror, writable);
//! ```
//!
//! Write the leafnode config for a primary-cell NATS member (listener) and for a standalone
//! peer-cell server that dials it, each into its own bind-mounted dir:
//!
//! ```no_run
//! use parton::{NatsLeafParam, TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let hub = TemplatedExecSpec {
//!     template: TemplatedExecId::NatsLeafConfigWrite,
//!     params: TemplatedExecParams {
//!         config_dir: "/var/lib/nucleus/stack-1/m0/nats-leaf".into(),
//!         nats_leaf: Some(NatsLeafParam {
//!             domain: "hub".into(),
//!             listen_port: 7422,
//!             ..Default::default()
//!         }),
//!         ..Default::default()
//!     },
//! };
//! let peer = TemplatedExecSpec {
//!     template: TemplatedExecId::NatsLeafConfigWrite,
//!     params: TemplatedExecParams {
//!         config_dir: "/var/lib/nucleus/stack-1/m3/nats-leaf".into(),
//!         nats_leaf: Some(NatsLeafParam {
//!             domain: "peer-3".into(),
//!             remotes: vec!["nats-leaf://10.0.0.8:31422".into()],
//!             ..Default::default()
//!         }),
//!         ..Default::default()
//!     },
//! };
//! let _ = (hub, peer);
//! ```
//!
//! Read a Postgres standby's lag; the payload's `lag_secs` is a number, or `null` on a primary:
//!
//! ```no_run
//! use parton::{TemplatedExecId, TemplatedExecParams, TemplatedExecSpec};
//!
//! let lag = TemplatedExecSpec {
//!     template: TemplatedExecId::PgReplicationLag,
//!     params: TemplatedExecParams::default(),
//! };
//! let _ = lag;
//! ```

mod clickhouse_bulk_copy;
mod clickhouse_rmt;
mod clickhouse_shard_range;
mod credential_rotate;
mod mongodb_rs;
mod mongodb_sharded;
mod nats_auth_config;
mod nats_leaf_config;
mod nats_stream_mirror;
mod object_transfer;
mod postgres_bulk_copy;
mod postgres_logical;
mod postgres_shard_range;
mod postgres_standby;
mod redis_migrate_keys;
mod registry;
mod replication_lag;
mod runner;
mod shard_sql;

use super::types::{
    ContainerActionKind, ContainerActionRequest, ContainerActionResponse, TemplatedExecId,
    ValidatedTemplatedExecParams, ROTATE_NEW_PASSWORD_ENV,
};
use clickhouse_bulk_copy::run_ch_shard_bulk_copy;
use clickhouse_rmt::clickhouse_templated_exec_argv;
use credential_rotate::{rotation_exec_argv, validate_rotation_secret_env, RotationEnvFile};
use mongodb_rs::mongodb_templated_exec_argv;
use mongodb_sharded::mongodb_sharded_templated_exec_argv;
use nats_auth_config::write_nats_auth_config;
use nats_leaf_config::write_nats_leaf_config;
use nats_stream_mirror::{run_nats_stream_mirror_add, run_nats_stream_mirror_remove};
use object_transfer::{HttpObjectTransfer, ObjectTransfer};
use postgres_bulk_copy::run_pg_shard_bulk_copy;
use postgres_logical::{run_pg_logical_dump, run_pg_logical_restore};
use postgres_standby::{run_standby_bootstrap, run_standby_follow};
use redis_migrate_keys::run_migrate_slot_keys;
use registry::{classify_promote_outcome, promote_exec_argv, redis_templated_exec_argv};
use replication_lag::{run_pg_replication_lag, run_redis_replication_lag};
use runner::{DockerCliRunner, ProcessDockerCliRunner};
use shard_sql::run_shard_exec;

/// Execute templated exec with an injectable runner (unit tests).
pub(crate) fn run_templated_exec_with(
    request: &ContainerActionRequest,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<ContainerActionResponse> {
    run_templated_exec_with_transfer(request, runner, &HttpObjectTransfer)
}

/// Execute templated exec with an injectable runner and object transfer (unit tests).
pub(crate) fn run_templated_exec_with_transfer(
    request: &ContainerActionRequest,
    runner: &dyn DockerCliRunner,
    transfer: &dyn ObjectTransfer,
) -> anyhow::Result<ContainerActionResponse> {
    let spec = request
        .templated_exec
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("templated_exec spec is required"))?;
    let container_ref = request.container_ref.trim();
    let params = spec.params.validate_for(spec.template)?;
    let template = spec.template;
    validate_rotation_secret_env(template, &request.secret_env_vars)?;

    tracing::info!(
        target: "parton.templated_exec",
        container_ref = %container_ref,
        template = %template.as_str(),
        "templated_exec starting"
    );

    let (success, message, payload_extra) = match template {
        // Host-side writes: the password goes straight to bcrypt, never to an env file.
        TemplatedExecId::NatsAuthConfigWrite => run_nats_auth_config_write(request, &params)?,
        // Host-side write from validated params only; takes no secret env.
        TemplatedExecId::NatsLeafConfigWrite => run_nats_leaf_config_write(&params)?,
        _ => run_in_container(request, template, &params, runner, transfer)?,
    };

    if success {
        tracing::info!(
            target: "parton.templated_exec",
            container_ref = %container_ref,
            template = %template.as_str(),
            message,
            "templated_exec ok"
        );
    } else {
        tracing::warn!(
            target: "parton.templated_exec",
            container_ref = %container_ref,
            template = %template.as_str(),
            message,
            "templated_exec failed"
        );
    }

    Ok(ContainerActionResponse {
        action: ContainerActionKind::TemplatedExec,
        container_ref: request.container_ref.clone(),
        success,
        message: message.to_string(),
        payload: payload_extra,
    })
}

/// [`TemplatedExecId::NatsAuthConfigWrite`]: bootstrap or rotate `nats-auth.conf` on the host.
fn run_nats_auth_config_write(
    request: &ContainerActionRequest,
    params: &ValidatedTemplatedExecParams,
) -> anyhow::Result<(bool, &'static str, serde_json::Value)> {
    let new_password = request
        .secret_env_vars
        .iter()
        .find(|v| v.name.trim() == ROTATE_NEW_PASSWORD_ENV)
        .map(|v| v.value.as_str());
    let outcome = write_nats_auth_config(&params.config_dir, new_password)?;
    Ok((
        true,
        "nats_auth_config_write ok",
        serde_json::json!({
            "template": TemplatedExecId::NatsAuthConfigWrite.as_str(),
            "outcome": outcome.as_str(),
        }),
    ))
}

/// Every template but the host-side config writes: dispatch through docker.
fn run_in_container(
    request: &ContainerActionRequest,
    template: TemplatedExecId,
    params: &ValidatedTemplatedExecParams,
    runner: &dyn DockerCliRunner,
    transfer: &dyn ObjectTransfer,
) -> anyhow::Result<(bool, &'static str, serde_json::Value)> {
    // Only rotation and standby templates get past the allowlist with secret env; the file is removed on drop.
    let env_file = if request.secret_env_vars.is_empty() {
        None
    } else {
        Some(RotationEnvFile::write(request)?)
    };
    let dispatched = dispatch_templated_exec(
        request.container_ref.trim(),
        template,
        params,
        env_file.as_ref().map(RotationEnvFile::path),
        runner,
        transfer,
    );
    drop(env_file);
    dispatched
}

/// [`TemplatedExecId::NatsLeafConfigWrite`]: write `nats-leaf.conf` on the host.
fn run_nats_leaf_config_write(
    params: &ValidatedTemplatedExecParams,
) -> anyhow::Result<(bool, &'static str, serde_json::Value)> {
    let leaf = params
        .nats_leaf
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("nats_leaf_missing"))?;
    let outcome = write_nats_leaf_config(&params.config_dir, leaf)?;
    Ok((
        true,
        "nats_leaf_config_write ok",
        serde_json::json!({
            "template": TemplatedExecId::NatsLeafConfigWrite.as_str(),
            "outcome": outcome.as_str(),
        }),
    ))
}

#[allow(clippy::too_many_lines)]
fn dispatch_templated_exec(
    container_ref: &str,
    template: TemplatedExecId,
    params: &ValidatedTemplatedExecParams,
    env_file: Option<&std::path::Path>,
    runner: &dyn DockerCliRunner,
    transfer: &dyn ObjectTransfer,
) -> anyhow::Result<(bool, &'static str, serde_json::Value)> {
    Ok(match template {
        TemplatedExecId::PgLogicalDump => {
            run_pg_logical_dump(container_ref, params, runner, transfer)?
        }
        TemplatedExecId::PgLogicalRestore => {
            run_pg_logical_restore(container_ref, params, runner, transfer)?
        }
        TemplatedExecId::PgShardCatalogCheck
        | TemplatedExecId::PgShardRangeCopy
        | TemplatedExecId::PgShardRangeDigest
        | TemplatedExecId::PgShardTableRows
        | TemplatedExecId::PgShardFenceSet
        | TemplatedExecId::PgShardFenceLift
        | TemplatedExecId::PgShardSourceRangeDelete
        | TemplatedExecId::ChShardCatalogCheck
        | TemplatedExecId::ChShardRangeCopy
        | TemplatedExecId::ChShardRangeDigest
        | TemplatedExecId::ChShardTableRows
        | TemplatedExecId::ChShardFenceSet
        | TemplatedExecId::ChShardFenceLift
        | TemplatedExecId::ChShardSourceRangeDelete => {
            run_shard_exec(container_ref, template, params, runner)?
        }
        TemplatedExecId::PgRotatePassword
        | TemplatedExecId::RedisRotatePassword
        | TemplatedExecId::MongoChangeUserPassword
        | TemplatedExecId::ChRotatePassword
        | TemplatedExecId::NatsAuthReload => {
            let argv = rotation_exec_argv(container_ref, template, env_file);
            let output = runner.run(&argv)?;
            // Engine output stays out of the response; only the static message and status go back.
            let (success, message) =
                classify_promote_outcome(template, output.status_success, &output.combined());
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::PgPromote
        | TemplatedExecId::RedisReplicaofNoOne
        | TemplatedExecId::ChPromote => {
            let argv = promote_exec_argv(container_ref, template, params.user.as_str());
            let output = runner.run(&argv)?;
            let (success, message) =
                classify_promote_outcome(template, output.status_success, &output.combined());
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::MongoRsInitiate
        | TemplatedExecId::MongoRsAdd
        | TemplatedExecId::MongoRsAddMember
        | TemplatedExecId::MongoRsReconfigMember
        | TemplatedExecId::MongoRsStepDown => {
            let argv = mongodb_templated_exec_argv(container_ref, template, params);
            let output = runner.run(&argv)?;
            let (success, message) =
                classify_promote_outcome(template, output.status_success, &output.combined());
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::MongoConfigRsInitiate
        | TemplatedExecId::MongoConfigRsAdd
        | TemplatedExecId::MongoShardsvrEnable
        | TemplatedExecId::MongoAddShard
        | TemplatedExecId::MongoMoveChunk => {
            let argv = mongodb_sharded_templated_exec_argv(container_ref, template, params);
            let output = runner.run(&argv)?;
            let (success, message) =
                classify_promote_outcome(template, output.status_success, &output.combined());
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::ChRemoteServersApply => {
            let (success, message, output) =
                clickhouse_rmt::run_ch_remote_servers_apply(container_ref, params, runner)?;
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::ChDistributedEnsure => {
            let (success, message, output) =
                clickhouse_rmt::run_ch_distributed_ensure(container_ref, params, runner)?;
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::ChRmtBootstrap
        | TemplatedExecId::ChRmtFollow
        | TemplatedExecId::ChKeeperQuorumApply => {
            let argv = clickhouse_templated_exec_argv(container_ref, template, params);
            let output = runner.run(&argv)?;
            let (success, message) =
                classify_promote_outcome(template, output.status_success, &output.combined());
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::RedisReplicaof
        | TemplatedExecId::RedisClusterMeet
        | TemplatedExecId::RedisClusterReplicate
        | TemplatedExecId::RedisClusterSlotsAssign
        | TemplatedExecId::RedisClusterMigrate
        | TemplatedExecId::RedisClusterSetslotImporting
        | TemplatedExecId::RedisClusterSetslotMigrating => {
            let argv = redis_templated_exec_argv(container_ref, template, params);
            let output = runner.run(&argv)?;
            let (success, message) =
                classify_promote_outcome(template, output.status_success, &output.combined());
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::RedisClusterMyId => {
            let argv = redis_templated_exec_argv(container_ref, template, params);
            let output = runner.run(&argv)?;
            let (success, message) =
                classify_promote_outcome(template, output.status_success, &output.combined());
            let node_id = output.stdout.trim();
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                    "cluster_node_id": node_id,
                }),
            )
        }
        TemplatedExecId::RedisClusterMigrateSlotKeys => {
            let (success, message, output) = run_migrate_slot_keys(container_ref, params, runner)?;
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::PgStandbyBootstrap => {
            let (success, message, output) =
                run_standby_bootstrap(container_ref, params, env_file, runner)?;
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::PgStandbyFollow => {
            let (success, message, output) =
                run_standby_follow(container_ref, params, env_file, runner)?;
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::NatsStreamMirrorAdd => {
            run_nats_stream_mirror_add(container_ref, params, env_file, runner)?
        }
        TemplatedExecId::NatsStreamMirrorRemove => {
            run_nats_stream_mirror_remove(container_ref, params, env_file, runner)?
        }
        TemplatedExecId::PgReplicationLag => run_pg_replication_lag(container_ref, params, runner)?,
        TemplatedExecId::RedisReplicationLag => run_redis_replication_lag(container_ref, runner)?,
        TemplatedExecId::NatsAuthConfigWrite => {
            anyhow::bail!("nats_auth_config_write runs on the host, not through docker")
        }
        TemplatedExecId::NatsLeafConfigWrite => {
            anyhow::bail!("nats_leaf_config_write runs on the host, not through docker")
        }
        TemplatedExecId::PgShardBulkCopy => {
            let (success, message, output) = run_pg_shard_bulk_copy(container_ref, params, runner)?;
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
        TemplatedExecId::ChShardBulkCopy => {
            let (success, message, output) = run_ch_shard_bulk_copy(container_ref, params, runner)?;
            (
                success,
                message,
                serde_json::json!({
                    "template": template.as_str(),
                    "status_success": output.status_success,
                }),
            )
        }
    })
}

/// Execute [`ContainerActionKind::TemplatedExec`].
pub(super) fn run_templated_exec(
    request: &ContainerActionRequest,
) -> anyhow::Result<ContainerActionResponse> {
    run_templated_exec_with(request, &ProcessDockerCliRunner)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "credential_rotate_tests.rs"]
mod credential_rotate_tests;

#[cfg(test)]
#[path = "nats_auth_config_exec_tests.rs"]
mod nats_auth_config_exec_tests;

#[cfg(test)]
#[path = "nats_leaf_config_tests.rs"]
mod nats_leaf_config_tests;

#[cfg(test)]
#[path = "shard_tests.rs"]
mod shard_tests;

#[cfg(test)]
#[path = "cross_cell_tests.rs"]
mod cross_cell_tests;
