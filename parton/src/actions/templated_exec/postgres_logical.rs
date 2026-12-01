//! Whole-database Postgres logical dump / restore through presigned object URLs.
//!
//! The dump bytes cross the host: `docker exec … pg_dump -Fc` streams stdout into a `0600`
//! scratch file (hashed on the way), which is then uploaded with a plain `PUT`. Restore runs
//! the other way: `GET` into a scratch file, compare the SHA-256 against the expected value,
//! then stream the file into `docker exec -i … pg_restore`. The Postgres image needs no HTTP
//! client, and the payload never carries a storage key.

use std::fs::File;
use std::io::{BufReader, BufWriter};

use super::super::types::{TemplatedExecId, ValidatedTemplatedExecParams};
use super::object_transfer::{DumpTempFile, HashingWriter, ObjectTransfer};
use super::postgres_bulk_copy::LAB_DB;
use super::runner::DockerCliRunner;

/// Outcome of a logical dump / restore: success, static message, response payload.
type LogicalOutcome = (bool, &'static str, serde_json::Value);

/// `SHOW server_version` → `pg_dump -Fc` into a hashed scratch file → presigned `PUT`.
pub(crate) fn run_pg_logical_dump(
    container_ref: &str,
    params: &ValidatedTemplatedExecParams,
    runner: &dyn DockerCliRunner,
    transfer: &dyn ObjectTransfer,
) -> anyhow::Result<LogicalOutcome> {
    let template = TemplatedExecId::PgLogicalDump;
    let version = runner.run(&server_version_argv(container_ref, params))?;
    if !version.status_success {
        return Ok((
            false,
            "pg_logical_dump failed",
            serde_json::json!({ "template": template.as_str(), "status_success": false }),
        ));
    }
    let server_version = version.stdout.trim().to_string();

    let (scratch, file) = DumpTempFile::create("pg-logical-dump")?;
    let mut writer = HashingWriter::new(BufWriter::new(file));
    let dump = runner.run_stdout_to(&pg_dump_argv(container_ref, params), &mut writer)?;
    let (_, size_bytes, sha256) = writer.finish()?;
    if !dump.status_success {
        return Ok((
            false,
            "pg_logical_dump failed",
            serde_json::json!({ "template": template.as_str(), "status_success": false }),
        ));
    }

    let http_status = transfer.put_file(&params.object_url, scratch.path(), size_bytes)?;
    if !(200..300).contains(&http_status) {
        // A failed upload stored nothing, so no checksum goes back.
        return Ok((
            false,
            "pg_logical_dump upload failed",
            serde_json::json!({
                "template": template.as_str(),
                "status_success": false,
                "http_status": http_status,
            }),
        ));
    }
    Ok((
        true,
        "pg_logical_dump ok",
        serde_json::json!({
            "template": template.as_str(),
            "status_success": true,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "server_version": server_version,
        }),
    ))
}

/// Presigned `GET` into a hashed scratch file → checksum check → `pg_restore` from the file.
pub(crate) fn run_pg_logical_restore(
    container_ref: &str,
    params: &ValidatedTemplatedExecParams,
    runner: &dyn DockerCliRunner,
    transfer: &dyn ObjectTransfer,
) -> anyhow::Result<LogicalOutcome> {
    let template = TemplatedExecId::PgLogicalRestore;
    let (scratch, file) = DumpTempFile::create("pg-logical-restore")?;
    let mut writer = HashingWriter::new(BufWriter::new(file));
    let http_status = transfer.get_to(&params.object_url, &mut writer)?;
    let (_, size_bytes, sha256) = writer.finish()?;
    if !(200..300).contains(&http_status) {
        return Ok((
            false,
            "pg_logical_restore download failed",
            serde_json::json!({
                "template": template.as_str(),
                "status_success": false,
                "http_status": http_status,
            }),
        ));
    }

    let checksum_match = sha256 == params.expected_sha256;
    let payload = |status_success: bool| {
        serde_json::json!({
            "template": template.as_str(),
            "status_success": status_success,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "expected_sha256": params.expected_sha256,
            "checksum_match": checksum_match,
        })
    };
    if !checksum_match {
        return Ok((
            false,
            "pg_logical_restore checksum mismatch",
            payload(false),
        ));
    }

    let mut input = BufReader::new(File::open(scratch.path())?);
    let restore = runner.run_stdin_from(&pg_restore_argv(container_ref, params), &mut input)?;
    // pg_restore output can quote row data, so it stays out of the response.
    if restore.status_success {
        Ok((true, "pg_logical_restore ok", payload(true)))
    } else {
        Ok((false, "pg_logical_restore failed", payload(false)))
    }
}

#[must_use]
fn server_version_argv(container_ref: &str, params: &ValidatedTemplatedExecParams) -> Vec<String> {
    vec![
        "exec".into(),
        container_ref.to_string(),
        "psql".into(),
        "-U".into(),
        params.user.clone(),
        "-d".into(),
        LAB_DB.into(),
        "-tA".into(),
        "-c".into(),
        "SHOW server_version".into(),
    ]
}

#[must_use]
fn pg_dump_argv(container_ref: &str, params: &ValidatedTemplatedExecParams) -> Vec<String> {
    vec![
        "exec".into(),
        container_ref.to_string(),
        "pg_dump".into(),
        "-Fc".into(),
        "-U".into(),
        params.user.clone(),
        "-d".into(),
        LAB_DB.into(),
    ]
}

#[must_use]
fn pg_restore_argv(container_ref: &str, params: &ValidatedTemplatedExecParams) -> Vec<String> {
    vec![
        "exec".into(),
        "-i".into(),
        container_ref.to_string(),
        "pg_restore".into(),
        "-U".into(),
        params.user.clone(),
        "-d".into(),
        LAB_DB.into(),
        "--clean".into(),
        "--if-exists".into(),
        "--no-owner".into(),
        "--exit-on-error".into(),
        "--single-transaction".into(),
    ]
}

#[cfg(test)]
#[path = "postgres_logical_tests.rs"]
mod tests;
