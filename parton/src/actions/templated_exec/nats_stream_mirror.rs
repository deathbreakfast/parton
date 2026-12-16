//! [`TemplatedExecId::NatsStreamMirrorAdd`] and [`TemplatedExecId::NatsStreamMirrorRemove`].
//!
//! The NATS server image is scratch, so Parton runs the `nats` CLI from a one-shot
//! [`NATS_HELPER_IMAGE`] container joined to the NATS container's network namespace and sends raw
//! `JetStream` API requests (`$JS.API.STREAM.*`) to `127.0.0.1:4222`. Request bodies are JSON
//! that Parton builds from validated stream names and subjects. The optional
//! [`NATS_PASSWORD_ENV`] reaches the helper only through `docker run --env-file`.
//!
//! [`TemplatedExecId::NatsStreamMirrorAdd`]: crate::TemplatedExecId::NatsStreamMirrorAdd
//! [`TemplatedExecId::NatsStreamMirrorRemove`]: crate::TemplatedExecId::NatsStreamMirrorRemove
//! [`NATS_PASSWORD_ENV`]: crate::NATS_PASSWORD_ENV

use super::super::types::{
    NatsStreamParam, TemplatedExecId, ValidatedTemplatedExecParams, NATS_HELPER_IMAGE,
};
use super::runner::DockerCliRunner;
use std::path::Path;

/// The NATS container's client listener, seen from inside its network namespace.
const NATS_LOCAL_URL: &str = "nats://127.0.0.1:4222";

/// User the NATS auth config defines (see `nats_auth_config.rs`).
const NATS_USER: &str = "nucleus";

/// `JetStream` API error: stream name already in use with a different configuration.
const JS_ERR_STREAM_NAME_IN_USE: u64 = 10058;

/// `JetStream` API error: stream not found.
const JS_ERR_STREAM_NOT_FOUND: u64 = 10059;

/// Reply to one `JetStream` API request.
#[derive(Debug, PartialEq)]
pub(crate) enum JsReply {
    /// The request succeeded; the whole reply body.
    Ok(serde_json::Value),
    /// The server answered with `error.err_code` (`0` when the reply carries none).
    ApiError(u64),
    /// The helper failed (connection, auth, timeout) or printed no JSON reply.
    Failed,
}

/// `docker run` argv for one `nats req` against the NATS container.
#[must_use]
pub(crate) fn nats_req_argv(
    container_ref: &str,
    env_file: Option<&Path>,
    subject: &str,
    body: &str,
) -> Vec<String> {
    let mut argv: Vec<String> = vec![
        "run".into(),
        "--rm".into(),
        "--network".into(),
        format!("container:{container_ref}"),
    ];
    if let Some(path) = env_file {
        argv.push("--env-file".into());
        argv.push(path.display().to_string());
    }
    argv.extend([
        "--entrypoint".into(),
        "nats".into(),
        NATS_HELPER_IMAGE.into(),
        "--server".into(),
        NATS_LOCAL_URL.into(),
    ]);
    if env_file.is_some() {
        // The password comes from `NATS_PASSWORD` in the env file.
        argv.push("--user".into());
        argv.push(NATS_USER.into());
    }
    argv.extend([
        "--timeout".into(),
        "10s".into(),
        "req".into(),
        "--raw".into(),
        subject.to_string(),
        body.to_string(),
    ]);
    argv
}

/// Classify the helper's output as a `JetStream` API reply.
#[must_use]
pub(crate) fn parse_js_reply(status_success: bool, stdout: &str) -> JsReply {
    if !status_success {
        return JsReply::Failed;
    }
    let Some(value) = stdout
        .find('{')
        .and_then(|i| serde_json::from_str::<serde_json::Value>(&stdout[i..]).ok())
    else {
        return JsReply::Failed;
    };
    match value.get("error") {
        Some(err) if !err.is_null() => JsReply::ApiError(
            err.get("err_code")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        ),
        _ => JsReply::Ok(value),
    }
}

/// `StreamConfig` for a new mirror of `stream.source` named `stream.stream`.
#[must_use]
pub(crate) fn mirror_stream_config(stream: &NatsStreamParam) -> serde_json::Value {
    let mut mirror = serde_json::json!({ "name": stream.source });
    if !stream.domain.is_empty() {
        mirror["external"] = serde_json::json!({ "api": format!("$JS.{}.API", stream.domain) });
    }
    serde_json::json!({
        "name": stream.stream,
        "mirror": mirror,
        "storage": "file",
        "retention": "limits",
        "num_replicas": 1,
    })
}

/// The stream's config with the mirror removed and `subjects` set; `None` when it has no mirror.
#[must_use]
pub(crate) fn writable_stream_config(
    info: &serde_json::Value,
    subjects: &[String],
) -> Option<serde_json::Value> {
    let mut config = info.get("config")?.as_object()?.clone();
    if config.get("mirror").is_none_or(serde_json::Value::is_null) {
        return None;
    }
    config.remove("mirror");
    // Only a mirror may set `mirror_direct`.
    config.remove("mirror_direct");
    config.insert("subjects".into(), serde_json::json!(subjects));
    Some(serde_json::Value::Object(config))
}

fn mirror_source_name(info: &serde_json::Value) -> Option<&str> {
    info.get("config")?.get("mirror")?.get("name")?.as_str()
}

fn request(
    container_ref: &str,
    env_file: Option<&Path>,
    runner: &dyn DockerCliRunner,
    subject: &str,
    body: &str,
) -> anyhow::Result<JsReply> {
    let output = runner.run(&nats_req_argv(container_ref, env_file, subject, body))?;
    Ok(parse_js_reply(output.status_success, &output.stdout))
}

fn payload(template: TemplatedExecId, stream: &str, outcome: &str) -> serde_json::Value {
    serde_json::json!({
        "template": template.as_str(),
        "stream": stream,
        "outcome": outcome,
    })
}

/// [`TemplatedExecId::NatsStreamMirrorAdd`]: create the mirror, or accept an identical one.
pub(crate) fn run_nats_stream_mirror_add(
    container_ref: &str,
    params: &ValidatedTemplatedExecParams,
    env_file: Option<&Path>,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<(bool, &'static str, serde_json::Value)> {
    let template = TemplatedExecId::NatsStreamMirrorAdd;
    let stream = params
        .nats_stream
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("nats_stream_missing"))?;
    let create = format!("$JS.API.STREAM.CREATE.{}", stream.stream);
    let body = mirror_stream_config(stream).to_string();
    let (success, message, outcome) =
        match request(container_ref, env_file, runner, &create, &body)? {
            JsReply::Ok(_) => (true, "nats_stream_mirror_add ok", "created"),
            JsReply::ApiError(JS_ERR_STREAM_NAME_IN_USE) => {
                let info = format!("$JS.API.STREAM.INFO.{}", stream.stream);
                match request(container_ref, env_file, runner, &info, "")? {
                    JsReply::Ok(v) if mirror_source_name(&v) == Some(stream.source.as_str()) => (
                        true,
                        "nats_stream_mirror_add already_mirrored",
                        "already_mirrored",
                    ),
                    JsReply::Ok(_) => (false, "nats_stream_mirror_add stream_conflict", "failed"),
                    _ => (false, "nats_stream_mirror_add failed", "failed"),
                }
            }
            _ => (false, "nats_stream_mirror_add failed", "failed"),
        };
    Ok((success, message, payload(template, &stream.stream, outcome)))
}

/// [`TemplatedExecId::NatsStreamMirrorRemove`]: drop the mirror config so the stream takes writes.
pub(crate) fn run_nats_stream_mirror_remove(
    container_ref: &str,
    params: &ValidatedTemplatedExecParams,
    env_file: Option<&Path>,
    runner: &dyn DockerCliRunner,
) -> anyhow::Result<(bool, &'static str, serde_json::Value)> {
    let template = TemplatedExecId::NatsStreamMirrorRemove;
    let stream = params
        .nats_stream
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("nats_stream_missing"))?;
    let info_subject = format!("$JS.API.STREAM.INFO.{}", stream.stream);
    let (success, message, outcome) =
        match request(container_ref, env_file, runner, &info_subject, "")? {
            JsReply::Ok(info) if !info.get("config").is_some_and(serde_json::Value::is_object) => {
                (false, "nats_stream_mirror_remove failed", "failed")
            }
            JsReply::Ok(info) => match writable_stream_config(&info, &stream.subjects) {
                None => (
                    true,
                    "nats_stream_mirror_remove already_writable",
                    "already_writable",
                ),
                Some(config) => {
                    let update = format!("$JS.API.STREAM.UPDATE.{}", stream.stream);
                    match request(
                        container_ref,
                        env_file,
                        runner,
                        &update,
                        &config.to_string(),
                    )? {
                        JsReply::Ok(_) => (true, "nats_stream_mirror_remove ok", "mirror_removed"),
                        JsReply::ApiError(_) => {
                            (false, "nats_stream_mirror_remove update_refused", "failed")
                        }
                        JsReply::Failed => (false, "nats_stream_mirror_remove failed", "failed"),
                    }
                }
            },
            JsReply::ApiError(JS_ERR_STREAM_NOT_FOUND) => (
                false,
                "nats_stream_mirror_remove stream_not_found",
                "failed",
            ),
            _ => (false, "nats_stream_mirror_remove failed", "failed"),
        };
    Ok((success, message, payload(template, &stream.stream, outcome)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(domain: &str) -> NatsStreamParam {
        NatsStreamParam {
            stream: "orders".into(),
            source: "orders".into(),
            domain: domain.into(),
            subjects: vec![],
        }
    }

    #[test]
    fn req_argv_joins_container_network_and_keeps_password_out() {
        let argv = nats_req_argv("nats-1", None, "$JS.API.STREAM.INFO.orders", "");
        assert_eq!(&argv[..4], ["run", "--rm", "--network", "container:nats-1"]);
        assert!(argv.contains(&NATS_HELPER_IMAGE.to_string()));
        assert!(!argv.iter().any(|a| a == "--env-file" || a == "--user"));
        assert_eq!(
            &argv[argv.len() - 4..],
            ["req", "--raw", "$JS.API.STREAM.INFO.orders", ""]
        );

        let with_env = nats_req_argv(
            "nats-1",
            Some(Path::new("/tmp/x.env")),
            "$JS.API.STREAM.INFO.orders",
            "",
        );
        let i = with_env
            .iter()
            .position(|a| a == "--env-file")
            .expect("env");
        assert_eq!(with_env[i + 1], "/tmp/x.env");
        let u = with_env.iter().position(|a| a == "--user").expect("user");
        assert_eq!(with_env[u + 1], "nucleus");
        assert!(!with_env.iter().any(|a| a.contains("password")));
    }

    #[test]
    fn mirror_config_sets_external_api_only_with_domain() {
        let local = mirror_stream_config(&stream(""));
        assert_eq!(local["name"], "orders");
        assert_eq!(local["mirror"]["name"], "orders");
        assert!(local["mirror"].get("external").is_none());
        assert!(local.get("subjects").is_none());

        let remote = mirror_stream_config(&stream("cell-a"));
        assert_eq!(remote["mirror"]["external"]["api"], "$JS.cell-a.API");
    }

    #[test]
    fn parse_reply_classifies_ok_error_and_garbage() {
        assert!(matches!(
            parse_js_reply(true, r#"{"type":"x","config":{"name":"orders"}}"#),
            JsReply::Ok(_)
        ));
        assert_eq!(
            parse_js_reply(
                true,
                r#"{"type":"x","error":{"code":400,"err_code":10058,"description":"in use"}}"#
            ),
            JsReply::ApiError(10058)
        );
        assert_eq!(
            parse_js_reply(true, r#"{"error":{"code":500}}"#),
            JsReply::ApiError(0)
        );
        assert_eq!(
            parse_js_reply(true, "nats: error: timeout"),
            JsReply::Failed
        );
        assert_eq!(parse_js_reply(false, r#"{"config":{}}"#), JsReply::Failed);
    }

    #[test]
    fn writable_config_drops_mirror_and_sets_subjects() {
        let info = serde_json::json!({
            "config": {
                "name": "orders",
                "mirror": {"name": "orders"},
                "mirror_direct": true,
                "storage": "file",
                "max_age": 0,
            },
            "state": {"messages": 3},
        });
        let subjects = vec!["orders.>".to_string()];
        let cfg = writable_stream_config(&info, &subjects).expect("has mirror");
        assert!(cfg.get("mirror").is_none());
        assert!(cfg.get("mirror_direct").is_none());
        assert_eq!(cfg["subjects"], serde_json::json!(["orders.>"]));
        assert_eq!(cfg["storage"], "file");
        assert_eq!(cfg["max_age"], 0);

        let plain = serde_json::json!({"config": {"name": "orders", "subjects": ["orders.>"]}});
        assert!(writable_stream_config(&plain, &subjects).is_none());
        let null_mirror = serde_json::json!({"config": {"name": "orders", "mirror": null}});
        assert!(writable_stream_config(&null_mirror, &subjects).is_none());
    }
}
