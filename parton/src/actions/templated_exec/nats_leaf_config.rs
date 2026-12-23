//! [`TemplatedExecId::NatsLeafConfigWrite`]: write the NATS leafnode / domain config on the host.
//!
//! nats-server takes leafnode and `JetStream` domain settings only from a config file, and its
//! image is scratch, so the container bind-mounts a host dir and Parton writes `nats-leaf.conf`
//! there before the server starts. Only `/var/lib/nucleus/<seg>/<seg>/nats-leaf` is writable
//! (checked in [`TemplatedExecParams::validate_for`](crate::TemplatedExecParams::validate_for)),
//! and only with the host-mount opt-in the bind mount itself needs. The file is built from the
//! validated [`NatsLeafParam`], never from caller text.
//!
//! [`TemplatedExecId::NatsLeafConfigWrite`]: crate::TemplatedExecId::NatsLeafConfigWrite

use super::super::policy::validate_volume_mount_policy;
use super::super::types::{
    NatsLeafParam, VolumeMount, NATS_AUTH_CONFIG_ROOT, NATS_LEAF_CONFIG_DIR_NAME,
};
use super::nats_auth_config::{create_config_dir, create_private_file};
use std::io::Write;
use std::path::Path;

/// File name inside the config dir; the NATS preset passes `--config <mount>/nats-leaf.conf`.
pub(crate) const NATS_LEAF_CONFIG_FILE: &str = "nats-leaf.conf";

/// What [`write_nats_leaf_config`] did to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NatsLeafConfigOutcome {
    /// No file was there; written.
    Created,
    /// The file already held this config; left untouched.
    Unchanged,
    /// The file held another config; replaced.
    Replaced,
}

impl NatsLeafConfigOutcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Unchanged => "unchanged",
            Self::Replaced => "replaced",
        }
    }
}

/// Config text for a validated [`NatsLeafParam`].
///
/// Hub mode: `jetstream { domain }` plus a leafnode listener. Peer mode: `jetstream { domain }`
/// plus one remote with every URL. Values come from the validated charset, so quoting them is
/// enough.
#[must_use]
pub(crate) fn render_leaf_config(leaf: &NatsLeafParam) -> String {
    let leafnodes = if leaf.remotes.is_empty() {
        format!("leafnodes {{\n  port: {}\n}}\n", leaf.listen_port)
    } else {
        let urls = leaf
            .remotes
            .iter()
            .map(|u| format!("\"{u}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!("leafnodes {{\n  remotes: [\n    {{ urls: [{urls}] }}\n  ]\n}}\n")
    };
    format!(
        "# Written by Parton (nats_leaf_config_write).\njetstream {{\n  domain: \"{}\"\n}}\n{leafnodes}",
        leaf.domain
    )
}

/// Apply the host-mount policy, then write `config_dir/nats-leaf.conf`.
///
/// `config_dir` and `leaf` must already have passed `validate_for`.
///
/// # Errors
///
/// The host-mount policy error, or a static error from [`write_leaf_config_under`].
pub(crate) fn write_nats_leaf_config(
    config_dir: &str,
    leaf: &NatsLeafParam,
) -> anyhow::Result<NatsLeafConfigOutcome> {
    validate_volume_mount_policy(&[VolumeMount {
        host_path: config_dir.to_string(),
        container_path: "/etc/nats/leaf".to_string(),
        read_only: true,
    }])?;
    write_leaf_config_under(
        Path::new(NATS_AUTH_CONFIG_ROOT),
        Path::new(config_dir),
        &render_leaf_config(leaf),
    )
}

/// Create `dir` (0700) and write `content` to the config file, refusing if `dir` resolves
/// outside `root` or the file is a symlink.
///
/// Same content as the file holds: nothing is written. Otherwise the content goes to a `0600`
/// temp file renamed over the config, so the server never reads a partial file.
///
/// # Errors
///
/// `config_dir_create_failed` / `config_dir_escapes_root` / `config_write_failed`.
pub(crate) fn write_leaf_config_under(
    root: &Path,
    dir: &Path,
    content: &str,
) -> anyhow::Result<NatsLeafConfigOutcome> {
    create_config_dir(root, dir)?;
    let root_real = root
        .canonicalize()
        .map_err(|_| anyhow::anyhow!("config_dir_create_failed"))?;
    let dir_real = dir
        .canonicalize()
        .map_err(|_| anyhow::anyhow!("config_dir_create_failed"))?;
    if !dir_real.starts_with(&root_real)
        || dir_real.file_name().and_then(|n| n.to_str()) != Some(NATS_LEAF_CONFIG_DIR_NAME)
    {
        anyhow::bail!("config_dir_escapes_root");
    }
    let file = dir_real.join(NATS_LEAF_CONFIG_FILE);
    let existed = match std::fs::symlink_metadata(&file) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            anyhow::bail!("config_dir_escapes_root")
        }
        Ok(_) => {
            if std::fs::read_to_string(&file).is_ok_and(|current| current == content) {
                return Ok(NatsLeafConfigOutcome::Unchanged);
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => anyhow::bail!("config_write_failed"),
    };
    let tmp = dir_real.join(format!(".{NATS_LEAF_CONFIG_FILE}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let written = create_private_file(&tmp).and_then(|mut f| {
        f.write_all(content.as_bytes())?;
        f.sync_all()
    });
    if written.is_err() || std::fs::rename(&tmp, &file).is_err() {
        let _ = std::fs::remove_file(&tmp);
        anyhow::bail!("config_write_failed");
    }
    Ok(if existed {
        NatsLeafConfigOutcome::Replaced
    } else {
        NatsLeafConfigOutcome::Created
    })
}
