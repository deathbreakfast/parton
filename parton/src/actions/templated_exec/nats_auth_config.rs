//! [`TemplatedExecId::NatsAuthConfigWrite`]: write the NATS auth config on the host.
//!
//! The NATS image is scratch (no shell), so Parton can't write inside the container. Instead the
//! container bind-mounts a host dir and Parton writes `nats-auth.conf` there, then
//! [`TemplatedExecId::NatsAuthReload`] makes the server re-read it. Only
//! `/var/lib/nucleus/<seg>/<seg>/nats-auth` is writable (checked in
//! [`TemplatedExecParams::validate_for`](crate::TemplatedExecParams::validate_for)), and only with
//! the host-mount opt-in the bind mount itself needs.
//!
//! [`TemplatedExecId::NatsAuthConfigWrite`]: crate::TemplatedExecId::NatsAuthConfigWrite
//! [`TemplatedExecId::NatsAuthReload`]: crate::TemplatedExecId::NatsAuthReload

use super::super::policy::validate_volume_mount_policy;
use super::super::types::{VolumeMount, NATS_AUTH_CONFIG_DIR_NAME, NATS_AUTH_CONFIG_ROOT};
use std::io::Write;
use std::path::{Component, Path};

/// File name inside the config dir; the NATS preset passes `--config <mount>/nats-auth.conf`.
pub(crate) const NATS_AUTH_CONFIG_FILE: &str = "nats-auth.conf";

/// Same cost `nats server passwd` uses.
const BCRYPT_COST: u32 = 11;

/// Written at deploy: no secret on disk, the server reads the password from its own env.
const BOOTSTRAP_CONFIG: &str = "# Written by Parton (nats_auth_config_write). Credential rotation replaces the password with a bcrypt hash.
authorization {
  user: nucleus
  password: $NATS_PASSWORD
}
";

/// What [`write_nats_auth_config`] did to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NatsAuthConfigOutcome {
    /// Bootstrap file created.
    Created,
    /// Bootstrap requested but a file was already there; left untouched.
    Kept,
    /// Rotated: file replaced with the new password's bcrypt hash.
    Replaced,
}

impl NatsAuthConfigOutcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Kept => "kept",
            Self::Replaced => "replaced",
        }
    }
}

/// Apply the host-mount policy, then write `config_dir/nats-auth.conf`.
///
/// `config_dir` must already have passed `validate_for`.
///
/// # Errors
///
/// The host-mount policy error, or a static error from [`write_config_under`].
pub(crate) fn write_nats_auth_config(
    config_dir: &str,
    new_password: Option<&str>,
) -> anyhow::Result<NatsAuthConfigOutcome> {
    validate_volume_mount_policy(&[VolumeMount {
        host_path: config_dir.to_string(),
        container_path: "/etc/nats/auth".to_string(),
        read_only: true,
    }])?;
    write_config_under(
        Path::new(NATS_AUTH_CONFIG_ROOT),
        Path::new(config_dir),
        new_password,
        BCRYPT_COST,
    )
}

/// Create `dir` (0700) and write the config file, refusing if `dir` resolves outside `root`.
///
/// Nothing is created through a symlink: every component below `root` is checked with
/// `symlink_metadata` before the next one is made.
///
/// Without a password the bootstrap file is created only when missing. With one, the bcrypt hash
/// goes to a `0600` temp file renamed over the config, so the server never reads a partial file.
/// Errors never carry the password.
///
/// # Errors
///
/// `config_dir_create_failed` / `config_dir_escapes_root` / `password_too_long` /
/// `password_hash_failed` / `config_write_failed`.
pub(crate) fn write_config_under(
    root: &Path,
    dir: &Path,
    new_password: Option<&str>,
    cost: u32,
) -> anyhow::Result<NatsAuthConfigOutcome> {
    create_config_dir(root, dir)?;
    let root_real = root
        .canonicalize()
        .map_err(|_| anyhow::anyhow!("config_dir_create_failed"))?;
    let dir_real = dir
        .canonicalize()
        .map_err(|_| anyhow::anyhow!("config_dir_create_failed"))?;
    // A symlinked component could point the write anywhere; the resolved dir must still be ours.
    if !dir_real.starts_with(&root_real)
        || dir_real.file_name().and_then(|n| n.to_str()) != Some(NATS_AUTH_CONFIG_DIR_NAME)
    {
        anyhow::bail!("config_dir_escapes_root");
    }
    let file = dir_real.join(NATS_AUTH_CONFIG_FILE);

    let Some(password) = new_password else {
        return match create_private_file(&file) {
            Ok(mut f) => {
                f.write_all(BOOTSTRAP_CONFIG.as_bytes())
                    .map_err(|_| anyhow::anyhow!("config_write_failed"))?;
                Ok(NatsAuthConfigOutcome::Created)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                Ok(NatsAuthConfigOutcome::Kept)
            }
            Err(_) => anyhow::bail!("config_write_failed"),
        };
    };

    // NATS compares with Go's bcrypt, which rejects passwords past 72 bytes; don't truncate.
    let hash = bcrypt::non_truncating_hash(password, cost).map_err(|e| match e {
        bcrypt::BcryptError::Truncation(_) => anyhow::anyhow!("password_too_long"),
        _ => anyhow::anyhow!("password_hash_failed"),
    })?;
    let tmp = dir_real.join(format!(".{NATS_AUTH_CONFIG_FILE}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let written = create_private_file(&tmp).and_then(|mut f| {
        f.write_all(rotated_config(&hash).as_bytes())?;
        f.sync_all()
    });
    if written.is_err() || std::fs::rename(&tmp, &file).is_err() {
        let _ = std::fs::remove_file(&tmp);
        anyhow::bail!("config_write_failed");
    }
    Ok(NatsAuthConfigOutcome::Replaced)
}

/// Quoted so the config parser takes `$2b$…` literally instead of as a variable reference.
fn rotated_config(hash: &str) -> String {
    format!(
        "# Written by Parton (nats_auth_config_write) on credential rotation.
authorization {{
  user: nucleus
  password: \"{hash}\"
}}
"
    )
}

/// Create each missing component of `dir` below `root`, never following a symlink.
///
/// `root` itself may be a symlink (it's a fixed path an operator can relocate); anything below it
/// that is a symlink is refused before anything is created past it. Parents keep the default
/// mode (other bind mounts share them); the leaf is `0700`, including when it already existed.
pub(crate) fn create_config_dir(root: &Path, dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(root).map_err(|_| anyhow::anyhow!("config_dir_create_failed"))?;
    let rel = dir
        .strip_prefix(root)
        .map_err(|_| anyhow::anyhow!("config_dir_escapes_root"))?;
    let mut path = root.to_path_buf();
    let mut components = rel.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            anyhow::bail!("config_dir_escapes_root");
        };
        path.push(name);
        let leaf = components.peek().is_none();
        ensure_real_dir(&path, leaf)?;
        if leaf {
            set_owner_only(&path)?;
        }
    }
    Ok(())
}

/// `path` must be a real directory (not a symlink); create it when missing.
fn ensure_real_dir(path: &Path, leaf: bool) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => return check_real_dir(&meta),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => anyhow::bail!("config_dir_create_failed"),
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    if leaf {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    #[cfg(not(unix))]
    let _ = leaf;
    match builder.create(path) {
        Ok(()) => Ok(()),
        // Created by someone else in between: check what it is now.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = std::fs::symlink_metadata(path)
                .map_err(|_| anyhow::anyhow!("config_dir_create_failed"))?;
            check_real_dir(&meta)
        }
        Err(_) => anyhow::bail!("config_dir_create_failed"),
    }
}

fn check_real_dir(meta: &std::fs::Metadata) -> anyhow::Result<()> {
    if meta.file_type().is_symlink() {
        anyhow::bail!("config_dir_escapes_root");
    }
    if !meta.is_dir() {
        anyhow::bail!("config_dir_create_failed");
    }
    Ok(())
}

/// Tighten a pre-existing leaf to `0700` (it was checked not to be a symlink).
fn set_owner_only(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| anyhow::anyhow!("config_dir_create_failed"))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// `create_new` (never follows or reuses an existing path) with mode `0600`.
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}
