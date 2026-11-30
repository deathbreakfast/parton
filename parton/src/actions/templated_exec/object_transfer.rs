//! Presigned-URL object transfer for the logical dump / restore templates.
//!
//! Nucleus presigns the URLs (`SigV4` query-signed, `UNSIGNED-PAYLOAD`, host header only), so the
//! requests here are a plain `PUT` with `Content-Length` and a plain `GET`. The URL is a bearer
//! credential until it expires: no error, log line or payload built here carries it.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use sha2::{Digest, Sha256};

use super::super::types::PresignedObjectUrl;

/// Upper bound on one transfer; the presigned URLs Nucleus hands out last an hour.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(3600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Moves dump objects to and from presigned URLs (injectable in tests).
pub(crate) trait ObjectTransfer {
    /// `PUT` the `len` bytes of `path` to `url`; returns the HTTP status.
    fn put_file(&self, url: &PresignedObjectUrl, path: &Path, len: u64) -> anyhow::Result<u16>;

    /// `GET` `url` and copy a 2xx body into `out`; returns the HTTP status.
    fn get_to(&self, url: &PresignedObjectUrl, out: &mut dyn Write) -> anyhow::Result<u16>;
}

/// Production transfer over `reqwest`'s blocking client (templated exec runs on a blocking
/// thread).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct HttpObjectTransfer;

impl HttpObjectTransfer {
    fn client(url: &PresignedObjectUrl) -> anyhow::Result<reqwest::blocking::Client> {
        // The guard's errors echo the URL, so only a static reason goes back.
        if crate::url_allowed_for_agent_fetch(url.as_str()).is_err() {
            anyhow::bail!("object_url_blocked");
        }
        reqwest::blocking::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TRANSFER_TIMEOUT)
            // A redirect could point past the SSRF check above.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| anyhow::anyhow!("build object transfer client: {}", e.without_url()))
    }
}

impl ObjectTransfer for HttpObjectTransfer {
    fn put_file(&self, url: &PresignedObjectUrl, path: &Path, len: u64) -> anyhow::Result<u16> {
        let client = Self::client(url)?;
        let file = File::open(path).context("open dump file for upload")?;
        let resp = client
            .put(url.as_str())
            .body(reqwest::blocking::Body::sized(file, len))
            .send()
            .map_err(|e| anyhow::anyhow!("object upload: {}", e.without_url()))?;
        Ok(resp.status().as_u16())
    }

    fn get_to(&self, url: &PresignedObjectUrl, out: &mut dyn Write) -> anyhow::Result<u16> {
        let client = Self::client(url)?;
        let mut resp = client
            .get(url.as_str())
            .send()
            .map_err(|e| anyhow::anyhow!("object download: {}", e.without_url()))?;
        let status = resp.status();
        if status.is_success() {
            resp.copy_to(out)
                .map_err(|e| anyhow::anyhow!("object download: {}", e.without_url()))?;
        }
        Ok(status.as_u16())
    }
}

/// `Write` adapter that counts bytes and computes their SHA-256 on the way through.
pub(crate) struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    len: u64,
}

impl<W: Write> HashingWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            len: 0,
        }
    }

    /// Flush and return the inner writer, the byte count and the lowercase hex SHA-256.
    pub(crate) fn finish(mut self) -> std::io::Result<(W, u64, String)> {
        self.inner.flush()?;
        Ok((self.inner, self.len, hex_lower(&self.hasher.finalize())))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Lowercase hex of `bytes`.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// `0600` scratch file for a dump object, removed on drop.
pub(crate) struct DumpTempFile {
    path: PathBuf,
}

impl DumpTempFile {
    /// Create a new empty scratch file and open it for writing.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be created.
    pub(crate) fn create(label: &str) -> anyhow::Result<(Self, File)> {
        let path = std::env::temp_dir().join(format!(
            "parton-{label}-{}-{}.dump",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&path)
            .with_context(|| format!("create dump scratch file {}", path.display()))?;
        Ok((Self { path }, file))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DumpTempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashing_writer_counts_and_hashes() {
        let mut w = HashingWriter::new(Vec::new());
        w.write_all(b"abc").unwrap();
        let (inner, len, sha) = w.finish().unwrap();
        assert_eq!(inner, b"abc");
        assert_eq!(len, 3);
        assert_eq!(
            sha,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn temp_file_is_private_and_removed_on_drop() {
        let (tmp, _file) = DumpTempFile::create("test").unwrap();
        let path = tmp.path().to_path_buf();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        drop(tmp);
        assert!(!path.exists());
    }
}
