//! Docker CLI runner seam for templated exec (injectable in tests).

use std::io::{Read, Write};
use std::process::{Command, Output, Stdio};

/// Output of one `docker …` invocation.
#[derive(Debug, Clone)]
pub(crate) struct CommandOutput {
    pub status_success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub(crate) fn from_output(output: &Output) -> Self {
        Self {
            status_success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        }
    }

    pub(crate) fn combined(&self) -> String {
        let mut s = self.stdout.clone();
        if !self.stderr.is_empty() {
            if !s.is_empty() {
                s.push('\n');
            }
            s.push_str(&self.stderr);
        }
        s
    }
}

/// Runs `docker` with the given argv (excluding the `docker` binary name).
pub(crate) trait DockerCliRunner {
    fn run(&self, args: &[String]) -> anyhow::Result<CommandOutput>;

    /// Run `docker` and copy its stdout (binary) into `out`; the returned output has empty stdout.
    fn run_stdout_to(&self, args: &[String], out: &mut dyn Write) -> anyhow::Result<CommandOutput> {
        let _ = (args, out);
        anyhow::bail!("streaming docker stdout is not supported by this runner")
    }

    /// Run `docker` with stdin read from `input`.
    fn run_stdin_from(
        &self,
        args: &[String],
        input: &mut (dyn Read + Send),
    ) -> anyhow::Result<CommandOutput> {
        let _ = (args, input);
        anyhow::bail!("streaming docker stdin is not supported by this runner")
    }
}

/// Production runner via the `docker` CLI.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ProcessDockerCliRunner;

impl DockerCliRunner for ProcessDockerCliRunner {
    fn run(&self, args: &[String]) -> anyhow::Result<CommandOutput> {
        let output = Command::new("docker")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| anyhow::anyhow!("failed to spawn docker: {e}"))?;
        Ok(CommandOutput::from_output(&output))
    }

    fn run_stdout_to(&self, args: &[String], out: &mut dyn Write) -> anyhow::Result<CommandOutput> {
        let mut child = Command::new("docker")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| anyhow::anyhow!("failed to spawn docker: {e}"))?;
        let stderr = drain_stderr(&mut child);
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("docker stdout not captured"))?;
        let copied = std::io::copy(&mut stdout, out);
        drop(stdout);
        let status = child.wait()?;
        let stderr = join_stderr(stderr);
        copied.map_err(|e| anyhow::anyhow!("copy docker stdout: {e}"))?;
        Ok(CommandOutput {
            status_success: status.success(),
            stdout: String::new(),
            stderr,
        })
    }

    fn run_stdin_from(
        &self,
        args: &[String],
        input: &mut (dyn Read + Send),
    ) -> anyhow::Result<CommandOutput> {
        let mut child = Command::new("docker")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| anyhow::anyhow!("failed to spawn docker: {e}"))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("docker stdin not captured"))?;
        // Feed stdin on the current thread while `wait_with_output` drains stdout / stderr on
        // its own, so a chatty child cannot deadlock against a full pipe.
        let copied = std::thread::scope(|scope| {
            let feeder = scope.spawn(move || {
                let r = std::io::copy(input, &mut stdin);
                drop(stdin);
                r
            });
            let output = child.wait_with_output();
            let copied = feeder
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("stdin feeder panicked")));
            (output, copied)
        });
        let (output, copied) = copied;
        let output = output.map_err(|e| anyhow::anyhow!("wait for docker: {e}"))?;
        let mut out = CommandOutput::from_output(&output);
        // A child that exits early closes the pipe; report that as the child's failure.
        if let Err(e) = copied {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                anyhow::bail!("copy docker stdin: {e}");
            }
            out.status_success = false;
        }
        Ok(out)
    }
}

fn drain_stderr(child: &mut std::process::Child) -> Option<std::thread::JoinHandle<String>> {
    let mut stderr = child.stderr.take()?;
    Some(std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).trim().to_string()
    }))
}

fn join_stderr(handle: Option<std::thread::JoinHandle<String>>) -> String {
    handle.and_then(|h| h.join().ok()).unwrap_or_default()
}
