//! 带输出上限、并发管道读取、超时与取消的子进程辅助。

use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::services::background::CancelToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildExit {
    Exited(ExitStatus),
    Cancelled,
    TimedOut,
}

/// 启动子进程并并发读取 stdout/stderr，避免子进程因管道写满而阻塞。
pub struct PipedChild {
    child: Child,
    stdout: Option<JoinHandle<String>>,
    stderr: Option<JoinHandle<String>>,
}

impl PipedChild {
    pub fn spawn(mut command: Command, output_limit: usize) -> std::io::Result<Self> {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn()?;
        let stdout = child
            .stdout
            .take()
            .map(|pipe| spawn_reader(pipe, output_limit));
        let stderr = child
            .stderr
            .take()
            .map(|pipe| spawn_reader(pipe, output_limit));
        Ok(Self {
            child,
            stdout,
            stderr,
        })
    }

    pub fn wait_until(
        &mut self,
        timeout: Duration,
        cancel: &CancelToken,
    ) -> std::io::Result<ChildExit> {
        use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        let deadline = Instant::now() + timeout;
        let handle = self.child.as_raw_handle();
        loop {
            if cancel.is_cancelled() {
                self.kill_and_reap();
                return Ok(ChildExit::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.kill_and_reap();
                return Ok(ChildExit::TimedOut);
            }
            let wait_ms = remaining.as_millis().clamp(1, 50) as u32;
            let status = unsafe { WaitForSingleObject(handle as _, wait_ms) };
            if status == WAIT_OBJECT_0 {
                return self.child.wait().map(ChildExit::Exited);
            }
            if status == WAIT_TIMEOUT {
                continue;
            }
            if status == WAIT_FAILED {
                let error = std::io::Error::last_os_error();
                self.kill_and_reap();
                return Err(error);
            }
        }
    }

    pub fn kill_and_reap(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub fn finish_output(self) -> (String, String) {
        let stdout = self
            .stdout
            .and_then(|handle| handle.join().ok())
            .unwrap_or_default();
        let stderr = self
            .stderr
            .and_then(|handle| handle.join().ok())
            .unwrap_or_default();
        (stdout, stderr)
    }
}

fn spawn_reader(mut pipe: impl Read + Send + 'static, limit: usize) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let mut output = Vec::new();
        let mut truncated = false;
        let mut buffer = [0u8; 8192];
        loop {
            match pipe.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    if output.len() < limit {
                        let take = (limit - output.len()).min(read);
                        output.extend_from_slice(&buffer[..take]);
                        if take < read {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(_) => break,
            }
        }
        let mut text = String::from_utf8_lossy(&output).into_owned();
        if truncated {
            text.push_str("\n[output truncated]");
        }
        text
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn captures_output_and_reaps_on_timeout() {
        let mut command = Command::new("cmd.exe");
        command.args(["/C", "echo opensysview-child-ok"]);
        let mut child = PipedChild::spawn(command, 1024).expect("spawn");
        let cancel = CancelToken::new();
        let exit = child
            .wait_until(Duration::from_secs(5), &cancel)
            .expect("wait");
        assert!(matches!(exit, ChildExit::Exited(status) if status.success()));
        let (stdout, _) = child.finish_output();
        assert!(stdout.contains("opensysview-child-ok"));

        let mut slow = Command::new("cmd.exe");
        slow.args(["/C", "ping -n 20 127.0.0.1 > nul"]);
        let mut child = PipedChild::spawn(slow, 1024).expect("spawn slow");
        let exit = child
            .wait_until(Duration::from_millis(20), &cancel)
            .expect("wait timeout");
        assert_eq!(exit, ChildExit::TimedOut);
        let _ = child.finish_output();
    }
}
