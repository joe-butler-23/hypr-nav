//! One absolute deadline for socket reads, writes and child exit, including partial I/O.
use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::{Errno, ioctl_fionbio, read, write};
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::process::{Pid, PidfdFlags, Signal, kill_process_group, pidfd_open};
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct Deadline(Instant);

impl Deadline {
    pub fn new(budget: Duration) -> Self {
        Self(Instant::now() + budget)
    }

    pub fn remaining(self) -> io::Result<Duration> {
        self.0
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "keypress budget exhausted"))
    }

    fn wait(self, fd: &impl AsFd, events: PollFlags) -> io::Result<()> {
        let mut fds = [PollFd::new(fd, events)];
        loop {
            let timeout = self.remaining()?.try_into().unwrap();
            match poll(&mut fds, Some(&timeout)) {
                Err(Errno::INTR) => continue,
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub fn send(self, path: &Path, mut request: &[u8]) -> io::Result<Channel> {
        self.remaining()?;
        // AF_UNIX returns EAGAIN immediately on a full accept queue.
        let fd = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        net::connect(&fd, &SocketAddrUnix::new(path)?)?;
        let channel = Channel {
            fd,
            deadline: self,
            left: MAX_BYTES,
        };
        while !request.is_empty() {
            let n = channel.transfer(PollFlags::OUT, || write(&channel.fd, request))?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            request = &request[n..];
        }
        Ok(channel)
    }

    pub fn child(self, cmd: &mut Command) -> io::Result<Vec<u8>> {
        self.remaining()?;
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let pid = Pid::from_child(&child);
        let result: io::Result<_> = (|| {
            let exited = pidfd_open(pid, PidfdFlags::empty())?;
            let fd = OwnedFd::from(child.stdout.take().unwrap());
            ioctl_fionbio(&fd, true)?;
            let reply = Channel {
                fd,
                deadline: self,
                left: 4096,
            }
            .frame(b"")?;
            self.wait(&exited, PollFlags::IN)?;
            Ok(reply)
        })();
        if result.is_err() {
            // The unreaped leader still owns this private process group.
            let _ = kill_process_group(pid, Signal::KILL);
            let _ = child.kill();
        }
        let status = child.wait()?;
        let data = result?;
        if !status.success() {
            return Err(io::Error::other(format!("ssh failed ({status})")));
        }
        Ok(data)
    }
}

pub struct Channel {
    fd: OwnedFd,
    deadline: Deadline,
    left: usize,
}

impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(io::Error::other("oversized reply"));
        }
        let len = buf.len().min(self.left);
        let n = self.transfer(PollFlags::IN, || read(&self.fd, &mut buf[..len]))?;
        self.left -= n;
        Ok(n)
    }
}

impl Channel {
    fn transfer(
        &self,
        flags: PollFlags,
        mut attempt: impl FnMut() -> rustix::io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            self.deadline.remaining()?;
            match attempt() {
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => self.deadline.wait(&self.fd, flags)?,
                result => return Ok(result?),
            }
        }
    }

    /// Some servers keep the connection open. EOF before the delimiter is not a frame.
    pub fn frame(mut self, end: &[u8]) -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        let mut block = [0; 8192];
        loop {
            let n = self.read(&mut block)?;
            if n == 0 {
                return if end.is_empty() {
                    Ok(data)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            data.extend_from_slice(&block[..n]);
            if !end.is_empty() && data.ends_with(end) {
                data.truncate(data.len() - end.len());
                return Ok(data);
            }
        }
    }
}
