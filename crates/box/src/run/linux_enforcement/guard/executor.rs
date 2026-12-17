//! Single-threaded controlled subprocess for Linux 6.1-6.8 entry guard execution.
//!
//! Kernels prior to Linux 6.9 lack `PIDFD_THREAD` (`pidfd_open(tid, O_EXCL)`), so
//! `BPF_MAP_TYPE_TASK_STORAGE` cannot target individual worker threads directly.
//! Instead, the parent spawns one strictly single-threaded child process, registers
//! its process-level pidfd (`pidfd_open(child_pid, 0)`) in the existing task storage
//! map, and dispatches `unlinkat`/`renameat2` serially over a `SOCK_SEQPACKET` Unix
//! socket with `SCM_RIGHTS` directory descriptors.

use std::ffi::CStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

const OP_UNLINKAT: u32 = 1;
const OP_RENAMEAT2: u32 = 2;
const READY_BYTE: u8 = 0x52;

const HEADER_LEN: usize = 16;
const REPLY_LEN: usize = 8;
/// Maximum leaf length including trailing NUL byte (`PATH_MAX`).
const MAX_LEAF_LEN: usize = 4096;
const MAX_REQUEST_LEN: usize = HEADER_LEN + 2 * MAX_LEAF_LEN;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const GRACEFUL_EXIT_TIMEOUT: Duration = Duration::from_millis(500);

const EXIT_PDEATHSIG_FAILED: i32 = 101;
const EXIT_PARENT_EXITED: i32 = 102;
const EXIT_UNSHARE_FS_FAILED: i32 = 103;
const EXIT_DROP_CAPS_FAILED: i32 = 104;
const EXIT_NO_NEW_PRIVS_FAILED: i32 = 105;
const EXIT_HANDSHAKE_FAILED: i32 = 106;
const EXIT_RECV_FAILED: i32 = 107;
const EXIT_TRUNCATED_FRAME: i32 = 108;
const EXIT_SEND_FAILED: i32 = 109;

#[repr(C)]
union ControlBuffer {
    _align: libc::cmsghdr,
    bytes: [u8; 64],
}

fn current_errno() -> i32 {
    // SAFETY: `__errno_location` returns a valid thread-local `int*` and is async-signal-safe.
    unsafe { *libc::__errno_location() }
}

fn set_socket_timeouts(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let value = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `value` is initialized and lives for the duration of `setsockopt`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                (&raw const value).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Parent handle to the single-threaded guard executor subprocess.
pub(super) struct ExecutorProcess {
    socket: Option<OwnedFd>,
    pid: Option<libc::pid_t>,
    broken: bool,
}

impl ExecutorProcess {
    /// Spawn a dedicated single-threaded executor child process.
    ///
    /// `extra_fds_to_close` lists sensitive parent descriptors (such as BPF map/link FDs)
    /// closed explicitly in the fallback path if `close_range(2)` is unavailable.
    pub(super) fn spawn(extra_fds_to_close: &[RawFd]) -> io::Result<Self> {
        let mut sockets = [-1_i32; 2];
        // SAFETY: `sockets` is a writable 2-element array of file descriptors.
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                sockets.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let parent_raw = sockets[0];
        let child_raw = sockets[1];
        // SAFETY: `getpid` takes no pointers and always succeeds.
        let parent_pid = unsafe { libc::getpid() };

        // SAFETY: The child immediately runs `child_main`, which uses only async-signal-safe
        // operations and raw syscalls, never allocates or unwinds, and exits via `_exit`.
        let child_pid = unsafe { libc::fork() };
        if child_pid < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: Both descriptors were created by `socketpair` above and are owned here.
            unsafe {
                let _ = libc::close(parent_raw);
                let _ = libc::close(child_raw);
            }
            return Err(error);
        }
        if child_pid == 0 {
            // SAFETY: Running exclusively in the forked child; never returns.
            unsafe { child_main(child_raw, parent_raw, parent_pid, extra_fds_to_close) };
        }

        // SAFETY: Parent does not use the child endpoint and closes it immediately.
        unsafe {
            let _ = libc::close(child_raw);
        }
        // SAFETY: `parent_raw` is a valid, uniquely owned socket descriptor.
        let parent_socket = unsafe { OwnedFd::from_raw_fd(parent_raw) };
        let mut process = Self {
            socket: Some(parent_socket),
            pid: Some(child_pid),
            broken: false,
        };

        set_socket_timeouts(process.socket_fd()?, STARTUP_TIMEOUT)?;
        process.wait_for_ready()?;
        set_socket_timeouts(process.socket_fd()?, REQUEST_TIMEOUT)?;
        Ok(process)
    }

    pub(super) fn pid(&self) -> io::Result<libc::pid_t> {
        self.pid.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "guard executor subprocess is not running",
            )
        })
    }

    pub(super) fn ensure_alive(&mut self) -> io::Result<()> {
        if self.broken || self.socket.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "guard executor subprocess IPC channel is broken",
            ));
        }
        let pid = self.pid()?;
        let mut status = 0;
        loop {
            // SAFETY: `pid` is our unreaped child and `status` is writable.
            let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if waited == 0 {
                return Ok(());
            }
            if waited == pid {
                self.pid = None;
                self.socket = None;
                self.broken = true;
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!(
                        "guard executor subprocess exited unexpectedly ({})",
                        format_wait_status(status)
                    ),
                ));
            }
            let errno = current_errno();
            if errno == libc::EINTR {
                continue;
            }
            self.broken = true;
            return Err(io::Error::from_raw_os_error(errno));
        }
    }

    pub(super) fn unlinkat(
        &mut self,
        parent: &OwnedFd,
        leaf: &CStr,
        flags: i32,
    ) -> io::Result<i32> {
        let leaf_bytes = leaf.to_bytes_with_nul();
        if leaf_bytes.len() > MAX_LEAF_LEN {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        self.execute(OP_UNLINKAT, flags, &[parent.as_raw_fd()], leaf_bytes, &[])
    }

    pub(super) fn renameat2(
        &mut self,
        source_parent: &OwnedFd,
        source_leaf: &CStr,
        destination_parent: &OwnedFd,
        destination_leaf: &CStr,
        flags: i32,
    ) -> io::Result<i32> {
        let source_bytes = source_leaf.to_bytes_with_nul();
        let destination_bytes = destination_leaf.to_bytes_with_nul();
        if source_bytes.len() > MAX_LEAF_LEN || destination_bytes.len() > MAX_LEAF_LEN {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        self.execute(
            OP_RENAMEAT2,
            flags,
            &[source_parent.as_raw_fd(), destination_parent.as_raw_fd()],
            source_bytes,
            destination_bytes,
        )
    }

    fn socket_fd(&self) -> io::Result<RawFd> {
        self.socket.as_ref().map(AsRawFd::as_raw_fd).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "guard executor subprocess socket is closed",
            )
        })
    }

    fn wait_for_ready(&mut self) -> io::Result<()> {
        let fd = self.socket_fd()?;
        let mut byte = [0_u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        loop {
            // SAFETY: Zero-initialized `msghdr` with a live 1-byte iovec.
            let mut message: libc::msghdr = unsafe { zeroed() };
            message.msg_iov = &mut iov;
            message.msg_iovlen = 1;
            // SAFETY: `fd` is owned and `message` buffers live for the duration of `recvmsg`.
            let received = unsafe { libc::recvmsg(fd, &mut message, 0) };
            if received < 0 {
                let errno = current_errno();
                if errno == libc::EINTR {
                    continue;
                }
                self.broken = true;
                return Err(io::Error::new(
                    io::Error::from_raw_os_error(errno).kind(),
                    format!(
                        "guard executor subprocess startup failed: {}",
                        io::Error::from_raw_os_error(errno)
                    ),
                ));
            }
            if received == 1 && byte[0] == READY_BYTE && (message.msg_flags & libc::MSG_TRUNC) == 0
            {
                return Ok(());
            }
            self.broken = true;
            // Close socket and check child exit status so diagnostics report the exact init error.
            self.socket.take();
            let detail = if let Some(pid) = self.pid.take() {
                let status = reap_child_with_status(pid);
                match status {
                    Some(status) => format_wait_status(status),
                    None => "child exited without status".to_string(),
                }
            } else {
                "child pid absent".to_string()
            };
            return Err(io::Error::other(format!(
                "guard executor subprocess failed during initialization ({detail})"
            )));
        }
    }

    fn execute(
        &mut self,
        op: u32,
        flags: i32,
        fds: &[RawFd],
        first: &[u8],
        second: &[u8],
    ) -> io::Result<i32> {
        self.ensure_alive()?;
        let fd = self.socket_fd()?;

        let mut header = [0_u8; HEADER_LEN];
        header[0..4].copy_from_slice(&op.to_ne_bytes());
        header[4..8].copy_from_slice(&flags.to_ne_bytes());
        header[8..12].copy_from_slice(&(first.len() as u32).to_ne_bytes());
        header[12..16].copy_from_slice(&(second.len() as u32).to_ne_bytes());

        let mut iovecs = [
            libc::iovec {
                iov_base: header.as_ptr().cast_mut().cast(),
                iov_len: header.len(),
            },
            libc::iovec {
                iov_base: first.as_ptr().cast_mut().cast(),
                iov_len: first.len(),
            },
            libc::iovec {
                iov_base: second.as_ptr().cast_mut().cast(),
                iov_len: second.len(),
            },
        ];
        let iov_count = if second.is_empty() { 2 } else { 3 };
        let expected_sent = header.len() + first.len() + second.len();

        let mut control = ControlBuffer { bytes: [0_u8; 64] };
        let fds_bytes = std::mem::size_of_val(fds) as u32;
        // SAFETY: `CMSG_SPACE` is a pure size calculation for a small descriptor count (1 or 2).
        let control_space = unsafe { libc::CMSG_SPACE(fds_bytes) } as usize;
        assert!(control_space <= size_of::<ControlBuffer>());

        // SAFETY: Zero-initialized `msghdr`, properly aligned `ControlBuffer`, and all iovecs
        // live through `sendmsg`.
        let mut message: libc::msghdr = unsafe { zeroed() };
        message.msg_iov = iovecs.as_mut_ptr();
        message.msg_iovlen = iov_count;
        message.msg_control = unsafe { control.bytes.as_mut_ptr().cast() };
        message.msg_controllen = control_space;

        // SAFETY: `control_space` fits within `ControlBuffer` and is non-zero (1 or 2 FDs).
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&message);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes) as usize;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                fds_bytes as usize,
            );
        }

        loop {
            // SAFETY: `fd` is owned and `message` buffers live across `sendmsg`.
            let sent = unsafe { libc::sendmsg(fd, &message, libc::MSG_NOSIGNAL) };
            if sent < 0 {
                let errno = current_errno();
                if errno == libc::EINTR {
                    continue;
                }
                self.broken = true;
                return Err(io::Error::from_raw_os_error(errno));
            }
            if sent as usize != expected_sent {
                self.broken = true;
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short packet sent to guard executor subprocess",
                ));
            }
            break;
        }

        let mut reply = [0_u8; REPLY_LEN];
        let mut reply_iov = libc::iovec {
            iov_base: reply.as_mut_ptr().cast(),
            iov_len: reply.len(),
        };
        loop {
            // SAFETY: Zero-initialized `msghdr` with live 8-byte `reply_iov`.
            let mut reply_msg: libc::msghdr = unsafe { zeroed() };
            reply_msg.msg_iov = &mut reply_iov;
            reply_msg.msg_iovlen = 1;
            // SAFETY: `fd` is owned and `reply_msg` buffers live across `recvmsg`.
            let received = unsafe { libc::recvmsg(fd, &mut reply_msg, 0) };
            if received < 0 {
                let errno = current_errno();
                if errno == libc::EINTR {
                    continue;
                }
                self.broken = true;
                return Err(io::Error::from_raw_os_error(errno));
            }
            if received == 0 {
                self.broken = true;
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "guard executor subprocess closed IPC channel",
                ));
            }
            if received as usize != REPLY_LEN || (reply_msg.msg_flags & libc::MSG_TRUNC) != 0 {
                self.broken = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed reply from guard executor subprocess",
                ));
            }
            break;
        }

        let status = i32::from_ne_bytes([reply[0], reply[1], reply[2], reply[3]]);
        let errno = i32::from_ne_bytes([reply[4], reply[5], reply[6], reply[7]]);
        if status == 0 && errno == 0 {
            Ok(0)
        } else if status == -1 && errno > 0 {
            Err(io::Error::from_raw_os_error(errno))
        } else {
            self.broken = true;
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid guard executor reply: status={status}, errno={errno}"),
            ))
        }
    }
    pub(super) fn shutdown(&mut self) {
        // Close the IPC socket first so the child observes EOF and exits cleanly.
        self.socket.take();
        self.broken = true;
        if let Some(pid) = self.pid.take() {
            let _ = reap_child_with_status(pid);
        }
    }
}

impl Drop for ExecutorProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn reap_child_with_status(pid: libc::pid_t) -> Option<i32> {
    let deadline = Instant::now() + GRACEFUL_EXIT_TIMEOUT;
    let mut status = 0;
    loop {
        // SAFETY: `pid` is an unreaped child owned by this process.
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == pid {
            return Some(status);
        }
        if waited < 0 {
            if current_errno() == libc::EINTR {
                continue;
            }
            return None;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    // Graceful exit timed out; force-kill and synchronously reap to prevent zombies.
    // SAFETY: `pid` has not yet been reaped, so it cannot have been recycled.
    unsafe {
        let _ = libc::kill(pid, libc::SIGKILL);
        loop {
            let waited = libc::waitpid(pid, &mut status, 0);
            if waited == pid {
                return Some(status);
            }
            if waited < 0 && current_errno() != libc::EINTR {
                return None;
            }
        }
    }
}

fn format_wait_status(status: i32) -> String {
    if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        let detail = match code {
            EXIT_PDEATHSIG_FAILED => "PR_SET_PDEATHSIG failed",
            EXIT_PARENT_EXITED => "parent exited before PR_SET_PDEATHSIG",
            EXIT_UNSHARE_FS_FAILED => "unshare(CLONE_FS) failed",
            EXIT_DROP_CAPS_FAILED => "dropping BPF capabilities failed",
            EXIT_NO_NEW_PRIVS_FAILED => "PR_SET_NO_NEW_PRIVS failed",
            EXIT_HANDSHAKE_FAILED => "startup handshake send failed",
            EXIT_RECV_FAILED => "IPC recvmsg failed",
            EXIT_TRUNCATED_FRAME => "IPC frame truncated",
            EXIT_SEND_FAILED => "IPC reply send failed",
            _ => "exited",
        };
        format!("exit code {code}: {detail}")
    } else if libc::WIFSIGNALED(status) {
        format!("killed by signal {}", libc::WTERMSIG(status))
    } else {
        format!("raw wait status {status}")
    }
}

/// Child entry point. Uses strictly async-signal-safe operations and raw syscalls.
///
/// # Safety
/// Must only be invoked in the child immediately after `fork()`.
unsafe fn child_main(
    child_fd: RawFd,
    parent_fd: RawFd,
    parent_pid: libc::pid_t,
    fds_to_close: &[RawFd],
) -> ! {
    // SAFETY: All operations below are raw Linux syscalls / async-signal-safe C helpers.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
            libc::_exit(EXIT_PDEATHSIG_FAILED);
        }
        if libc::getppid() != parent_pid {
            libc::_exit(EXIT_PARENT_EXITED);
        }
        if libc::unshare(libc::CLONE_FS) != 0 {
            libc::_exit(EXIT_UNSHARE_FS_FAILED);
        }
        close_all_except(child_fd, parent_fd, fds_to_close);
        if super::box_guard_drop_capabilities() != 0 {
            libc::_exit(EXIT_DROP_CAPS_FAILED);
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            libc::_exit(EXIT_NO_NEW_PRIVS_FAILED);
        }

        let ready = [READY_BYTE];
        if !send_packet(child_fd, &ready) {
            libc::_exit(EXIT_HANDSHAKE_FAILED);
        }

        serve_loop(child_fd);
    }
}

unsafe fn close_all_except(keep_fd: RawFd, parent_fd: RawFd, extra_close: &[RawFd]) {
    // SAFETY: `close_range` and `close` take scalar fd arguments only.
    unsafe {
        let mut closed_all = true;
        if keep_fd > 0
            && libc::syscall(
                libc::SYS_close_range,
                0_u32,
                (keep_fd - 1) as libc::c_uint,
                0_u32,
            ) != 0
        {
            closed_all = false;
        }
        if closed_all {
            let start = (keep_fd as libc::c_uint).saturating_add(1);
            if libc::syscall(libc::SYS_close_range, start, libc::c_uint::MAX, 0_u32) != 0 {
                closed_all = false;
            }
        }
        if closed_all {
            return;
        }

        // Fallback if `close_range(2)` is blocked or unsupported.
        if parent_fd >= 0 && parent_fd != keep_fd {
            let _ = libc::close(parent_fd);
        }
        for &fd in extra_close {
            if fd >= 0 && fd != keep_fd {
                let _ = libc::close(fd);
            }
        }
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let max_fd = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur.min(65_536) as RawFd
        } else {
            1024
        };
        for fd in 0..max_fd {
            if fd != keep_fd {
                let _ = libc::close(fd);
            }
        }
    }
}

unsafe fn send_packet(fd: RawFd, bytes: &[u8]) -> bool {
    loop {
        // SAFETY: `bytes` is live for the duration of `send`.
        let sent =
            unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
        if sent < 0 {
            if current_errno() == libc::EINTR {
                continue;
            }
            return false;
        }
        return sent as usize == bytes.len();
    }
}

unsafe fn serve_loop(child_fd: RawFd) -> ! {
    let mut payload = [0_u8; MAX_REQUEST_LEN];
    loop {
        let mut control = ControlBuffer { bytes: [0_u8; 64] };
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        // SAFETY: Zero-initialized `msghdr` with live aligned stack buffers.
        let mut message: libc::msghdr = unsafe { zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = unsafe { control.bytes.as_mut_ptr().cast() };
        message.msg_controllen = size_of::<ControlBuffer>();

        let received = loop {
            // SAFETY: `child_fd` is valid and `message` buffers live across `recvmsg`.
            let n = unsafe { libc::recvmsg(child_fd, &mut message, libc::MSG_CMSG_CLOEXEC) };
            if n < 0 {
                if current_errno() == libc::EINTR {
                    continue;
                }
                // SAFETY: Terminating child on fatal IPC error.
                unsafe { libc::_exit(EXIT_RECV_FAILED) };
            }
            break n as usize;
        };

        if received == 0 {
            // Parent closed IPC channel: clean exit.
            // SAFETY: Terminating child cleanly on EOF.
            unsafe { libc::_exit(0) };
        }

        let mut received_fds = [-1_i32; 4];
        let mut fd_count = 0_usize;
        let mut malformed = false;

        // SAFETY: Iterating kernel-populated ancillary headers bounded by `msg_controllen`.
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(&message);
            while !header.is_null() {
                let length = (*header).cmsg_len;
                let minimum = libc::CMSG_LEN(0) as usize;
                let offset = (header as usize).saturating_sub(message.msg_control as usize);
                if length < minimum || offset.saturating_add(length) > message.msg_controllen {
                    malformed = true;
                    break;
                }
                if (*header).cmsg_level == libc::SOL_SOCKET
                    && (*header).cmsg_type == libc::SCM_RIGHTS
                {
                    let bytes = length - minimum;
                    if !bytes.is_multiple_of(size_of::<RawFd>()) {
                        malformed = true;
                    }
                    let count = bytes / size_of::<RawFd>();
                    let data = libc::CMSG_DATA(header);
                    for index in 0..count {
                        let mut fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data.add(index * size_of::<RawFd>()),
                            (&raw mut fd).cast::<u8>(),
                            size_of::<RawFd>(),
                        );
                        if fd_count < received_fds.len() {
                            received_fds[fd_count] = fd;
                            fd_count += 1;
                        } else {
                            if fd >= 0 {
                                let _ = libc::close(fd);
                            }
                            malformed = true;
                        }
                    }
                } else {
                    malformed = true;
                }
                header = libc::CMSG_NXTHDR(&message, header);
            }
        }

        if (message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
            close_fds(&received_fds[..fd_count]);
            // SAFETY: Fail-closed exit on truncated frame or ancillary data.
            unsafe { libc::_exit(EXIT_TRUNCATED_FRAME) };
        }

        let (status, errno) =
            dispatch_request(&payload[..received], &received_fds[..fd_count], malformed);
        close_fds(&received_fds[..fd_count]);

        let mut reply = [0_u8; REPLY_LEN];
        reply[0..4].copy_from_slice(&status.to_ne_bytes());
        reply[4..8].copy_from_slice(&errno.to_ne_bytes());
        // SAFETY: `child_fd` is valid and `reply` is live.
        if !unsafe { send_packet(child_fd, &reply) } {
            // SAFETY: Terminating child if parent is gone or reply failed.
            unsafe { libc::_exit(EXIT_SEND_FAILED) };
        }
    }
}

fn close_fds(fds: &[RawFd]) {
    for &fd in fds {
        if fd >= 0 {
            // SAFETY: Each descriptor was received via `SCM_RIGHTS` and is closed once.
            unsafe {
                let _ = libc::close(fd);
            }
        }
    }
}

fn valid_cstr(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_LEAF_LEN
        && bytes[bytes.len() - 1] == 0
        && !bytes[..bytes.len() - 1].contains(&0)
}

fn dispatch_request(payload: &[u8], fds: &[RawFd], malformed: bool) -> (i32, i32) {
    if malformed || payload.len() < HEADER_LEN {
        return (-1, libc::EINVAL);
    }
    let op = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let flags = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let first_len = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]) as usize;
    let second_len =
        u32::from_ne_bytes([payload[12], payload[13], payload[14], payload[15]]) as usize;

    let total_len = match HEADER_LEN
        .checked_add(first_len)
        .and_then(|n| n.checked_add(second_len))
    {
        Some(len) if len == payload.len() => len,
        _ => return (-1, libc::EINVAL),
    };
    let _ = total_len;
    let first = &payload[HEADER_LEN..HEADER_LEN + first_len];
    let second = &payload[HEADER_LEN + first_len..HEADER_LEN + first_len + second_len];

    match op {
        OP_UNLINKAT => {
            if fds.len() != 1 || second_len != 0 || !valid_cstr(first) {
                return (-1, libc::EINVAL);
            }
            // SAFETY: `fds[0]` is a valid directory FD received via `SCM_RIGHTS`, and `first`
            // is validated as a NUL-terminated C string.
            let rc =
                unsafe { libc::unlinkat(fds[0], first.as_ptr().cast::<libc::c_char>(), flags) };
            if rc < 0 {
                (-1, current_errno())
            } else {
                (rc, 0)
            }
        }
        OP_RENAMEAT2 => {
            if fds.len() != 2 || !valid_cstr(first) || !valid_cstr(second) {
                return (-1, libc::EINVAL);
            }
            // SAFETY: Both directory FDs were received via `SCM_RIGHTS`, and both leaf strings
            // are validated NUL-terminated C strings.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    fds[0],
                    first.as_ptr().cast::<libc::c_char>(),
                    fds[1],
                    second.as_ptr().cast::<libc::c_char>(),
                    flags as libc::c_uint,
                ) as i32
            };
            if rc < 0 {
                (-1, current_errno())
            } else {
                (rc, 0)
            }
        }
        _ => (-1, libc::EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    fn open_dir_opath(path: &Path) -> OwnedFd {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)
            .expect("open directory O_PATH")
            .into()
    }

    fn count_proc_fds(pid: libc::pid_t) -> usize {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .expect("read child /proc/<pid>/fd")
            .count()
    }

    #[test]
    fn child_process_is_single_threaded_hardened_and_closes_unrelated_fds() {
        let extra = std::fs::File::open("/dev/null").expect("open extra fd");
        let executor = ExecutorProcess::spawn(&[extra.as_raw_fd()]).expect("spawn executor");
        let pid = executor.pid().expect("child pid");

        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .expect("read child /proc/<pid>/status");
        assert!(
            status.lines().any(|line| line == "Threads:\t1"),
            "executor child must stay single-threaded:\n{status}"
        );
        assert!(
            status.lines().any(|line| line == "NoNewPrivs:\t1"),
            "executor child must set PR_SET_NO_NEW_PRIVS:\n{status}"
        );
        let bpf_caps = (1_u64 << 38) | (1_u64 << 39);
        for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
            let line = status
                .lines()
                .find(|line| line.starts_with(field))
                .unwrap_or_else(|| panic!("missing {field} in status"));
            let bits = u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap();
            assert_eq!(
                bits & bpf_caps,
                0,
                "executor child must not hold CAP_BPF or CAP_PERFMON in {field}: {line}"
            );
        }
        assert_eq!(
            count_proc_fds(pid),
            1,
            "executor child must keep only its IPC socket open"
        );
        drop(extra);
        drop(executor);
    }

    #[test]
    fn unlinkat_deletes_regular_files_and_directories_with_at_removedir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("target.txt");
        let subdir = dir.path().join("empty_dir");
        let nonempty = dir.path().join("nonempty_dir");
        std::fs::write(&file, b"hello").expect("write file");
        std::fs::create_dir(&subdir).expect("create subdir");
        std::fs::create_dir(&nonempty).expect("create nonempty");
        std::fs::write(nonempty.join("child"), b"x").expect("write child");

        let parent = open_dir_opath(dir.path());
        let mut executor = ExecutorProcess::spawn(&[]).expect("spawn executor");
        let pid = executor.pid().expect("child pid");

        assert_eq!(executor.unlinkat(&parent, c"target.txt", 0).unwrap(), 0);
        assert!(!file.exists());

        assert_eq!(
            executor
                .unlinkat(&parent, c"empty_dir", libc::AT_REMOVEDIR)
                .unwrap(),
            0
        );
        assert!(!subdir.exists());

        // Removing a non-empty directory surfaces ENOTEMPTY and leaves executor healthy.
        let err = executor
            .unlinkat(&parent, c"nonempty_dir", libc::AT_REMOVEDIR)
            .expect_err("non-empty dir must fail");
        assert_eq!(err.raw_os_error(), Some(libc::ENOTEMPTY));

        // Removing a directory without AT_REMOVEDIR surfaces EISDIR.
        let err = executor
            .unlinkat(&parent, c"nonempty_dir", 0)
            .expect_err("unlink on dir without AT_REMOVEDIR must fail");
        assert_eq!(err.raw_os_error(), Some(libc::EISDIR));

        // Ensure no received directory FDs leaked in the child.
        assert_eq!(count_proc_fds(pid), 1);
    }

    #[test]
    fn renameat2_supports_non_overwrite_overwrite_and_noreplace_eexist() {
        let src_dir = tempfile::tempdir().expect("src tempdir");
        let dst_dir = tempfile::tempdir().expect("dst tempdir");
        let src_parent = open_dir_opath(src_dir.path());
        let dst_parent = open_dir_opath(dst_dir.path());

        let mut executor = ExecutorProcess::spawn(&[]).expect("spawn executor");
        let pid = executor.pid().expect("child pid");

        // 1. Non-overwriting rename across distinct parent FDs with RENAME_NOREPLACE.
        let src1 = src_dir.path().join("a.txt");
        let dst1 = dst_dir.path().join("b.txt");
        std::fs::write(&src1, b"alpha").expect("write a");
        assert_eq!(
            executor
                .renameat2(
                    &src_parent,
                    c"a.txt",
                    &dst_parent,
                    c"b.txt",
                    libc::RENAME_NOREPLACE as i32,
                )
                .unwrap(),
            0
        );
        assert!(!src1.exists());
        assert_eq!(std::fs::read(&dst1).expect("read b"), b"alpha");

        // 2. RENAME_NOREPLACE when target already exists returns EEXIST without mutating either.
        let src2 = src_dir.path().join("c.txt");
        std::fs::write(&src2, b"beta").expect("write c");
        let err = executor
            .renameat2(
                &src_parent,
                c"c.txt",
                &dst_parent,
                c"b.txt",
                libc::RENAME_NOREPLACE as i32,
            )
            .expect_err("RENAME_NOREPLACE onto existing target must return EEXIST");
        assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
        assert_eq!(std::fs::read(&src2).expect("read c"), b"beta");
        assert_eq!(std::fs::read(&dst1).expect("read b"), b"alpha");

        // 3. Overwriting rename with flags = 0 replaces existing destination atomically.
        assert_eq!(
            executor
                .renameat2(&src_parent, c"c.txt", &dst_parent, c"b.txt", 0)
                .unwrap(),
            0
        );
        assert!(!src2.exists());
        assert_eq!(std::fs::read(&dst1).expect("read replaced b"), b"beta");

        assert_eq!(count_proc_fds(pid), 1);
    }

    #[test]
    fn enoent_and_oversized_leaf_errors_are_propagated_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let parent = open_dir_opath(dir.path());
        let mut executor = ExecutorProcess::spawn(&[]).expect("spawn executor");

        let unlink_err = executor
            .unlinkat(&parent, c"does_not_exist", 0)
            .expect_err("missing file unlink must fail with ENOENT");
        assert_eq!(unlink_err.raw_os_error(), Some(libc::ENOENT));

        let rename_err = executor
            .renameat2(&parent, c"missing_src", &parent, c"dst", 0)
            .expect_err("missing source rename must fail with ENOENT");
        assert_eq!(rename_err.raw_os_error(), Some(libc::ENOENT));

        let oversized = CString::new(vec![b'a'; MAX_LEAF_LEN]).expect("cstring");
        let long_err = executor
            .unlinkat(&parent, &oversized, 0)
            .expect_err("oversized leaf must return ENAMETOOLONG");
        assert_eq!(long_err.raw_os_error(), Some(libc::ENAMETOOLONG));

        // Executor stays healthy after error responses.
        let file = dir.path().join("ok.txt");
        std::fs::write(&file, b"ok").expect("write ok");
        assert_eq!(executor.unlinkat(&parent, c"ok.txt", 0).unwrap(), 0);
        assert!(!file.exists());
    }

    #[test]
    fn concurrent_threads_serialize_through_mutex_without_races_or_fd_leaks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let parent = Arc::new(open_dir_opath(dir.path()));
        let executor = Arc::new(Mutex::new(
            ExecutorProcess::spawn(&[]).expect("spawn executor"),
        ));
        let pid = executor.lock().unwrap().pid().expect("child pid");

        const THREADS: usize = 8;
        const OPS_PER_THREAD: usize = 20;

        std::thread::scope(|scope| {
            for worker_id in 0..THREADS {
                let dir_path = dir.path().to_path_buf();
                let parent = Arc::clone(&parent);
                let executor = Arc::clone(&executor);
                scope.spawn(move || {
                    for iter in 0..OPS_PER_THREAD {
                        let src_name = format!("w{worker_id}_i{iter}_src");
                        let dst_name = format!("w{worker_id}_i{iter}_dst");
                        let src_path = dir_path.join(&src_name);
                        let dst_path = dir_path.join(&dst_name);
                        let payload = format!("payload-{worker_id}-{iter}");
                        std::fs::write(&src_path, &payload).expect("write src");

                        let src_c = CString::new(src_name).unwrap();
                        let dst_c = CString::new(dst_name).unwrap();
                        {
                            let mut guard = executor.lock().expect("lock executor");
                            assert_eq!(
                                guard
                                    .renameat2(
                                        &parent,
                                        &src_c,
                                        &parent,
                                        &dst_c,
                                        libc::RENAME_NOREPLACE as i32,
                                    )
                                    .expect("concurrent renameat2"),
                                0
                            );
                        }
                        assert!(!src_path.exists());
                        assert_eq!(
                            std::fs::read_to_string(&dst_path).expect("read dst"),
                            payload
                        );
                        {
                            let mut guard = executor.lock().expect("lock executor");
                            assert_eq!(
                                guard
                                    .unlinkat(&parent, &dst_c, 0)
                                    .expect("concurrent unlinkat"),
                                0
                            );
                        }
                        assert!(!dst_path.exists());
                    }
                });
            }
        });

        assert_eq!(
            count_proc_fds(pid),
            1,
            "child must close every received directory FD across concurrent requests"
        );
    }

    #[test]
    fn drop_terminates_and_reaps_child_without_leaving_zombie() {
        let executor = ExecutorProcess::spawn(&[]).expect("spawn executor");
        let pid = executor.pid().expect("child pid");
        assert!(
            Path::new(&format!("/proc/{pid}")).exists(),
            "child proc entry should exist while running"
        );

        drop(executor);

        // SAFETY: `waitpid` with `WNOHANG` on `pid` checks if any unreaped child remains.
        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        assert_eq!(
            waited, -1,
            "child must already be reaped on Drop (got waitpid={waited})"
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD),
            "reaped child must report ECHILD, never remain a zombie"
        );
    }
}
