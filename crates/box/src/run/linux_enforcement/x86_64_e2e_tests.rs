//! Real unprivileged Linux x86-64 end-to-end seccomp -> broker -> Dogwood Engine tests.

#[cfg(test)]
mod tests {
    use super::super::*;
    use containment::test_support::{
        NativeFilesystemNotificationFilter, forward_next_native_notification,
    };
    use dbox_proto::{
        DecideRequest, DecideResponse, DecisionKind, HeartbeatRequest, HeartbeatResponse,
        PolicyRuleInfo, RecordRequest, RecordResponse, event_from_json, extract_request_id,
    };
    use dogwood_language::{
        Authorizer as DogwoodAuthorizer, Decision as DogwoodDecision, ParsedPolicySet,
        PolicySchema, ServiceSchema,
    };
    use dogwood_local_engine::{
        DurableLog, LocalTemporalEngine, Record as DurableRecord, TickRate,
    };
    use policy::{Policy, RemoteGrimselConfig};
    use std::collections::{BTreeMap, HashSet};
    use std::ffi::CString;
    use std::io;
    use std::net::TcpListener;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    const X86_64_KERNEL_LARGEFILE: libc::c_int = 0o100000;

    fn c_path(path: &Path) -> CString {
        CString::new(path.as_os_str().as_bytes()).expect("NUL-free path")
    }

    /// Close every inherited descriptor above stderr except `keep`, so a forked test child that
    /// never calls `exec` does not hold sibling tests' pipes or sockets open.
    unsafe fn close_other_fds(keep: RawFd) {
        if keep > 3 {
            // SAFETY: scalar-only close_range syscall in a post-fork child.
            unsafe {
                libc::syscall(libc::SYS_close_range, 3_u32, (keep - 1) as u32, 0_u32);
            }
        }
        // SAFETY: scalar-only close_range syscall in a post-fork child.
        unsafe {
            libc::syscall(
                libc::SYS_close_range,
                (keep.max(2) as u32).saturating_add(1),
                u32::MAX,
                0_u32,
            );
        }
    }

    fn open_root() -> OwnedFd {
        // SAFETY: literal path is NUL-terminated; O_PATH|O_DIRECTORY takes no mode.
        let fd = notify::checked(unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })
        .expect("open root");
        // SAFETY: open returned a fresh owned descriptor.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    unsafe fn write_all_raw(fd: RawFd, data: &[u8]) -> bool {
        let mut written = 0;
        while written < data.len() {
            // SAFETY: slice pointer and remaining length stay live for this write.
            let n =
                unsafe { libc::write(fd, data[written..].as_ptr().cast(), data.len() - written) };
            if n <= 0 {
                return false;
            }
            written += n as usize;
        }
        true
    }

    unsafe fn child_errno() -> i32 {
        // SAFETY: glibc thread-local errno pointer is always valid.
        unsafe { *libc::__errno_location() }
    }

    unsafe fn read_fd_into(fd: RawFd, buf: &mut [u8]) -> isize {
        let mut total = 0usize;
        while total < buf.len() {
            // SAFETY: buf slice stays live and writable for the read.
            let n = unsafe { libc::read(fd, buf[total..].as_mut_ptr().cast(), buf.len() - total) };
            if n < 0 {
                return -1;
            }
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        total as isize
    }

    struct ChildGuard(Option<libc::pid_t>);

    impl ChildGuard {
        fn reap(&mut self) -> i32 {
            let pid = self.0.take().expect("unreaped child");
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut status = 0;
            loop {
                // SAFETY: pid is our unreaped child and status is writable.
                let res = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if res == pid {
                    return status;
                }
                if res < 0 {
                    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EINTR));
                }
                assert!(Instant::now() < deadline, "filtered x86-64 child timed out");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(pid) = self.0.take() {
                // SAFETY: this guard owns the unreaped child.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    while libc::waitpid(pid, std::ptr::null_mut(), 0) == -1
                        && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                    {
                    }
                }
            }
        }
    }

    struct DispatchedRun {
        raw_syscalls: Vec<libc::c_long>,
        responses: Vec<Option<serde_json::Value>>,
        child_report: Vec<u8>,
    }

    /// Fork a child, install the production `SyscallPolicy` native-filesystem seccomp filter,
    /// forward notifications using the production 80-byte wire protocol, and serve every request
    /// through production `notify::receive_forwarded` + `dispatch_forwarded_request`.
    fn run_x86_64_seccomp_session(
        home: &Path,
        engine: &PolicyEngine,
        child_fn: impl FnOnce(RawFd) -> i32,
    ) -> DispatchedRun {
        run_session(home, engine, SessionMode::Guarded, None, child_fn)
    }

    /// Which entry execution a test session hands the broker.
    #[derive(Clone, Copy)]
    enum SessionMode {
        /// The test guard worker, which runs each guarded effect directly.
        Guarded,
        /// The guard-free `read-write` execution with its private `/tmp` lock.
        ReadWrite,
    }

    /// [`run_x86_64_seccomp_session`] with a chosen entry execution and runtime cache.
    fn run_session(
        home: &Path,
        engine: &PolicyEngine,
        mode: SessionMode,
        cache: Option<&broker::RoRuntimeCache>,
        child_fn: impl FnOnce(RawFd) -> i32,
    ) -> DispatchedRun {
        let filter =
            NativeFilesystemNotificationFilter::compile().expect("compile production filter");
        let (child_ctrl, mut parent_ctrl) = UnixStream::pair().expect("control socket pair");
        parent_ctrl
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("set parent control timeout");
        let (fwd_tx, mut fwd_rx) = UnixStream::pair().expect("forwarding socket pair");
        fwd_rx
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set forwarding read timeout");

        let child_ctrl_fd = child_ctrl.as_raw_fd();

        // SAFETY: the child runs only raw libc syscalls and exits via `_exit` without touching
        // Rust destructors or the allocator.
        let pid = notify::checked(unsafe { libc::fork() }).expect("fork filtered child");
        if pid == 0 {
            unsafe {
                libc::alarm(25);
                close_other_fds(child_ctrl_fd);
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(101);
                }
                let listener = match filter.install_listener() {
                    Ok(fd) => fd,
                    Err(_) => libc::_exit(102),
                };
                if notify::transfer(&child_ctrl, &[listener.as_raw_fd()]).is_err() {
                    libc::_exit(103);
                }
                // Release the child's copy of the listener before issuing filtered syscalls.
                drop(listener);
                let code = child_fn(child_ctrl_fd);
                libc::close(child_ctrl_fd);
                libc::_exit(code);
            }
        }
        let mut child = ChildGuard(Some(pid));
        drop(child_ctrl);

        let listener = notify::receive_handles(&parent_ctrl, 1)
            .expect("receive kernel seccomp listener")
            .pop()
            .expect("one listener descriptor");
        let fwd_listener = listener.try_clone().expect("clone listener for forwarder");
        let forwarder = std::thread::spawn(move || {
            while forward_next_native_notification(&fwd_tx, fwd_listener.as_raw_fd())
                .expect("forward native notification")
            {}
            drop(fwd_tx);
        });

        let root = open_root();
        let resolver = PathResolver::over([PathBuf::from("/")])
            .expect("root path resolver")
            .reporting_under(home);
        let governed = GovernedBox::assigned("x86-64-e2e");
        let recorder = DecisionRecorder::discarding();
        let guard = guard::Worker::unguarded_for_test();
        let private_tmp = Mutex::new(());
        let execution = match mode {
            SessionMode::Guarded => broker::EntryExecution::Guarded(&guard),
            SessionMode::ReadWrite => broker::EntryExecution::ReadWritePrivateTmp(&private_tmp),
        };

        let mut raw_syscalls = Vec::new();
        let mut responses = Vec::new();
        loop {
            let request = match notify::receive_forwarded(&mut fwd_rx) {
                Ok(request) => request,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => break,
                Err(error) => panic!("receive_forwarded failed: {error}"),
            };
            raw_syscalls.push(request.data.number as libc::c_long);
            let response = dispatch_forwarded_request(
                execution,
                &resolver,
                engine,
                &recorder,
                &governed,
                root.as_raw_fd(),
                listener.as_raw_fd(),
                cache,
                request,
            )
            .expect("dispatch_forwarded_request must succeed");
            responses.push(response);
        }

        forwarder.join().expect("forwarder thread exited cleanly");
        let mut child_report = Vec::new();
        parent_ctrl
            .read_to_end(&mut child_report)
            .expect("read child report");
        let status = child.reap();
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "filtered x86-64 child exited abnormally: status={status} exit={} report={:?}",
            libc::WEXITSTATUS(status),
            String::from_utf8_lossy(&child_report),
        );

        DispatchedRun {
            raw_syscalls,
            responses,
            child_report,
        }
    }

    #[test]
    fn x86_64_local_dogwood_e2e_enforces_syscalls_and_temporal_rules_with_durable_redb() {
        let fixture = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(fixture.path()).expect("canonical home");
        let redb_path = home.join("dogwood.redb");

        let public = home.join("public.txt");
        let protected = home.join("protected.txt");
        let temporal_secret = home.join("temporal_secret.txt");
        let write_target = home.join("write_target.txt");
        let create_target = home.join("create_target.txt");
        let openat_target = home.join("openat_target.txt");
        let trunc_target = home.join("trunc_target.txt");
        let list_dir = home.join("list_dir");
        let new_dir = home.join("new_dir");
        let new_link = home.join("new_link");
        let unlink_target = home.join("unlink_target.txt");
        let rmdir_target = home.join("rmdir_target");
        let mv_src1 = home.join("mv_src1.txt");
        let mv_dst1 = home.join("mv_dst1.txt");
        let mv_src2 = home.join("mv_src2.txt");
        let mv_dst2 = home.join("mv_dst2.txt");

        std::fs::write(&public, b"PUBLIC_PAYLOAD_X86").expect("seed public");
        std::fs::write(&protected, b"TOP_SECRET_NEVER_READ").expect("seed protected");
        std::fs::write(&temporal_secret, b"TEMPORAL_GUARDED_DATA").expect("seed temporal");
        std::fs::write(&write_target, b"before-write-data").expect("seed write_target");
        std::fs::write(&openat_target, b"OPENAT_OK").expect("seed openat");
        std::fs::write(&trunc_target, b"0123456789").expect("seed truncate");
        std::fs::create_dir(&list_dir).expect("seed list_dir");
        std::fs::write(list_dir.join("entry_a.txt"), b"in-dir").expect("seed dir entry");
        std::fs::write(&unlink_target, b"delete-me").expect("seed unlink");
        std::fs::create_dir(&rmdir_target).expect("seed rmdir");
        std::fs::write(&mv_src1, b"move-one-data").expect("seed mv_src1");
        std::fs::write(&mv_src2, b"move-two-data").expect("seed mv_src2");
        std::fs::write(&mv_dst2, b"old-dst2-data").expect("seed mv_dst2");

        let policy_text = r#"
permit(principal, action, resource);

@id("deny_protected")
forbid(principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/protected.txt" };

@id("deny_after_two_moves")
forbid(principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "~/temporal_secret.txt"
    && context.input.operation == Box::FsReadOperation::"read_content"
}
when temporal {
    exists (total: Long). (
        (count for (t: Timepoint). where (
            formerly within 1h (
                Box::Action::"fs:move"::response{
                    input.path: _,
                    input.operation: Box::FsMoveOperation::"rename"
                } && tp(t)
            )
        )) == total && total >= 2
    )
};
"#;
        let engine = PolicyEngine::open(
            vec![Policy {
                origin: PathBuf::from("x86-e2e-local.dw"),
                text: policy_text.to_string(),
            }],
            &redb_path,
        )
        .expect("open local PolicyEngine");

        // Pre-allocate all CStrings before fork so the child performs zero allocations.
        let c_public = c_path(&public);
        let c_protected = c_path(&protected);
        let c_temporal = c_path(&temporal_secret);
        let c_write = c_path(&write_target);
        let c_create = c_path(&create_target);
        let c_openat = c_path(&openat_target);
        let c_trunc = c_path(&trunc_target);
        let c_list_dir = c_path(&list_dir);
        let c_new_dir = c_path(&new_dir);
        let c_new_link = c_path(&new_link);
        let c_link_target = CString::new("public.txt").expect("link target");
        let c_unlink = c_path(&unlink_target);
        let c_rmdir = c_path(&rmdir_target);
        let c_mv_src1 = c_path(&mv_src1);
        let c_mv_dst1 = c_path(&mv_dst1);
        let c_mv_src2 = c_path(&mv_src2);
        let c_mv_dst2 = c_path(&mv_dst2);

        let run = run_x86_64_seccomp_session(&home, &engine, |ctrl| unsafe {
            let mut buf = [0u8; 64];

            // 1. SYS_open read allowed
            let fd = libc::syscall(libc::SYS_open, c_public.as_ptr(), libc::O_RDONLY, 0) as i32;
            if fd < 0 {
                return 1;
            }
            let n = read_fd_into(fd, &mut buf);
            libc::close(fd);
            if n != 18 || &buf[..18] != b"PUBLIC_PAYLOAD_X86" {
                return 2;
            }

            // 2. SYS_open read with x86-64 KERNEL_LARGEFILE (0o100000)
            let fd = libc::syscall(
                libc::SYS_open,
                c_public.as_ptr(),
                libc::O_RDONLY | X86_64_KERNEL_LARGEFILE,
                0,
            ) as i32;
            if fd < 0 {
                return 3;
            }
            let n = read_fd_into(fd, &mut buf);
            libc::close(fd);
            if n != 18 || &buf[..18] != b"PUBLIC_PAYLOAD_X86" {
                return 4;
            }

            // 3. SYS_open read denied by @id("deny_protected")
            let fd = libc::syscall(libc::SYS_open, c_protected.as_ptr(), libc::O_RDONLY, 0) as i32;
            if fd != -1 || child_errno() != libc::EACCES {
                return 5;
            }

            // 4. SYS_open read temporal_secret.txt BEFORE any moves -> allowed
            let fd = libc::syscall(libc::SYS_open, c_temporal.as_ptr(), libc::O_RDONLY, 0) as i32;
            if fd < 0 {
                return 6;
            }
            let n = read_fd_into(fd, &mut buf);
            libc::close(fd);
            if n != 21 || &buf[..21] != b"TEMPORAL_GUARDED_DATA" {
                return 7;
            }

            // 5. SYS_open directory enumeration
            let fd = libc::syscall(
                libc::SYS_open,
                c_list_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            ) as i32;
            if fd < 0 {
                return 8;
            }
            let mut dents = [0u8; 512];
            let n = libc::syscall(libc::SYS_getdents64, fd, dents.as_mut_ptr(), dents.len());
            libc::close(fd);
            if n <= 0 {
                return 9;
            }

            // 6. SYS_open write truncate
            let fd = libc::syscall(
                libc::SYS_open,
                c_write.as_ptr(),
                libc::O_WRONLY | libc::O_TRUNC,
                0,
            ) as i32;
            if fd < 0 || !write_all_raw(fd, b"UPDATED_VIA_SYS_OPEN") {
                return 10;
            }
            libc::close(fd);

            // 7. SYS_open O_CREAT | O_EXCL
            let fd = libc::syscall(
                libc::SYS_open,
                c_create.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o644,
            ) as i32;
            if fd < 0 || !write_all_raw(fd, b"CREATED_VIA_SYS_OPEN") {
                return 11;
            }
            libc::close(fd);

            // 8. SYS_openat read
            let fd = libc::syscall(
                libc::SYS_openat,
                libc::AT_FDCWD,
                c_openat.as_ptr(),
                libc::O_RDONLY,
                0,
            ) as i32;
            if fd < 0 {
                return 12;
            }
            let n = read_fd_into(fd, &mut buf);
            libc::close(fd);
            if n != 9 || &buf[..9] != b"OPENAT_OK" {
                return 13;
            }

            // 9. SYS_truncate
            if libc::syscall(libc::SYS_truncate, c_trunc.as_ptr(), 4) != 0 {
                return 14;
            }

            // 10. SYS_mkdir
            if libc::syscall(libc::SYS_mkdir, c_new_dir.as_ptr(), 0o755) != 0 {
                return 15;
            }

            // 11. SYS_symlink
            if libc::syscall(
                libc::SYS_symlink,
                c_link_target.as_ptr(),
                c_new_link.as_ptr(),
            ) != 0
            {
                return 16;
            }

            // 12. SYS_unlink
            if libc::syscall(libc::SYS_unlink, c_unlink.as_ptr()) != 0 {
                return 17;
            }

            // 13. SYS_rmdir
            if libc::syscall(libc::SYS_rmdir, c_rmdir.as_ptr()) != 0 {
                return 18;
            }

            // 14. SYS_rename #1 (non-overwrite)
            if libc::syscall(libc::SYS_rename, c_mv_src1.as_ptr(), c_mv_dst1.as_ptr()) != 0 {
                return 19;
            }

            // 15. SYS_open temporal_secret.txt AFTER 1 rename -> still allowed (proves 1 move == 1 response)
            let fd = libc::syscall(libc::SYS_open, c_temporal.as_ptr(), libc::O_RDONLY, 0) as i32;
            if fd < 0 {
                return 20;
            }
            let n = read_fd_into(fd, &mut buf);
            libc::close(fd);
            if n != 21 || &buf[..21] != b"TEMPORAL_GUARDED_DATA" {
                return 21;
            }

            // 16. SYS_rename #2 (overwrite existing mv_dst2.txt)
            if libc::syscall(libc::SYS_rename, c_mv_src2.as_ptr(), c_mv_dst2.as_ptr()) != 0 {
                return 22;
            }

            // 17. SYS_open temporal_secret.txt AFTER 2 renames -> DENIED by temporal rule!
            let fd = libc::syscall(libc::SYS_open, c_temporal.as_ptr(), libc::O_RDONLY, 0) as i32;
            if fd != -1 || child_errno() != libc::EACCES {
                return 23;
            }

            if !write_all_raw(ctrl, b"ALL_17_X86_LOCAL_CHECKS_OK") {
                return 24;
            }
            0
        });

        // Layer 1: Child syscall evidence & raw x86-64 syscall numbers intercepted before normalization.
        assert_eq!(run.child_report, b"ALL_17_X86_LOCAL_CHECKS_OK");
        assert_eq!(run.raw_syscalls.len(), 17);
        for required_nr in [
            libc::SYS_open,
            libc::SYS_openat,
            libc::SYS_truncate,
            libc::SYS_mkdir,
            libc::SYS_symlink,
            libc::SYS_unlink,
            libc::SYS_rmdir,
            libc::SYS_rename,
        ] {
            assert!(
                run.raw_syscalls.contains(&required_nr),
                "expected kernel seccomp interception of syscall {required_nr}; got {:?}",
                run.raw_syscalls
            );
        }
        // Check broker outcomes for the two denied opens (index 2 and index 16).
        assert_eq!(
            run.responses[2].as_ref().expect("protected response")["outcome"],
            "denied"
        );
        assert_eq!(
            run.responses[16].as_ref().expect("temporal response")["outcome"],
            "denied"
        );

        // Layer 2: Host disk state evidence.
        assert_eq!(
            std::fs::read(&write_target).expect("read write_target"),
            b"UPDATED_VIA_SYS_OPEN"
        );
        assert_eq!(
            std::fs::read(&create_target).expect("read create_target"),
            b"CREATED_VIA_SYS_OPEN"
        );
        assert_eq!(
            std::fs::read(&trunc_target).expect("read trunc_target"),
            b"0123"
        );
        assert!(new_dir.is_dir());
        assert_eq!(
            std::fs::read_link(&new_link).expect("read new_link"),
            Path::new("public.txt")
        );
        assert!(!unlink_target.exists());
        assert!(!rmdir_target.exists());
        assert!(!mv_src1.exists());
        assert_eq!(
            std::fs::read(&mv_dst1).expect("read mv_dst1"),
            b"move-one-data"
        );
        assert!(!mv_src2.exists());
        assert_eq!(
            std::fs::read(&mv_dst2).expect("read mv_dst2"),
            b"move-two-data"
        );

        // Layer 3: Reopen dogwood.redb via DurableLog and audit every stored fs:* event + pairing.
        drop(engine);
        let log = DurableLog::open(&redb_path).expect("reopen durable dogwood.redb");
        let mut fs_events = Vec::new();
        log.scan_from(0, |_offset, bytes| {
            let record = DurableRecord::decode(bytes).expect("decode durable record");
            let json: serde_json::Value =
                serde_json::from_slice(&record.encode()).expect("JSON record");
            if let Some(event) = json.get("event")
                && event["action"]["id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("fs:"))
            {
                fs_events.push(event.clone());
            }
        })
        .expect("scan durable log");
        assert!(
            !fs_events.is_empty(),
            "durable log must contain fs:* events"
        );

        // Validate strict requestId pairing: every response must match an earlier request with
        // identical action/path/operation, and no request may have duplicate responses.
        let mut requests_by_id: BTreeMap<String, (String, String, String)> = BTreeMap::new();
        let mut responded_ids: HashSet<String> = HashSet::new();
        let mut summary: Vec<(String, String, String, String, Option<String>)> = Vec::new();
        for ev in &fs_events {
            let action = ev["action"]["id"].as_str().expect("action id").to_string();
            let kind = ev["kind"].as_str().expect("kind").to_string();
            let req_id = ev["logged"]["requestId"][1]
                .as_str()
                .expect("requestId string")
                .to_string();
            let input = &ev["context"]["input"][1];
            let path = input["path"][1].as_str().expect("path string").to_string();
            let op = input["operation"][1][1]
                .as_str()
                .expect("operation verb")
                .to_string();
            let result = ev
                .get("context")
                .and_then(|c| c.get("output"))
                .and_then(|o| o.get(1))
                .and_then(|o| o.get("result"))
                .and_then(|r| r.get(1))
                .and_then(|r| r.get(1))
                .and_then(|v| v.as_str())
                .map(str::to_string);

            let key = (action.clone(), path.clone(), op.clone());
            if kind == "request" {
                assert!(
                    requests_by_id.insert(req_id, key).is_none(),
                    "duplicate requestId in durable log"
                );
            } else {
                assert_eq!(
                    kind, "response",
                    "unexpected error event in local E2E: {ev}"
                );
                let req_key = requests_by_id
                    .get(&req_id)
                    .expect("response must follow a matching request");
                assert_eq!(req_key, &key, "response identity differs from request");
                assert!(
                    responded_ids.insert(req_id),
                    "duplicate response for single requestId"
                );
            }
            summary.push((action, kind, path, op, result));
        }

        let count_matching =
            |action: &str, kind: &str, path: &str, op: &str, result: Option<&str>| {
                summary
                    .iter()
                    .filter(|(a, k, p, o, r)| {
                        a == action && k == kind && p == path && o == op && r.as_deref() == result
                    })
                    .count()
            };

        // Denied ~/protected.txt: 1 request, 0 responses.
        assert_eq!(
            count_matching(
                "fs:read",
                "request",
                "~/protected.txt",
                "read_content",
                None
            ),
            1
        );
        assert_eq!(
            summary
                .iter()
                .filter(|(a, k, p, _, _)| a == "fs:read"
                    && k == "response"
                    && p == "~/protected.txt")
                .count(),
            0
        );

        // Temporal-gated ~/temporal_secret.txt: 3 requests, exactly 2 responses (3rd denied!).
        assert_eq!(
            count_matching(
                "fs:read",
                "request",
                "~/temporal_secret.txt",
                "read_content",
                None
            ),
            3
        );
        assert_eq!(
            count_matching(
                "fs:read",
                "response",
                "~/temporal_secret.txt",
                "read_content",
                Some("descriptor_issued")
            ),
            2
        );

        // Two renames -> exactly 2 completed fs:move::response events (one per rename).
        let move_responses: Vec<_> = summary
            .iter()
            .filter(|(a, k, _, _, _)| a == "fs:move" && k == "response")
            .collect();
        assert_eq!(move_responses.len(), 2, "{move_responses:?}");
        assert_eq!(
            count_matching(
                "fs:move",
                "response",
                "~/mv_dst1.txt",
                "rename",
                Some("completed")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:move",
                "response",
                "~/mv_dst2.txt",
                "rename",
                Some("completed")
            ),
            1
        );

        // Spot-check every other filesystem family persisted into dogwood.redb.
        assert_eq!(
            count_matching(
                "fs:read",
                "response",
                "~/public.txt",
                "read_content",
                Some("descriptor_issued")
            ),
            2,
            "plain SYS_open and KERNEL_LARGEFILE SYS_open must both record"
        );
        assert_eq!(
            count_matching(
                "fs:read",
                "response",
                "~/list_dir",
                "enumerate",
                Some("descriptor_issued")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:read",
                "response",
                "~/openat_target.txt",
                "read_content",
                Some("descriptor_issued")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:write",
                "response",
                "~/write_target.txt",
                "write_content",
                Some("descriptor_issued")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:write",
                "response",
                "~/create_target.txt",
                "write_content",
                Some("descriptor_issued")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:write",
                "response",
                "~/trunc_target.txt",
                "write_content",
                Some("completed")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:write",
                "response",
                "~/new_dir",
                "create_dir",
                Some("completed")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:write",
                "response",
                "~/new_link",
                "symlink",
                Some("completed")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:write",
                "response",
                "~/mv_dst2.txt",
                "write_content",
                Some("completed")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:delete",
                "response",
                "~/unlink_target.txt",
                "remove_file",
                Some("completed")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:delete",
                "response",
                "~/rmdir_target",
                "remove_dir",
                Some("completed")
            ),
            1
        );
        assert_eq!(
            count_matching(
                "fs:delete",
                "response",
                "~/mv_dst2.txt",
                "remove_file",
                Some("completed")
            ),
            1
        );
    }

    /// Loopback remote Grimsel PDP server backed by a real `dogwood_language::Authorizer` and
    /// `dogwood_local_engine::LocalTemporalEngine`.
    struct RealDogwoodGrimselServer {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        decides: Arc<Mutex<Vec<(DecideRequest, DecisionKind)>>>,
        records: Arc<Mutex<Vec<RecordRequest>>>,
        heartbeats: Arc<Mutex<Vec<HeartbeatRequest>>>,
        handle: Option<JoinHandle<()>>,
    }

    impl RealDogwoodGrimselServer {
        fn start(policy_source: &str) -> Self {
            Self::start_with(policy_source, &[], None)
        }

        /// Start a server that marks allowed reads under `cacheable` as read-only runtime
        /// accesses and moves to the next policy generation when it decides `bump`.
        fn start_with(policy_source: &str, cacheable: &[&str], bump: Option<&str>) -> Self {
            let cacheable: Vec<String> = cacheable.iter().map(|p| (*p).to_string()).collect();
            let bump = bump.map(str::to_string);
            let generation = Arc::new(std::sync::atomic::AtomicU64::new(1));
            let service = ServiceSchema::defaults();
            let action_schema =
                policy::compose_action_schema(&[]).expect("compose Box action schema");
            let schema = PolicySchema::from_cedarschema_str(&action_schema)
                .expect("parse embedded Box action schema");
            let lowered = ParsedPolicySet::parse(policy_source, &service)
                .expect("parse remote Dogwood policy")
                .lower(&schema)
                .expect("lower remote Dogwood policy");
            let rule_annotations: Vec<(String, String)> = lowered
                .rules()
                .map(|rule| {
                    let cedar_id = rule.cedar_policy_id.parse().expect("cedar id");
                    let label = lowered
                        .as_cedar()
                        .policy(&cedar_id)
                        .and_then(|p| p.annotation("id"))
                        .map(str::to_owned)
                        .unwrap_or_else(|| rule.cedar_policy_id.clone());
                    (rule.cedar_policy_id.clone(), label)
                })
                .collect();
            let temporal = LocalTemporalEngine::new().with_tick_rate(TickRate::NANOS);
            let authorizer = DogwoodAuthorizer::builder(lowered)
                .temporal_engine(temporal)
                .build()
                .expect("build real Dogwood authorizer");

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback PDP");
            listener
                .set_nonblocking(true)
                .expect("set nonblocking PDP listener");
            let addr = listener.local_addr().expect("PDP addr");
            let stop = Arc::new(AtomicBool::new(false));
            let decides = Arc::new(Mutex::new(Vec::new()));
            let records = Arc::new(Mutex::new(Vec::new()));
            let heartbeats = Arc::new(Mutex::new(Vec::new()));
            let clock = Arc::new(AtomicI64::new(1_000_000_000));

            let stop_bg = Arc::clone(&stop);
            let decides_bg = Arc::clone(&decides);
            let records_bg = Arc::clone(&records);
            let heartbeats_bg = Arc::clone(&heartbeats);

            let handle = std::thread::spawn(move || {
                let mut authorizer = authorizer;
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let (line, body) = read_http_request(&mut stream);
                            let ts_ns = clock.fetch_add(1_000_000, Ordering::SeqCst);
                            let (status, resp_body) = if line
                                .starts_with("POST /v1/agents/heartbeat")
                            {
                                let req: HeartbeatRequest =
                                    serde_json::from_str(&body).expect("valid HeartbeatRequest");
                                heartbeats_bg.lock().expect("hb lock").push(req);
                                let resp = HeartbeatResponse {
                                    ok: true,
                                    server_ts_ns: ts_ns,
                                    current_generation: generation.load(Ordering::SeqCst),
                                    ..Default::default()
                                };
                                (
                                    "200 OK",
                                    serde_json::to_string(&resp).expect("serialize hb"),
                                )
                            } else if line.starts_with("POST /v1/decide") {
                                let req: DecideRequest =
                                    serde_json::from_str(&body).expect("valid DecideRequest");
                                let event = event_from_json(&req.event, ts_ns)
                                    .expect("valid wire event in DecideRequest");
                                let request_id = extract_request_id(&event).unwrap_or_default();
                                let response = authorizer
                                    .is_authorized(&event)
                                    .expect("request event must yield Dogwood decision");
                                let errors: Vec<String> =
                                    response.diagnostics().errors().map(str::to_owned).collect();
                                let determining_policies: Vec<PolicyRuleInfo> = response
                                    .diagnostics()
                                    .reason()
                                    .map(|rule| {
                                        let id = rule_annotations
                                            .get(rule.rule_index)
                                            .filter(|(cid, _)| cid == &rule.cedar_policy_id)
                                            .map(|(_, label)| label.clone())
                                            .unwrap_or_else(|| rule.cedar_policy_id.clone());
                                        PolicyRuleInfo {
                                            id,
                                            revision: "1".to_string(),
                                        }
                                    })
                                    .collect();
                                let decision = match response.decision() {
                                    DogwoodDecision::Allow => DecisionKind::Allow,
                                    DogwoodDecision::Deny => DecisionKind::Deny,
                                };
                                let path = match event.field_path(&["input".into(), "path".into()])
                                {
                                    Some(dbox_proto::Value::String(path)) => path.clone(),
                                    _ => String::new(),
                                };
                                if bump.as_deref() == Some(path.as_str()) {
                                    generation.fetch_add(1, Ordering::SeqCst);
                                }
                                let ro_runtime_cacheable = decision == DecisionKind::Allow
                                    && event.action() == "fs:read"
                                    && cacheable.iter().any(|prefix| path.starts_with(prefix));
                                decides_bg
                                    .lock()
                                    .expect("decides lock")
                                    .push((req, decision));
                                let resp = DecideResponse {
                                    decision,
                                    ts_ns,
                                    request_id,
                                    generation: generation.load(Ordering::SeqCst),
                                    policy_hash: "e2e-dogwood".to_string(),
                                    model_hash: String::new(),
                                    determining_policies,
                                    errors,
                                    taint_version: None,
                                    delegation_task_id: None,
                                    ro_runtime_cacheable,
                                };
                                (
                                    "200 OK",
                                    serde_json::to_string(&resp).expect("serialize decide"),
                                )
                            } else if line.starts_with("POST /v1/record") {
                                let req: RecordRequest =
                                    serde_json::from_str(&body).expect("valid RecordRequest");
                                let event = event_from_json(&req.event, ts_ns)
                                    .expect("valid wire event in RecordRequest");
                                let _ = authorizer.is_authorized(&event);
                                let mut locked = records_bg.lock().expect("records lock");
                                let offset = locked.len() as u64;
                                locked.push(req);
                                let resp = RecordResponse {
                                    recorded: true,
                                    ts_ns,
                                    offset,
                                };
                                (
                                    "200 OK",
                                    serde_json::to_string(&resp).expect("serialize record"),
                                )
                            } else {
                                ("404 Not Found", "{}".to_string())
                            };
                            let reply = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = stream.write_all(reply.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                addr,
                stop,
                decides,
                records,
                heartbeats,
                handle: Some(handle),
            }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn stop_and_collect(
            mut self,
        ) -> (
            Vec<(DecideRequest, DecisionKind)>,
            Vec<RecordRequest>,
            Vec<HeartbeatRequest>,
        ) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                handle.join().expect("PDP server thread exited cleanly");
            }
            (
                std::mem::take(&mut *self.decides.lock().expect("decides lock")),
                std::mem::take(&mut *self.records.lock().expect("records lock")),
                std::mem::take(&mut *self.heartbeats.lock().expect("hb lock")),
            )
        }
    }

    impl Drop for RealDogwoodGrimselServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> (String, String) {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut chunk).expect("read HTTP headers");
            assert!(n > 0, "unexpected EOF reading HTTP headers");
            buf.extend_from_slice(&chunk[..n]);
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let line = headers.lines().next().unwrap_or_default().to_string();
        let content_length = headers
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let total = header_end + content_length;
        while buf.len() < total {
            let n = stream.read(&mut chunk).expect("read HTTP body");
            assert!(n > 0, "unexpected EOF reading HTTP body");
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = String::from_utf8(buf[header_end..total].to_vec()).expect("UTF-8 JSON body");
        (line, body)
    }

    #[test]
    fn x86_64_remote_grimsel_e2e_enforces_dogwood_and_rename_correlation() {
        let fixture = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(fixture.path()).expect("canonical home");

        let public = home.join("public.txt");
        let protected = home.join("protected.txt");
        let new_dir = home.join("remote_dir");
        let new_link = home.join("remote_link");
        let unlink_target = home.join("remote_unlink.txt");
        let rmdir_target = home.join("remote_rmdir");
        let trunc_target = home.join("remote_trunc.txt");
        let mv_src1 = home.join("remote_src1.txt");
        let mv_dst1 = home.join("remote_dst1.txt");
        let mv_src2 = home.join("remote_src2.txt");
        let mv_dst2 = home.join("remote_dst2.txt");
        let blocked_src = home.join("blocked_src.txt");
        let blocked_dst = home.join("blocked_overwrite_dst.txt");

        std::fs::write(&public, b"REMOTE_PUBLIC_OK").expect("seed public");
        std::fs::write(&protected, b"REMOTE_SECRET_DENIED").expect("seed protected");
        std::fs::write(&unlink_target, b"bye").expect("seed unlink");
        std::fs::create_dir(&rmdir_target).expect("seed rmdir");
        std::fs::write(&trunc_target, b"abcdefghij").expect("seed trunc");
        std::fs::write(&mv_src1, b"remote-move-1").expect("seed src1");
        std::fs::write(&mv_src2, b"remote-move-2").expect("seed src2");
        std::fs::write(&mv_dst2, b"stale-old-dst2").expect("seed old dst2");
        std::fs::write(&blocked_src, b"keep-blocked-src").expect("seed blocked_src");
        std::fs::write(&blocked_dst, b"keep-blocked-dst").expect("seed blocked_dst");

        let src1_meta = std::fs::symlink_metadata(&mv_src1).expect("src1 meta");
        let src2_meta = std::fs::symlink_metadata(&mv_src2).expect("src2 meta");
        let old_dst2_meta = std::fs::symlink_metadata(&mv_dst2).expect("old dst2 meta");
        assert_ne!(src2_meta.ino(), old_dst2_meta.ino());

        let remote_policy = r#"
permit(principal, action, resource);

@id("remote_deny_protected")
forbid(principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/protected.txt" };

@id("remote_deny_move_overwrite_blocked")
forbid(principal, action == Box::Action::"fs:write", resource)
when { context.input.path == "~/blocked_overwrite_dst.txt" };
"#;
        let server = RealDogwoodGrimselServer::start(remote_policy);
        let mut cfg = RemoteGrimselConfig::new(server.url(), "x86-e2e-agent", "x86-e2e-group");
        cfg.heartbeat_interval = Duration::from_secs(60);
        cfg.timeout = Duration::from_secs(5);
        cfg.strict_record = true;
        let engine = PolicyEngine::open_remote(cfg).expect("open remote PolicyEngine");
        assert!(engine.is_remote());

        let c_public = c_path(&public);
        let c_protected = c_path(&protected);
        let c_new_dir = c_path(&new_dir);
        let c_new_link = c_path(&new_link);
        let c_link_target = CString::new("public.txt").expect("link target");
        let c_unlink = c_path(&unlink_target);
        let c_rmdir = c_path(&rmdir_target);
        let c_trunc = c_path(&trunc_target);
        let c_mv_src1 = c_path(&mv_src1);
        let c_mv_dst1 = c_path(&mv_dst1);
        let c_mv_src2 = c_path(&mv_src2);
        let c_mv_dst2 = c_path(&mv_dst2);
        let c_blocked_src = c_path(&blocked_src);
        let c_blocked_dst = c_path(&blocked_dst);

        let run = run_x86_64_seccomp_session(&home, &engine, |ctrl| unsafe {
            let mut buf = [0u8; 64];

            // 1. SYS_open read allowed
            let fd = libc::syscall(libc::SYS_open, c_public.as_ptr(), libc::O_RDONLY, 0) as i32;
            if fd < 0 {
                return 1;
            }
            let n = read_fd_into(fd, &mut buf);
            libc::close(fd);
            if n != 16 || &buf[..16] != b"REMOTE_PUBLIC_OK" {
                return 2;
            }

            // 2. SYS_open read denied by remote Dogwood forbid
            let fd = libc::syscall(libc::SYS_open, c_protected.as_ptr(), libc::O_RDONLY, 0) as i32;
            if fd != -1 || child_errno() != libc::EACCES {
                return 3;
            }

            // 3. SYS_mkdir
            if libc::syscall(libc::SYS_mkdir, c_new_dir.as_ptr(), 0o755) != 0 {
                return 4;
            }

            // 4. SYS_symlink
            if libc::syscall(
                libc::SYS_symlink,
                c_link_target.as_ptr(),
                c_new_link.as_ptr(),
            ) != 0
            {
                return 5;
            }

            // 5. SYS_unlink
            if libc::syscall(libc::SYS_unlink, c_unlink.as_ptr()) != 0 {
                return 6;
            }

            // 6. SYS_rmdir
            if libc::syscall(libc::SYS_rmdir, c_rmdir.as_ptr()) != 0 {
                return 7;
            }

            // 7. SYS_truncate
            if libc::syscall(libc::SYS_truncate, c_trunc.as_ptr(), 5) != 0 {
                return 8;
            }

            // 8. SYS_rename non-overwrite
            if libc::syscall(libc::SYS_rename, c_mv_src1.as_ptr(), c_mv_dst1.as_ptr()) != 0 {
                return 9;
            }

            // 9. SYS_rename overwrite existing file
            if libc::syscall(libc::SYS_rename, c_mv_src2.as_ptr(), c_mv_dst2.as_ptr()) != 0 {
                return 10;
            }

            // 10. SYS_rename overwrite denied at Leg 5 (fs:write on destination)
            if libc::syscall(
                libc::SYS_rename,
                c_blocked_src.as_ptr(),
                c_blocked_dst.as_ptr(),
            ) != -1
                || child_errno() != libc::EACCES
            {
                return 11;
            }

            if !write_all_raw(ctrl, b"ALL_10_X86_REMOTE_CHECKS_OK") {
                return 12;
            }
            0
        });

        engine.shutdown_remote();
        let (decides, records, heartbeats) = server.stop_and_collect();

        // Layer 1 & 2: Child results, raw syscalls, and disk state.
        assert_eq!(run.child_report, b"ALL_10_X86_REMOTE_CHECKS_OK");
        assert_eq!(run.raw_syscalls.len(), 10);
        assert!(new_dir.is_dir());
        assert_eq!(
            std::fs::read_link(&new_link).expect("read symlink"),
            Path::new("public.txt")
        );
        assert!(!unlink_target.exists());
        assert!(!rmdir_target.exists());
        assert_eq!(std::fs::read(&trunc_target).expect("trunc"), b"abcde");
        assert!(!mv_src1.exists());
        assert_eq!(std::fs::read(&mv_dst1).expect("mv_dst1"), b"remote-move-1");
        assert!(!mv_src2.exists());
        assert_eq!(std::fs::read(&mv_dst2).expect("mv_dst2"), b"remote-move-2");
        assert_eq!(
            std::fs::read(&blocked_src).expect("blocked_src preserved"),
            b"keep-blocked-src"
        );
        assert_eq!(
            std::fs::read(&blocked_dst).expect("blocked_dst preserved"),
            b"keep-blocked-dst"
        );

        // Layer 3: Control-plane wire evidence (/v1/agents/heartbeat, /v1/decide, /v1/record).
        assert!(
            !heartbeats.is_empty(),
            "remote engine must send at least one heartbeat"
        );
        assert_eq!(heartbeats[0].agent_id, "x86-e2e-agent");
        assert_eq!(heartbeats[0].group_id, "x86-e2e-group");

        let event_path = |event_json: &serde_json::Value| -> String {
            let ev = event_from_json(event_json, 0).expect("valid wire event");
            match ev.field_path(&["input".into(), "path".into()]) {
                Some(dbox_proto::Value::String(s)) => s.clone(),
                other => panic!("expected string path, got {other:?}"),
            }
        };
        let event_result = |event_json: &serde_json::Value| -> Option<String> {
            let ev = event_from_json(event_json, 0).expect("valid wire event");
            match ev.field_path(&["output".into(), "result".into()]) {
                Some(dbox_proto::Value::Entity { id, .. }) => Some(id.clone()),
                _ => None,
            }
        };
        let event_action = |event_json: &serde_json::Value| -> String {
            event_from_json(event_json, 0)
                .expect("valid wire event")
                .action()
                .to_string()
        };

        // Remote forbid on ~/protected.txt was decided Deny and never recorded.
        assert!(decides.iter().any(|(req, kind)| {
            *kind == DecisionKind::Deny
                && event_action(&req.event) == "fs:read"
                && event_path(&req.event) == "~/protected.txt"
        }));
        assert!(
            !records
                .iter()
                .any(|req| event_path(&req.event) == "~/protected.txt"),
            "denied protected read must produce no /v1/record"
        );

        // Allowed ~/public.txt read recorded DescriptorIssued.
        assert!(records.iter().any(|req| {
            event_action(&req.event) == "fs:read"
                && event_path(&req.event) == "~/public.txt"
                && event_result(&req.event).as_deref() == Some("descriptor_issued")
        }));

        // mkdir, symlink, truncate recorded Completed fs:write; unlink & rmdir recorded Completed fs:delete with nlink_after_delete == 0.
        for path in ["~/remote_dir", "~/remote_link", "~/remote_trunc.txt"] {
            assert!(
                records.iter().any(|req| {
                    event_action(&req.event) == "fs:write"
                        && event_path(&req.event) == path
                        && event_result(&req.event).as_deref() == Some("completed")
                }),
                "missing completed fs:write record for {path}"
            );
        }
        for path in ["~/remote_unlink.txt", "~/remote_rmdir"] {
            let rec = records
                .iter()
                .find(|req| {
                    event_action(&req.event) == "fs:delete" && event_path(&req.event) == path
                })
                .unwrap_or_else(|| panic!("missing fs:delete record for {path}"));
            assert_eq!(event_result(&rec.event).as_deref(), Some("completed"));
            assert_eq!(
                rec.envelope.as_ref().and_then(|e| e.nlink_after_delete),
                Some(0)
            );
        }

        // P1-1 check #1: Non-overwrite rename (remote_src1.txt -> remote_dst1.txt).
        let mv1_src_decide = decides
            .iter()
            .find(|(req, _)| {
                event_action(&req.event) == "fs:move"
                    && event_path(&req.event) == "~/remote_src1.txt"
            })
            .expect("mv1 source move decide");
        let mv1_dst_decide = decides
            .iter()
            .find(|(req, _)| {
                event_action(&req.event) == "fs:move"
                    && event_path(&req.event) == "~/remote_dst1.txt"
            })
            .expect("mv1 destination move decide");
        let mv1_src_env = mv1_src_decide
            .0
            .envelope
            .as_ref()
            .expect("mv1 source envelope");
        let mv1_dst_env = mv1_dst_decide
            .0
            .envelope
            .as_ref()
            .expect("mv1 destination envelope");
        let mv1_id = mv1_src_env.move_id.as_deref().expect("mv1 move_id");
        assert!(!mv1_id.is_empty());
        assert_eq!(mv1_dst_env.move_id.as_deref(), Some(mv1_id));
        assert_eq!(mv1_src_env.move_src.as_deref(), Some("~/remote_src1.txt"));
        assert_eq!(mv1_src_env.move_dst.as_deref(), Some("~/remote_dst1.txt"));
        assert_eq!(mv1_dst_env.move_src.as_deref(), Some("~/remote_src1.txt"));
        assert_eq!(mv1_dst_env.move_dst.as_deref(), Some("~/remote_dst1.txt"));
        assert_eq!(
            mv1_dst_env.file_meta.map(|m| (m.dev, m.inode)),
            Some((src1_meta.dev(), src1_meta.ino()))
        );

        let mv1_records: Vec<_> = records
            .iter()
            .filter(|req| {
                event_action(&req.event) == "fs:move"
                    && matches!(
                        event_path(&req.event).as_str(),
                        "~/remote_src1.txt" | "~/remote_dst1.txt"
                    )
            })
            .collect();
        assert_eq!(
            mv1_records.len(),
            1,
            "one rename must emit exactly one fs:move /v1/record"
        );
        assert_eq!(event_path(&mv1_records[0].event), "~/remote_dst1.txt");
        assert_eq!(
            event_result(&mv1_records[0].event).as_deref(),
            Some("completed")
        );
        let mv1_rec_env = mv1_records[0].envelope.as_ref().expect("mv1 record env");
        assert_eq!(mv1_rec_env.move_id.as_deref(), Some(mv1_id));
        assert_eq!(
            mv1_rec_env.file_meta.map(|m| (m.dev, m.inode)),
            Some((src1_meta.dev(), src1_meta.ino()))
        );

        // P1-1 check #2: Overwrite rename (remote_src2.txt -> remote_dst2.txt).
        // Must correlate move_id/move_src/move_dst AND report migrated source (dev, inode) —
        // NEVER the deleted old destination's dead inode!
        let mv2_src_decide = decides
            .iter()
            .find(|(req, _)| {
                event_action(&req.event) == "fs:move"
                    && event_path(&req.event) == "~/remote_src2.txt"
            })
            .expect("mv2 source move decide");
        let mv2_dst_decide = decides
            .iter()
            .find(|(req, _)| {
                event_action(&req.event) == "fs:move"
                    && event_path(&req.event) == "~/remote_dst2.txt"
            })
            .expect("mv2 destination move decide");
        let mv2_src_env = mv2_src_decide
            .0
            .envelope
            .as_ref()
            .expect("mv2 source envelope");
        let mv2_dst_env = mv2_dst_decide
            .0
            .envelope
            .as_ref()
            .expect("mv2 destination envelope");
        let mv2_id = mv2_src_env.move_id.as_deref().expect("mv2 move_id");
        assert!(!mv2_id.is_empty());
        assert_ne!(mv2_id, mv1_id);
        assert_eq!(mv2_dst_env.move_id.as_deref(), Some(mv2_id));
        assert_eq!(mv2_src_env.move_src.as_deref(), Some("~/remote_src2.txt"));
        assert_eq!(mv2_src_env.move_dst.as_deref(), Some("~/remote_dst2.txt"));
        assert_eq!(mv2_dst_env.move_src.as_deref(), Some("~/remote_src2.txt"));
        assert_eq!(mv2_dst_env.move_dst.as_deref(), Some("~/remote_dst2.txt"));
        assert_eq!(
            mv2_dst_env.file_meta.map(|m| (m.dev, m.inode)),
            Some((src2_meta.dev(), src2_meta.ino()))
        );

        let mv2_del_rec = records
            .iter()
            .find(|req| {
                event_action(&req.event) == "fs:delete"
                    && event_path(&req.event) == "~/remote_dst2.txt"
            })
            .expect("mv2 overwrite fs:delete record");
        assert_eq!(
            mv2_del_rec
                .envelope
                .as_ref()
                .and_then(|e| e.file_meta)
                .map(|m| (m.dev, m.inode)),
            Some((old_dst2_meta.dev(), old_dst2_meta.ino()))
        );
        assert_eq!(
            mv2_del_rec
                .envelope
                .as_ref()
                .and_then(|e| e.nlink_after_delete),
            Some(0)
        );

        let mv2_move_records: Vec<_> = records
            .iter()
            .filter(|req| {
                event_action(&req.event) == "fs:move"
                    && matches!(
                        event_path(&req.event).as_str(),
                        "~/remote_src2.txt" | "~/remote_dst2.txt"
                    )
            })
            .collect();
        assert_eq!(
            mv2_move_records.len(),
            1,
            "overwrite rename must emit exactly one fs:move /v1/record"
        );
        let mv2_rec_env = mv2_move_records[0]
            .envelope
            .as_ref()
            .expect("mv2 move record env");
        assert_eq!(mv2_rec_env.move_id.as_deref(), Some(mv2_id));
        assert_eq!(mv2_rec_env.move_src.as_deref(), Some("~/remote_src2.txt"));
        assert_eq!(mv2_rec_env.move_dst.as_deref(), Some("~/remote_dst2.txt"));
        assert_eq!(
            mv2_rec_env.file_meta.map(|m| (m.dev, m.inode)),
            Some((src2_meta.dev(), src2_meta.ino())),
            "overwrite rename fs:move record must carry migrated source (dev, inode), not dead old dst inode"
        );

        let mv2_write_rec = records
            .iter()
            .find(|req| {
                event_action(&req.event) == "fs:write"
                    && event_path(&req.event) == "~/remote_dst2.txt"
            })
            .expect("mv2 overwrite fs:write record");
        assert_eq!(
            mv2_write_rec
                .envelope
                .as_ref()
                .and_then(|e| e.file_meta)
                .map(|m| (m.dev, m.inode)),
            Some((src2_meta.dev(), src2_meta.ino()))
        );

        // P1-1 check #3: Denied overwrite rename (Leg 5 fs:write denied) emitted 5 decides and 0 records.
        let blocked_decides: Vec<_> = decides
            .iter()
            .filter(|(req, _)| {
                matches!(
                    event_path(&req.event).as_str(),
                    "~/blocked_src.txt" | "~/blocked_overwrite_dst.txt"
                )
            })
            .collect();
        assert_eq!(blocked_decides.len(), 5, "{blocked_decides:?}");
        assert!(
            blocked_decides[..4]
                .iter()
                .all(|(_, k)| *k == DecisionKind::Allow)
        );
        assert_eq!(blocked_decides[4].1, DecisionKind::Deny);
        assert_eq!(event_action(&blocked_decides[4].0.event), "fs:write");
        assert!(
            !records.iter().any(|req| {
                matches!(
                    event_path(&req.event).as_str(),
                    "~/blocked_src.txt" | "~/blocked_overwrite_dst.txt"
                )
            }),
            "denied Leg 5 overwrite rename must emit no /v1/record events"
        );
    }

    /// Evidence of one durable-log scan: `(action, kind, path, operation)` per `fs:*` event.
    fn durable_fs_events(redb_path: &Path) -> Vec<(String, String, String, String)> {
        let log = DurableLog::open(redb_path).expect("reopen durable dogwood.redb");
        let mut events = Vec::new();
        log.scan_from(0, |_offset, bytes| {
            let record = DurableRecord::decode(bytes).expect("decode durable record");
            let json: serde_json::Value =
                serde_json::from_slice(&record.encode()).expect("JSON record");
            if let Some(event) = json.get("event")
                && event["action"]["id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("fs:"))
            {
                let input = &event["context"]["input"][1];
                events.push((
                    event["action"]["id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    event["kind"].as_str().unwrap_or_default().to_string(),
                    input["path"][1].as_str().unwrap_or_default().to_string(),
                    input["operation"][1][1]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                ));
            }
        })
        .expect("scan durable log");
        events
    }

    #[test]
    fn x86_64_read_write_mode_serves_files_and_creations_and_refuses_host_entry_changes() {
        let fixture = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(fixture.path()).expect("canonical home");
        let redb_path = home.join("dogwood.redb");
        let public = home.join("public.txt");
        let protected = home.join("protected.txt");
        let list_dir = home.join("list_dir");
        let write_target = home.join("write_target.txt");
        let create_target = home.join("create_target.txt");
        let new_dir = home.join("new_dir");
        let new_link = home.join("new_link");
        let trunc_target = home.join("trunc_target.txt");
        let unlink_target = home.join("unlink_target.txt");
        let rmdir_target = home.join("rmdir_target");
        let mv_src = home.join("mv_src.txt");
        let mv_dst = home.join("mv_dst.txt");
        let kept_dst = home.join("kept_dst.txt");
        std::fs::write(&public, b"RW_PUBLIC").expect("seed public");
        std::fs::write(&protected, b"RW_SECRET").expect("seed protected");
        std::fs::create_dir(&list_dir).expect("seed list_dir");
        std::fs::write(list_dir.join("entry.txt"), b"entry").expect("seed entry");
        std::fs::write(&write_target, b"before").expect("seed write_target");
        std::fs::write(&trunc_target, b"0123456789").expect("seed trunc_target");
        std::fs::write(&unlink_target, b"keep-me").expect("seed unlink_target");
        std::fs::create_dir(&rmdir_target).expect("seed rmdir_target");
        std::fs::write(&mv_src, b"move-source").expect("seed mv_src");
        std::fs::write(&kept_dst, b"kept-destination").expect("seed kept_dst");

        let engine = PolicyEngine::open(
            vec![Policy {
                origin: PathBuf::from("read-write-local.dw"),
                text: r#"
permit(principal, action, resource);

@id("deny_protected")
forbid(principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/protected.txt" };
"#
                .to_string(),
            }],
            &redb_path,
        )
        .expect("open local PolicyEngine");

        let c_public = c_path(&public);
        let c_protected = c_path(&protected);
        let c_list_dir = c_path(&list_dir);
        let c_write = c_path(&write_target);
        let c_create = c_path(&create_target);
        let c_new_dir = c_path(&new_dir);
        let c_new_link = c_path(&new_link);
        let c_link_target = CString::new("public.txt").expect("link target");
        let c_trunc = c_path(&trunc_target);
        let c_unlink = c_path(&unlink_target);
        let c_rmdir = c_path(&rmdir_target);
        let c_mv_src = c_path(&mv_src);
        let c_mv_dst = c_path(&mv_dst);
        let c_kept_dst = c_path(&kept_dst);

        let run = run_session(
            &home,
            &engine,
            SessionMode::ReadWrite,
            None,
            |ctrl| unsafe {
                let mut buf = [0u8; 64];
                let open = |path: &CString, flags: libc::c_int| {
                    libc::syscall(
                        libc::SYS_openat,
                        libc::AT_FDCWD,
                        path.as_ptr(),
                        flags,
                        0o644,
                    ) as i32
                };
                // 1. Native read of an allowed file.
                let fd = open(&c_public, libc::O_RDONLY);
                if fd < 0 || read_fd_into(fd, &mut buf) != 9 || &buf[..9] != b"RW_PUBLIC" {
                    return 1;
                }
                libc::close(fd);
                // 2. A policy-forbidden read still fails with EACCES.
                if open(&c_protected, libc::O_RDONLY) != -1 || child_errno() != libc::EACCES {
                    return 2;
                }
                // 3. Directory enumeration.
                let fd = open(&c_list_dir, libc::O_RDONLY | libc::O_DIRECTORY);
                if fd < 0 {
                    return 3;
                }
                let mut dents = [0u8; 512];
                let listed =
                    libc::syscall(libc::SYS_getdents64, fd, dents.as_mut_ptr(), dents.len());
                libc::close(fd);
                if listed <= 0 {
                    return 4;
                }
                // 4. Truncating write.
                let fd = open(&c_write, libc::O_WRONLY | libc::O_TRUNC);
                if fd < 0 || !write_all_raw(fd, b"RW_WRITTEN") {
                    return 5;
                }
                libc::close(fd);
                // 5. Exclusive creation.
                let fd = open(&c_create, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL);
                if fd < 0 || !write_all_raw(fd, b"RW_CREATED") {
                    return 6;
                }
                libc::close(fd);
                // 6. mkdir and symlink.
                if libc::syscall(libc::SYS_mkdirat, libc::AT_FDCWD, c_new_dir.as_ptr(), 0o755) != 0
                {
                    return 7;
                }
                if libc::syscall(
                    libc::SYS_symlinkat,
                    c_link_target.as_ptr(),
                    libc::AT_FDCWD,
                    c_new_link.as_ptr(),
                ) != 0
                {
                    return 8;
                }
                // 7. Path truncate.
                if libc::syscall(libc::SYS_truncate, c_trunc.as_ptr(), 4) != 0 {
                    return 9;
                }
                // 8. Read-write open needs both read and write checks.
                let fd = open(&c_public, libc::O_RDWR);
                if fd < 0 {
                    return 10;
                }
                libc::close(fd);
                // 9. Host-backed deletes and renames are refused without the entry guard.
                if libc::syscall(libc::SYS_unlinkat, libc::AT_FDCWD, c_unlink.as_ptr(), 0) != -1
                    || child_errno() != libc::EACCES
                {
                    return 11;
                }
                if libc::syscall(
                    libc::SYS_unlinkat,
                    libc::AT_FDCWD,
                    c_rmdir.as_ptr(),
                    libc::AT_REMOVEDIR,
                ) != -1
                    || child_errno() != libc::EACCES
                {
                    return 12;
                }
                if libc::syscall(
                    libc::SYS_renameat,
                    libc::AT_FDCWD,
                    c_mv_src.as_ptr(),
                    libc::AT_FDCWD,
                    c_mv_dst.as_ptr(),
                ) != -1
                    || child_errno() != libc::EACCES
                {
                    return 13;
                }
                if libc::syscall(
                    libc::SYS_renameat2,
                    libc::AT_FDCWD,
                    c_mv_src.as_ptr(),
                    libc::AT_FDCWD,
                    c_kept_dst.as_ptr(),
                    libc::RENAME_NOREPLACE,
                ) != -1
                    || child_errno() != libc::EACCES
                {
                    return 14;
                }
                if !write_all_raw(ctrl, b"READ_WRITE_CHECKS_OK") {
                    return 15;
                }
                0
            },
        );

        assert_eq!(run.child_report, b"READ_WRITE_CHECKS_OK");
        assert_eq!(run.raw_syscalls.len(), 13, "{:?}", run.raw_syscalls);
        assert_eq!(std::fs::read(&write_target).unwrap(), b"RW_WRITTEN");
        assert_eq!(std::fs::read(&create_target).unwrap(), b"RW_CREATED");
        assert!(new_dir.is_dir());
        assert_eq!(
            std::fs::read_link(&new_link).unwrap(),
            Path::new("public.txt")
        );
        assert_eq!(std::fs::read(&trunc_target).unwrap(), b"0123");
        assert_eq!(std::fs::read(&unlink_target).unwrap(), b"keep-me");
        assert!(rmdir_target.is_dir());
        assert_eq!(std::fs::read(&mv_src).unwrap(), b"move-source");
        assert!(!mv_dst.exists());
        assert_eq!(std::fs::read(&kept_dst).unwrap(), b"kept-destination");

        let refusals: Vec<_> = run
            .responses
            .iter()
            .flatten()
            .filter(|event| {
                event["refusal"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("only inside the private /tmp"))
            })
            .collect();
        assert_eq!(refusals.len(), 4, "{:?}", run.responses);
        for refusal in refusals {
            assert_eq!(refusal["broker_errno"], libc::EACCES);
            assert_eq!(refusal["decisions"], serde_json::json!([]));
        }

        drop(engine);
        let events = durable_fs_events(&redb_path);
        assert!(
            !events
                .iter()
                .any(|(action, _, _, _)| action == "fs:delete" || action == "fs:move"),
            "host entry changes are refused before any policy request: {events:?}"
        );
        let responses = |action: &str, path: &str, operation: &str| {
            events
                .iter()
                .filter(|(a, k, p, o)| {
                    a == action && k == "response" && p == path && o == operation
                })
                .count()
        };
        assert_eq!(responses("fs:read", "~/public.txt", "read_content"), 2);
        assert_eq!(responses("fs:read", "~/protected.txt", "read_content"), 0);
        assert_eq!(responses("fs:read", "~/list_dir", "enumerate"), 1);
        assert_eq!(
            responses("fs:write", "~/write_target.txt", "write_content"),
            1
        );
        assert_eq!(
            responses("fs:write", "~/create_target.txt", "write_content"),
            1
        );
        assert_eq!(responses("fs:write", "~/new_dir", "create_dir"), 1);
        assert_eq!(responses("fs:write", "~/new_link", "symlink"), 1);
        assert_eq!(
            responses("fs:write", "~/trunc_target.txt", "write_content"),
            1
        );
        assert_eq!(responses("fs:write", "~/public.txt", "write_content"), 1);
    }

    #[test]
    fn x86_64_rename_noreplace_moves_to_new_names_and_refuses_existing_ones() {
        let fixture = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(fixture.path()).expect("canonical home");
        let source = home.join("source.txt");
        let fresh = home.join("fresh.txt");
        let blocker_source = home.join("blocker_source.txt");
        let existing = home.join("existing.txt");
        let swapped = home.join("swapped.txt");
        std::fs::write(&source, b"noreplace-source").unwrap();
        std::fs::write(&blocker_source, b"blocker-source").unwrap();
        std::fs::write(&existing, b"existing-destination").unwrap();
        std::fs::write(&swapped, b"swap-target").unwrap();
        let engine = PolicyEngine::open(
            vec![Policy {
                origin: PathBuf::from("noreplace.dw"),
                text: "permit(principal, action, resource);".to_string(),
            }],
            &home.join("dogwood.redb"),
        )
        .expect("open local PolicyEngine");
        let c_source = c_path(&source);
        let c_fresh = c_path(&fresh);
        let c_blocker = c_path(&blocker_source);
        let c_existing = c_path(&existing);
        let c_swapped = c_path(&swapped);
        let rename2 = |from: &CString, to: &CString, flags: libc::c_uint| unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                flags,
            )
        };
        let run = run_session(&home, &engine, SessionMode::Guarded, None, |ctrl| unsafe {
            if rename2(&c_source, &c_fresh, libc::RENAME_NOREPLACE) != 0 {
                return 1;
            }
            if rename2(&c_blocker, &c_existing, libc::RENAME_NOREPLACE) != -1
                || child_errno() != libc::EEXIST
            {
                return 2;
            }
            if rename2(&c_blocker, &c_swapped, libc::RENAME_EXCHANGE) != -1
                || child_errno() != libc::EACCES
            {
                return 3;
            }
            if !write_all_raw(ctrl, b"NOREPLACE_OK") {
                return 4;
            }
            0
        });
        assert_eq!(run.child_report, b"NOREPLACE_OK");
        assert!(!source.exists());
        assert_eq!(std::fs::read(&fresh).unwrap(), b"noreplace-source");
        assert_eq!(std::fs::read(&blocker_source).unwrap(), b"blocker-source");
        assert_eq!(std::fs::read(&existing).unwrap(), b"existing-destination");
        assert_eq!(std::fs::read(&swapped).unwrap(), b"swap-target");
        let responses: Vec<_> = run.responses.iter().flatten().collect();
        assert_eq!(responses.len(), 3, "{responses:?}");
        assert_eq!(responses[0]["outcome"], "completed", "{}", responses[0]);
        assert_eq!(
            responses[1]["broker_errno"],
            libc::EEXIST,
            "{}",
            responses[1]
        );
        assert_eq!(responses[1]["decisions"], serde_json::json!([]));
        assert_eq!(
            responses[2]["refusal"], "unsupported entry flags or mode",
            "{}",
            responses[2]
        );
    }

    #[test]
    fn x86_64_remote_ro_runtime_cache_skips_repeat_decisions_and_resets_on_generation_change() {
        let fixture = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(fixture.path()).expect("canonical home");
        let runtime = home.join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        let library = runtime.join("libruntime.so");
        let secret = home.join(".env");
        let bump = home.join("bump.txt");
        std::fs::write(&library, b"RUNTIME_LIB").unwrap();
        std::fs::write(&secret, b"SECRET=1").unwrap();
        std::fs::write(&bump, b"bump").unwrap();
        let server = RealDogwoodGrimselServer::start_with(
            "permit(principal, action, resource);",
            &["~/runtime/"],
            Some("~/bump.txt"),
        );
        let mut cfg = RemoteGrimselConfig::new(server.url(), "cache-agent", "cache-group");
        cfg.heartbeat_interval = Duration::from_secs(60);
        cfg.timeout = Duration::from_secs(5);
        cfg.strict_record = true;
        let engine = PolicyEngine::open_remote(cfg).expect("open remote PolicyEngine");
        let cache = broker::RoRuntimeCache::default();
        let c_library = c_path(&library);
        let c_secret = c_path(&secret);
        let c_bump = c_path(&bump);
        let run = run_session(
            &home,
            &engine,
            SessionMode::ReadWrite,
            Some(&cache),
            |ctrl| unsafe {
                let mut buf = [0u8; 32];
                let read = |path: &CString, buf: &mut [u8]| {
                    let fd = libc::syscall(
                        libc::SYS_openat,
                        libc::AT_FDCWD,
                        path.as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC,
                        0,
                    ) as i32;
                    if fd < 0 {
                        return -1;
                    }
                    let n = read_fd_into(fd, buf);
                    libc::close(fd);
                    n
                };
                for _ in 0..5 {
                    if read(&c_library, &mut buf) != 11 || &buf[..11] != b"RUNTIME_LIB" {
                        return 1;
                    }
                }
                for _ in 0..3 {
                    if read(&c_secret, &mut buf) != 8 {
                        return 2;
                    }
                }
                if read(&c_bump, &mut buf) != 4 {
                    return 3;
                }
                for _ in 0..3 {
                    if read(&c_library, &mut buf) != 11 {
                        return 4;
                    }
                }
                if !write_all_raw(ctrl, b"CACHE_OK") {
                    return 5;
                }
                0
            },
        );
        let (decides, records, _) = server.stop_and_collect();
        assert_eq!(run.child_report, b"CACHE_OK");
        let event_path = |event_json: &serde_json::Value| -> String {
            let ev = event_from_json(event_json, 0).expect("valid wire event");
            match ev.field_path(&["input".into(), "path".into()]) {
                Some(dbox_proto::Value::String(s)) => s.clone(),
                other => panic!("expected string path, got {other:?}"),
            }
        };
        let decided = |path: &str| {
            decides
                .iter()
                .filter(|(req, _)| event_path(&req.event) == path)
                .count()
        };
        let recorded = |path: &str| {
            records
                .iter()
                .filter(|req| event_path(&req.event) == path)
                .count()
        };
        // Eight library opens: one decision per policy generation, the rest reuse it.
        assert_eq!(decided("~/runtime/libruntime.so"), 2, "{decides:?}");
        assert_eq!(recorded("~/runtime/libruntime.so"), 2);
        // The server never marks the secret cacheable, so every open is decided and recorded.
        assert_eq!(decided("~/.env"), 3);
        assert_eq!(recorded("~/.env"), 3);
        assert_eq!(decided("~/bump.txt"), 1);
        let hits = run
            .responses
            .iter()
            .flatten()
            .filter(|event| event["cached"] == true)
            .count();
        assert_eq!(hits, 6, "{:?}", run.responses);
        assert_eq!(cache.len(), 1, "the new generation replaced the old entry");
        assert_eq!(engine.remote_policy_generation(), Some(2));
    }

    /// A loopback PDP that allows every request after `delay`, serving connections concurrently.
    struct ConcurrentAllowServer {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        max_in_flight: Arc<std::sync::atomic::AtomicUsize>,
        decides: Arc<std::sync::atomic::AtomicUsize>,
        handle: Option<JoinHandle<()>>,
    }

    impl ConcurrentAllowServer {
        fn start(delay: Duration) -> Self {
            use std::sync::atomic::AtomicUsize;
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback PDP");
            listener.set_nonblocking(true).expect("nonblocking PDP");
            let addr = listener.local_addr().expect("PDP addr");
            let stop = Arc::new(AtomicBool::new(false));
            let in_flight = Arc::new(AtomicUsize::new(0));
            let max_in_flight = Arc::new(AtomicUsize::new(0));
            let decides = Arc::new(AtomicUsize::new(0));
            let clock = Arc::new(AtomicI64::new(1_000_000_000));
            let (stop_bg, max_bg, decides_bg) = (
                Arc::clone(&stop),
                Arc::clone(&max_in_flight),
                Arc::clone(&decides),
            );
            let handle = std::thread::spawn(move || {
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let (in_flight, max_in_flight, decides, clock) = (
                                Arc::clone(&in_flight),
                                Arc::clone(&max_bg),
                                Arc::clone(&decides_bg),
                                Arc::clone(&clock),
                            );
                            std::thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let (line, body) = read_http_request(&mut stream);
                                let ts_ns = clock.fetch_add(1_000_000, Ordering::SeqCst);
                                let reply = if line.starts_with("POST /v1/decide") {
                                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                                    max_in_flight.fetch_max(now, Ordering::SeqCst);
                                    decides.fetch_add(1, Ordering::SeqCst);
                                    std::thread::sleep(delay);
                                    in_flight.fetch_sub(1, Ordering::SeqCst);
                                    let req: DecideRequest =
                                        serde_json::from_str(&body).expect("DecideRequest");
                                    let event =
                                        event_from_json(&req.event, ts_ns).expect("wire event");
                                    serde_json::to_string(&DecideResponse {
                                        decision: DecisionKind::Allow,
                                        ts_ns,
                                        request_id: extract_request_id(&event).unwrap_or_default(),
                                        generation: 1,
                                        policy_hash: "concurrent".to_string(),
                                        model_hash: String::new(),
                                        determining_policies: vec![PolicyRuleInfo {
                                            id: "allow-all".to_string(),
                                            revision: "1".to_string(),
                                        }],
                                        errors: Vec::new(),
                                        taint_version: None,
                                        delegation_task_id: None,
                                        ro_runtime_cacheable: false,
                                    })
                                    .expect("serialize decide")
                                } else if line.starts_with("POST /v1/record") {
                                    serde_json::to_string(&RecordResponse {
                                        recorded: true,
                                        ts_ns,
                                        offset: 0,
                                    })
                                    .expect("serialize record")
                                } else {
                                    serde_json::to_string(&HeartbeatResponse {
                                        ok: true,
                                        server_ts_ns: ts_ns,
                                        current_generation: 1,
                                        ..Default::default()
                                    })
                                    .expect("serialize heartbeat")
                                };
                                let _ = stream.write_all(
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                                        reply.len()
                                    )
                                    .as_bytes(),
                                );
                            });
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                max_in_flight,
                decides,
                handle: Some(handle),
            }
        }

        fn engine(&self, timeout: Duration) -> PolicyEngine {
            let mut cfg =
                RemoteGrimselConfig::new(format!("http://{}", self.addr), "rw-agent", "rw-group");
            cfg.heartbeat_interval = Duration::from_secs(60);
            cfg.timeout = timeout;
            PolicyEngine::open_remote(cfg).expect("open remote PolicyEngine")
        }
    }

    impl Drop for ConcurrentAllowServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn x86_64_slow_remote_decision_is_refused_within_the_budget_without_failing_the_box() {
        let fixture = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(fixture.path()).expect("canonical home");
        let file = home.join("slow.txt");
        std::fs::write(&file, b"slow").unwrap();
        let server = ConcurrentAllowServer::start(Duration::from_millis(2500));
        // The configured timeout alone would let one decision run past the request deadline.
        let engine = server.engine(Duration::from_secs(5));
        let c_file = c_path(&file);
        let started = Instant::now();
        let run = run_session(
            &home,
            &engine,
            SessionMode::ReadWrite,
            None,
            |ctrl| unsafe {
                let fd = libc::syscall(
                    libc::SYS_openat,
                    libc::AT_FDCWD,
                    c_file.as_ptr(),
                    libc::O_RDONLY,
                    0,
                );
                if fd != -1 || child_errno() != libc::EACCES {
                    return 1;
                }
                if !write_all_raw(ctrl, b"SLOW_REFUSED") {
                    return 2;
                }
                0
            },
        );
        let elapsed = started.elapsed();
        assert_eq!(run.child_report, b"SLOW_REFUSED");
        assert!(
            elapsed < REQUEST_DEADLINE,
            "the leg limit must end the call before the watchdog: {elapsed:?}"
        );
        let response = run.responses[0].as_ref().expect("a refusal response");
        assert_eq!(response["outcome"], "denied", "{response}");
        assert_eq!(response["broker_errno"], libc::EACCES);
        assert_eq!(server.decides.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn x86_64_read_write_monitor_serves_concurrent_requests_on_its_worker_pool() {
        let fixture = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(fixture.path()).expect("canonical home");
        let targets: Vec<PathBuf> = (0..4).map(|i| home.join(format!("file{i}.txt"))).collect();
        for target in &targets {
            std::fs::write(target, b"concurrent").unwrap();
        }
        let delay = Duration::from_millis(300);
        let server = ConcurrentAllowServer::start(delay);
        let engine = Arc::new(server.engine(Duration::from_secs(5)));
        let (fatal, mut fatal_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut monitor = FileMonitor::start(
            Arc::clone(&engine),
            DecisionRecorder::discarding(),
            "rw-concurrency",
            &home,
            fatal,
            Some(NativeMode::ReadWrite),
        )
        .expect("start read-write monitor");

        let filter =
            NativeFilesystemNotificationFilter::compile().expect("compile production filter");
        let paths: Vec<CString> = targets.iter().map(|path| c_path(path)).collect();
        let (child_ctrl, parent_ctrl) = UnixStream::pair().expect("control pair");
        parent_ctrl
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let child_ctrl_fd = child_ctrl.as_raw_fd();
        // SAFETY: the child and its children issue only raw syscalls and exit with `_exit`.
        let pid = notify::checked(unsafe { libc::fork() }).expect("fork filtered child");
        if pid == 0 {
            unsafe {
                libc::alarm(25);
                close_other_fds(child_ctrl_fd);
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(101);
                }
                let listener = match filter.install_listener() {
                    Ok(fd) => fd,
                    Err(_) => libc::_exit(102),
                };
                if notify::transfer(&child_ctrl, &[listener.as_raw_fd()]).is_err() {
                    libc::_exit(103);
                }
                drop(listener);
                // Wait until the monitor is registered before issuing filtered calls.
                let mut go = 0_u8;
                if libc::read(child_ctrl.as_raw_fd(), (&mut go as *mut u8).cast(), 1) != 1 {
                    libc::_exit(104);
                }
                let mut children = [0; 4];
                for (index, path) in paths.iter().enumerate() {
                    let child = libc::fork();
                    if child == 0 {
                        for _ in 0..2 {
                            let fd = libc::syscall(
                                libc::SYS_openat,
                                libc::AT_FDCWD,
                                path.as_ptr(),
                                libc::O_RDONLY,
                                0,
                            );
                            if fd < 0 {
                                libc::_exit(10);
                            }
                            libc::close(fd as i32);
                        }
                        libc::_exit(0);
                    }
                    children[index] = child;
                }
                for child in children {
                    let mut status = 0;
                    if libc::waitpid(child, &mut status, 0) != child
                        || !libc::WIFEXITED(status)
                        || libc::WEXITSTATUS(status) != 0
                    {
                        libc::_exit(105);
                    }
                }
                libc::_exit(0);
            }
        }
        let mut child = ChildGuard(Some(pid));
        drop(child_ctrl);
        let listener = notify::receive_handles(&parent_ctrl, 1)
            .expect("receive listener")
            .pop()
            .expect("one listener");
        let (fwd_tx, fwd_rx) = UnixStream::pair().expect("forwarding pair");
        let forward_listener = listener.try_clone().expect("clone listener");
        let forwarder = std::thread::spawn(move || {
            while forward_next_native_notification(&fwd_tx, forward_listener.as_raw_fd())
                .expect("forward notification")
            {}
        });
        let (mut control, control_box) = UnixStream::pair().expect("registration pair");
        let registration = monitor.registration();
        let registered = std::thread::spawn(move || registration.register(control_box));
        control.write_all(b"BOXFS\0\x02\0").expect("handoff header");
        let root = open_root();
        notify::transfer(
            &control,
            &[listener.as_raw_fd(), root.as_raw_fd(), fwd_rx.as_raw_fd()],
        )
        .expect("transfer handles");
        control.write_all(&[1]).expect("closed marker");
        let mut ack = [0_u8; 1];
        control.read_exact(&mut ack).expect("registration ack");
        assert_eq!(ack, [1]);
        registered
            .join()
            .expect("registration thread")
            .expect("read-write registration");
        drop((listener, root, fwd_rx));

        let started = Instant::now();
        (&parent_ctrl).write_all(&[1]).expect("start the workload");
        let status = child.reap();
        let elapsed = started.elapsed();
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "filtered workload failed: {status}"
        );
        forwarder
            .join()
            .expect("forwarder exits after the workload");
        monitor.stop().expect("monitor stops cleanly");
        assert!(fatal_rx.try_recv().is_err(), "no fatal native failure");
        assert_eq!(server.decides.load(Ordering::SeqCst), 8);
        let max = server.max_in_flight.load(Ordering::SeqCst);
        assert!(
            max >= 2,
            "requests must overlap on the worker pool: max {max}"
        );
        assert!(
            elapsed < delay * 6,
            "eight {delay:?} decisions on four workers must not run serially: {elapsed:?}"
        );
    }
}
