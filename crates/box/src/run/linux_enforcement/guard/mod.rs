//! File identity approvals bound to the worker's kernel task.
mod btf;
mod executor;
mod program;

use std::cell::Cell;
use std::ffi::CStr;
use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

unsafe extern "C" {
    fn box_guard_capabilities(effective: *mut u64) -> i32;
    fn box_guard_drop_capabilities() -> i32;
    fn box_guard_map() -> i32;
    fn box_guard_update(map: i32, task: i32, value: *const u64) -> i32;
    fn box_guard_delete(map: i32, task: i32) -> i32;
    fn box_guard_load(
        code: *const program::Instruction,
        count: u32,
        hook: u32,
        log: *mut u8,
        size: u32,
    ) -> i32;
    fn box_guard_attach(program: i32) -> i32;
}

fn checked(result: i32) -> io::Result<i32> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn descriptor(result: i32) -> io::Result<OwnedFd> {
    // SAFETY: `checked` validates `result >= 0` as a fresh kernel descriptor owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(checked(result)?) })
}

const SECURITY_LSM_PATH: &str = "/sys/kernel/security/lsm";

fn check_bpf_lsm_list(contents: &str) -> io::Result<()> {
    if contents.split(',').any(|entry| entry.trim() == "bpf") {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "BPF LSM is not active in {SECURITY_LSM_PATH} (active: {}; boot kernel with bpf in lsm=)",
            contents.trim()
        )))
    }
}

fn check_bpf_lsm_active() -> io::Result<()> {
    let contents = std::fs::read_to_string(SECURITY_LSM_PATH).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot read {SECURITY_LSM_PATH} to verify BPF LSM: {error}"),
        )
    })?;
    check_bpf_lsm_list(&contents)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackendMode {
    /// Linux 6.9+ direct per-worker `PIDFD_THREAD` backend.
    Direct,
    /// Linux 6.1-6.8 single-threaded executor subprocess backed by process-level `pidfd_open(pid, 0)`.
    Subprocess,
}

fn probe_pidfd_backend() -> io::Result<BackendMode> {
    // SAFETY: `gettid` and `pidfd_open` take only scalar arguments and return a tid / new fd or -1.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    match descriptor(unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) as i32 }) {
        Ok(fd) => {
            drop(fd);
            Ok(BackendMode::Direct)
        }
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
            // Linux 6.1-6.8 lacks `PIDFD_THREAD` (`O_EXCL`). Verify process-level `pidfd_open(pid, 0)`.
            // SAFETY: `getpid` and `pidfd_open` take scalar arguments only.
            let pid = unsafe { libc::getpid() };
            let fd = descriptor(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 })
                .map_err(|pid_error| {
                    io::Error::new(
                        pid_error.kind(),
                        format!(
                            "kernel lacks PIDFD_THREAD ({error}) and process-level pidfd_open(getpid(), 0) failed: {pid_error}"
                        ),
                    )
                })?;
            drop(fd);
            Ok(BackendMode::Subprocess)
        }
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("pidfd_open(PIDFD_THREAD) probe failed: {error}"),
        )),
    }
}

fn map_task_storage_init_error(
    error: io::Error,
    verify_unprivileged_map_update: bool,
) -> io::Error {
    if verify_unprivileged_map_update && error.raw_os_error() == Some(libc::EPERM) {
        io::Error::new(
            error.kind(),
            format!(
                "kernel rejected task_storage map update after dropping CAP_BPF/CAP_PERFMON \
                 (Linux 6.1+ required; kernels 5.15-5.18 with unprivileged_bpf_disabled block \
                 post-drop BPF_MAP_UPDATE_ELEM): {error}"
            ),
        )
    } else {
        io::Error::new(
            error.kind(),
            format!("entry guard subprocess task_storage registration failed: {error}"),
        )
    }
}

struct LoadedBpf {
    map: OwnedFd,
    links: Vec<OwnedFd>,
    mode: BackendMode,
}

struct SubprocessGuard {
    executor: Mutex<executor::ExecutorProcess>,
    task: OwnedFd,
    failed: AtomicBool,
}

enum Backend {
    Direct,
    Subprocess(SubprocessGuard),
}

pub(crate) struct Guard {
    backend: Backend,
    _links: Vec<OwnedFd>,
    map: OwnedFd,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Backend::Subprocess(subprocess) = &self.backend {
            // Stop and reap the child while its task_storage entry still denies all operations.
            if let Ok(mut executor) = subprocess.executor.lock() {
                executor.shutdown();
            }
            // SAFETY: Both `map` and `task` descriptors remain valid during `Guard::drop`.
            unsafe {
                box_guard_delete(self.map.as_raw_fd(), subprocess.task.as_raw_fd());
            }
        }
    }
}

enum WorkerBinding {
    Direct {
        guard: Arc<Guard>,
        task: OwnedFd,
    },
    Subprocess {
        guard: Arc<Guard>,
    },
    #[cfg(test)]
    Unguarded,
}

pub(super) struct Worker {
    failed: Cell<bool>,
    binding: WorkerBinding,
    _thread: PhantomData<Rc<()>>,
}

impl Guard {
    #[cfg(test)]
    pub(super) fn placeholder_for_test() -> Arc<Self> {
        let fd = descriptor(unsafe {
            libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC)
        })
        .expect("open /dev/null placeholder");
        Arc::new(Self {
            backend: Backend::Direct,
            _links: Vec::new(),
            map: fd,
        })
    }

    pub(crate) fn prepare(enabled: bool) -> io::Result<Option<Arc<Self>>> {
        let mut effective = 0_u64;
        // SAFETY: `effective` is initialized and writable for `box_guard_capabilities`.
        checked(unsafe { box_guard_capabilities(&mut effective) })?;
        let required = (1_u64 << 39) | (1_u64 << 38);
        let loaded = if !enabled || effective & required == 0 {
            Ok(None)
        } else if effective & required != required {
            Err(io::Error::other(
                "native entry guard requires CAP_BPF and CAP_PERFMON together",
            ))
        } else {
            Self::load_bpf().map(Some)
        };
        // Always drop CAP_BPF / CAP_PERFMON before returning or activating the subprocess backend.
        // SAFETY: `box_guard_drop_capabilities` takes no pointers and lowers loader capabilities.
        checked(unsafe { box_guard_drop_capabilities() })?;
        match loaded {
            Ok(Some(loaded)) => Self::activate_loaded(loaded, true).map(Some),
            Ok(None) => Ok(None),
            Err(error) => Err(error),
        }
    }

    #[allow(dead_code)]
    pub(super) fn load() -> io::Result<Arc<Self>> {
        let loaded = Self::load_bpf()?;
        Self::activate_loaded(loaded, false)
    }

    fn load_bpf() -> io::Result<LoadedBpf> {
        check_bpf_lsm_active()?;
        let mode = probe_pidfd_backend()?;
        let btf = btf::Btf::read()?;
        // SAFETY: `box_guard_map` creates a fresh task-storage map FD or returns -1.
        let map = descriptor(unsafe { box_guard_map() })?;
        let mut links = Vec::new();
        for (name, operation, arguments) in [
            ("bpf_lsm_inode_unlink", 1, 2),
            ("bpf_lsm_inode_rename", 2, 4),
            ("bpf_lsm_inode_rmdir", 3, 2),
        ] {
            let code = program::build(&btf, map.as_raw_fd(), operation)?;
            let mut log = vec![0_u8; 1024 * 1024];
            // SAFETY: `code` and `log` buffers remain live with matching lengths across the call.
            let loaded = unsafe {
                box_guard_load(
                    code.as_ptr(),
                    code.len() as u32,
                    btf.hook(name, arguments)?,
                    log.as_mut_ptr(),
                    log.len() as u32,
                )
            };
            let program = descriptor(loaded).map_err(|error| {
                let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
                io::Error::new(
                    error.kind(),
                    format!(
                        "entry guard {name}: {error}; {}",
                        String::from_utf8_lossy(&log[..end])
                    ),
                )
            })?;
            // SAFETY: `program` is a valid BPF program FD returned above.
            links.push(descriptor(unsafe {
                box_guard_attach(program.as_raw_fd())
            })?);
        }
        Ok(LoadedBpf { map, links, mode })
    }

    fn activate_loaded(
        loaded: LoadedBpf,
        verify_unprivileged_map_update: bool,
    ) -> io::Result<Arc<Self>> {
        match loaded.mode {
            BackendMode::Direct => Ok(Arc::new(Self {
                backend: Backend::Direct,
                _links: loaded.links,
                map: loaded.map,
            })),
            BackendMode::Subprocess => {
                let mut sensitive_fds: Vec<RawFd> = Vec::with_capacity(1 + loaded.links.len());
                sensitive_fds.push(loaded.map.as_raw_fd());
                sensitive_fds.extend(loaded.links.iter().map(AsRawFd::as_raw_fd));

                let executor = executor::ExecutorProcess::spawn(&sensitive_fds)?;
                let child_pid = executor.pid()?;
                // SAFETY: `pidfd_open` takes scalar pid/flags and returns a fresh pidfd or -1.
                let task = descriptor(unsafe {
                    libc::syscall(libc::SYS_pidfd_open, child_pid, 0) as i32
                })
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!(
                            "pidfd_open(child_pid={child_pid}, 0) failed for guard executor: {error}"
                        ),
                    )
                })?;

                // Bind the child process's task_storage entry to all-zero (deny-by-default).
                // When invoked from `Guard::prepare`, capabilities have already been dropped,
                // verifying that post-drop `BPF_MAP_UPDATE_ELEM` is permitted by this kernel.
                // SAFETY: `loaded.map`, `task`, and the zeroed 80-byte token are live.
                checked(unsafe {
                    box_guard_update(
                        loaded.map.as_raw_fd(),
                        task.as_raw_fd(),
                        [0_u64; 10].as_ptr(),
                    )
                })
                .map_err(|error| {
                    map_task_storage_init_error(error, verify_unprivileged_map_update)
                })?;

                Ok(Arc::new(Self {
                    backend: Backend::Subprocess(SubprocessGuard {
                        executor: Mutex::new(executor),
                        task,
                        failed: AtomicBool::new(false),
                    }),
                    _links: loaded.links,
                    map: loaded.map,
                }))
            }
        }
    }

    pub(super) fn register(self: &Arc<Self>) -> io::Result<Worker> {
        match &self.backend {
            Backend::Direct => {
                // SAFETY: `gettid` and `pidfd_open` take scalar arguments only.
                let tid = unsafe { libc::syscall(libc::SYS_gettid) };
                let task = descriptor(unsafe {
                    libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) as i32
                })
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!(
                            "pidfd_open(PIDFD_THREAD) failed during worker registration: {error}"
                        ),
                    )
                })?;
                // SAFETY: `self.map`, `task`, and the zeroed 80-byte token remain live.
                checked(unsafe {
                    box_guard_update(self.map.as_raw_fd(), task.as_raw_fd(), [0_u64; 10].as_ptr())
                })
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("entry guard worker registration failed: {error}"),
                    )
                })?;
                Ok(Worker {
                    failed: Cell::new(false),
                    binding: WorkerBinding::Direct {
                        guard: Arc::clone(self),
                        task,
                    },
                    _thread: PhantomData,
                })
            }
            Backend::Subprocess(subprocess) => {
                if subprocess.failed.load(Ordering::Acquire) {
                    return Err(io::Error::other(
                        "native entry guard could not clear its approval",
                    ));
                }
                let mut executor = subprocess
                    .executor
                    .lock()
                    .map_err(|_| io::Error::other("native entry guard executor lock poisoned"))?;
                executor.ensure_alive()?;
                drop(executor);
                Ok(Worker {
                    failed: Cell::new(false),
                    binding: WorkerBinding::Subprocess {
                        guard: Arc::clone(self),
                    },
                    _thread: PhantomData,
                })
            }
        }
    }
}

fn identity(file: &OwnedFd) -> io::Result<[u64; 2]> {
    // SAFETY: Zero is a valid initial representation of `libc::stat`.
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `file` is owned and `stat` is writable.
    checked(unsafe { libc::fstat(file.as_raw_fd(), &mut stat) })?;
    let device = (libc::major(stat.st_dev) as u64) << 20 | libc::minor(stat.st_dev) as u64;
    Ok([stat.st_ino, device])
}

fn build_token(
    source_parent: &OwnedFd,
    source: &OwnedFd,
    destination: Option<(&OwnedFd, Option<&OwnedFd>)>,
) -> io::Result<[u64; 10]> {
    let mut token = [0_u64; 10];
    token[0] = 1;
    // SAFETY: Zero is a valid initial representation of `libc::stat`.
    let mut metadata = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `source` is owned and `metadata` is writable.
    checked(unsafe { libc::fstat(source.as_raw_fd(), &mut metadata) })?;
    token[1] = if destination.is_some() {
        2
    } else if metadata.st_mode & libc::S_IFMT == libc::S_IFDIR {
        3
    } else {
        1
    };
    token[2..4].copy_from_slice(&identity(source_parent)?);
    token[4..6].copy_from_slice(&identity(source)?);
    if let Some((parent, object)) = destination {
        token[6..8].copy_from_slice(&identity(parent)?);
        if let Some(object) = object {
            token[8..10].copy_from_slice(&identity(object)?);
        }
    }
    Ok(token)
}

impl Worker {
    #[cfg(test)]
    pub(super) fn unguarded_for_test() -> Self {
        Self {
            failed: Cell::new(false),
            binding: WorkerBinding::Unguarded,
            _thread: PhantomData,
        }
    }

    pub(super) fn check(&self) -> io::Result<()> {
        let subprocess_failed = match &self.binding {
            WorkerBinding::Subprocess { guard } => match &guard.backend {
                Backend::Subprocess(subprocess) => subprocess.failed.load(Ordering::Acquire),
                Backend::Direct => false,
            },
            WorkerBinding::Direct { .. } => false,
            #[cfg(test)]
            WorkerBinding::Unguarded => false,
        };
        if self.failed.get() || subprocess_failed {
            Err(io::Error::other(
                "native entry guard could not clear its approval",
            ))
        } else {
            Ok(())
        }
    }

    pub(super) fn effect<T>(
        &self,
        source_parent: &OwnedFd,
        source: &OwnedFd,
        destination: Option<(&OwnedFd, Option<&OwnedFd>)>,
        effect: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.check()?;
        let (guard, task) = match &self.binding {
            WorkerBinding::Direct { guard, task } => (guard, task),
            WorkerBinding::Subprocess { .. } => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "closure-based guard::Worker::effect is unsupported on the Linux 6.1-6.8 \
                     subprocess backend; use Worker::unlinkat or Worker::renameat2",
                ));
            }
            #[cfg(test)]
            WorkerBinding::Unguarded => return effect(),
        };
        let token = build_token(source_parent, source, destination)?;
        // SAFETY: `guard.map`, `task`, and `token` remain live across `box_guard_update`.
        checked(unsafe {
            box_guard_update(guard.map.as_raw_fd(), task.as_raw_fd(), token.as_ptr())
        })?;
        let result = effect();
        let cleared = super::fault::at("guard-reset").and_then(|()| {
            // SAFETY: `guard.map`, `task`, and the zeroed token remain live.
            checked(unsafe {
                box_guard_update(
                    guard.map.as_raw_fd(),
                    task.as_raw_fd(),
                    [0_u64; 10].as_ptr(),
                )
            })
            .map(|_| ())
        });
        if cleared.is_err() {
            self.failed.set(true);
        }
        result
    }

    /// Execute a guarded `unlinkat(2)` on the direct thread (Linux 6.9+) or via the
    /// single-threaded executor subprocess (Linux 6.1-6.8).
    #[allow(dead_code)]
    pub(crate) fn unlinkat(
        &self,
        parent: &OwnedFd,
        object: &OwnedFd,
        leaf: &CStr,
        flags: i32,
    ) -> io::Result<i32> {
        self.check()?;
        match &self.binding {
            WorkerBinding::Direct { .. } => self.effect(parent, object, None, || {
                // SAFETY: `parent` and `leaf` remain live for the synchronous `unlinkat` call.
                checked(unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), flags) })
            }),
            WorkerBinding::Subprocess { guard } => {
                let Backend::Subprocess(subprocess) = &guard.backend else {
                    return Err(io::Error::other(
                        "guard worker subprocess binding mismatched guard backend",
                    ));
                };
                let token = build_token(parent, object, None)?;
                self.run_subprocess(guard, subprocess, token, |executor| {
                    executor.unlinkat(parent, leaf, flags)
                })
            }
            #[cfg(test)]
            WorkerBinding::Unguarded => {
                // SAFETY: `parent` and `leaf` remain live for the synchronous `unlinkat` call.
                checked(unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), flags) })
            }
        }
    }

    /// Execute a guarded `renameat2(2)` on the direct thread (Linux 6.9+) or via the
    /// single-threaded executor subprocess (Linux 6.1-6.8).
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) fn renameat2(
        &self,
        source_parent: &OwnedFd,
        source_object: &OwnedFd,
        source_leaf: &CStr,
        destination_parent: &OwnedFd,
        destination_object: Option<&OwnedFd>,
        destination_leaf: &CStr,
        flags: i32,
    ) -> io::Result<i32> {
        self.check()?;
        match &self.binding {
            WorkerBinding::Direct { .. } => self.effect(
                source_parent,
                source_object,
                Some((destination_parent, destination_object)),
                || {
                    // SAFETY: All parent FDs and CStrings remain live for the synchronous syscall.
                    checked(unsafe {
                        libc::syscall(
                            libc::SYS_renameat2,
                            source_parent.as_raw_fd(),
                            source_leaf.as_ptr(),
                            destination_parent.as_raw_fd(),
                            destination_leaf.as_ptr(),
                            flags as libc::c_uint,
                        ) as i32
                    })
                },
            ),
            WorkerBinding::Subprocess { guard } => {
                let Backend::Subprocess(subprocess) = &guard.backend else {
                    return Err(io::Error::other(
                        "guard worker subprocess binding mismatched guard backend",
                    ));
                };
                let token = build_token(
                    source_parent,
                    source_object,
                    Some((destination_parent, destination_object)),
                )?;
                self.run_subprocess(guard, subprocess, token, |executor| {
                    executor.renameat2(
                        source_parent,
                        source_leaf,
                        destination_parent,
                        destination_leaf,
                        flags,
                    )
                })
            }
            #[cfg(test)]
            WorkerBinding::Unguarded => {
                // SAFETY: All parent FDs and CStrings remain live for the synchronous syscall.
                checked(unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        source_parent.as_raw_fd(),
                        source_leaf.as_ptr(),
                        destination_parent.as_raw_fd(),
                        destination_leaf.as_ptr(),
                        flags as libc::c_uint,
                    ) as i32
                })
            }
        }
    }

    fn run_subprocess(
        &self,
        guard: &Guard,
        subprocess: &SubprocessGuard,
        token: [u64; 10],
        operation: impl FnOnce(&mut executor::ExecutorProcess) -> io::Result<i32>,
    ) -> io::Result<i32> {
        self.check()?;
        let mut executor = subprocess
            .executor
            .lock()
            .map_err(|_| io::Error::other("native entry guard executor lock poisoned"))?;
        // Re-check after acquiring the mutex in case another worker failed to clear an approval.
        self.check()?;
        executor.ensure_alive()?;
        // SAFETY: `guard.map`, `subprocess.task`, and `token` remain live across the call.
        checked(unsafe {
            box_guard_update(
                guard.map.as_raw_fd(),
                subprocess.task.as_raw_fd(),
                token.as_ptr(),
            )
        })?;
        let result = operation(&mut executor);
        let cleared = super::fault::at("guard-reset").and_then(|()| {
            // SAFETY: `guard.map`, `subprocess.task`, and the zeroed token remain live.
            checked(unsafe {
                box_guard_update(
                    guard.map.as_raw_fd(),
                    subprocess.task.as_raw_fd(),
                    [0_u64; 10].as_ptr(),
                )
            })
            .map(|_| ())
        });
        if cleared.is_err() {
            subprocess.failed.store(true, Ordering::Release);
            self.failed.set(true);
        }
        result
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let WorkerBinding::Direct { guard, task } = &self.binding {
            // SAFETY: Both `map` and `task` descriptors remain live during `Worker::drop`.
            unsafe {
                box_guard_delete(guard.map.as_raw_fd(), task.as_raw_fd());
            }
        }
    }
}

#[cfg(test)]
mod lsm_tests {
    use super::*;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    fn assert_send_sync<T: Send + Sync>() {}

    fn pin_opath(path: &Path) -> OwnedFd {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .expect("open O_PATH")
            .into()
    }

    fn subprocess_placeholder_for_test() -> Arc<Guard> {
        let map = descriptor(unsafe {
            libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC)
        })
        .expect("open /dev/null map placeholder");
        let executor = executor::ExecutorProcess::spawn(&[]).expect("spawn test executor");
        let child_pid = executor.pid().expect("child pid");
        let task = descriptor(unsafe { libc::syscall(libc::SYS_pidfd_open, child_pid, 0) as i32 })
            .expect("pidfd_open child");
        Arc::new(Guard {
            backend: Backend::Subprocess(SubprocessGuard {
                executor: Mutex::new(executor),
                task,
                failed: AtomicBool::new(false),
            }),
            _links: Vec::new(),
            map,
        })
    }

    #[test]
    fn guard_is_send_and_sync() {
        assert_send_sync::<Guard>();
    }

    #[test]
    fn bpf_lsm_list_requires_exact_bpf_entry() {
        for missing in [
            "",
            "lockdown,capability,landlock,yama,apparmor",
            "capability,bpf_custom,apparmor",
            "capability,ebpf",
        ] {
            let error = check_bpf_lsm_list(missing).expect_err("missing bpf LSM must fail closed");
            assert!(
                error.to_string().contains("BPF LSM is not active"),
                "{error}"
            );
            assert!(error.to_string().contains(SECURITY_LSM_PATH), "{error}");
        }
        for active in [
            "bpf",
            "bpf\n",
            "lockdown,capability,landlock,yama,apparmor,bpf\n",
            " lockdown , bpf , apparmor ",
        ] {
            check_bpf_lsm_list(active).unwrap_or_else(|error| panic!("{active:?}: {error}"));
        }
    }

    #[test]
    fn guard_load_fails_closed_when_host_lacks_bpf_lsm() {
        if check_bpf_lsm_active().is_err() {
            let error = Guard::load()
                .err()
                .expect("Guard::load must fail closed without bpf in /sys/kernel/security/lsm");
            assert!(
                error.to_string().contains("BPF LSM is not active"),
                "{error}"
            );
        }
    }

    #[test]
    fn pidfd_probe_selects_direct_or_subprocess_backend() {
        let mode = probe_pidfd_backend().expect("Linux 5.3+ supports pidfd_open");
        // Verify consistency with a direct PIDFD_THREAD probe.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        let thread_pidfd =
            descriptor(unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) as i32 });
        match thread_pidfd {
            Ok(_) => assert_eq!(mode, BackendMode::Direct),
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
                assert_eq!(mode, BackendMode::Subprocess);
            }
            Err(error) => panic!("unexpected pidfd_open(PIDFD_THREAD) result: {error}"),
        }
    }

    #[test]
    fn post_drop_eperm_error_explains_unprivileged_bpf_disabled() {
        let error = map_task_storage_init_error(io::Error::from_raw_os_error(libc::EPERM), true);
        assert_eq!(error.raw_os_error(), None);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            error.to_string().contains("unprivileged_bpf_disabled"),
            "{error}"
        );
        assert!(error.to_string().contains("CAP_BPF/CAP_PERFMON"), "{error}");
    }

    #[test]
    fn unguarded_worker_supports_unlinkat_and_renameat2() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("src.txt");
        let renamed = dir.path().join("dst.txt");
        let other = dir.path().join("other.txt");
        let subdir = dir.path().join("sub");
        std::fs::write(&file, b"one").expect("write src");
        std::fs::write(&other, b"two").expect("write other");
        std::fs::create_dir(&subdir).expect("create subdir");

        let parent = pin_opath(dir.path());
        let src_obj = pin_opath(&file);
        let other_obj = pin_opath(&other);
        let sub_obj = pin_opath(&subdir);
        let worker = Worker::unguarded_for_test();

        assert_eq!(
            worker
                .renameat2(
                    &parent,
                    &src_obj,
                    c"src.txt",
                    &parent,
                    None,
                    c"dst.txt",
                    libc::RENAME_NOREPLACE as i32,
                )
                .unwrap(),
            0
        );
        assert!(!file.exists());
        assert_eq!(std::fs::read(&renamed).unwrap(), b"one");

        let dst_obj = pin_opath(&renamed);
        let err = worker
            .renameat2(
                &parent,
                &other_obj,
                c"other.txt",
                &parent,
                Some(&dst_obj),
                c"dst.txt",
                libc::RENAME_NOREPLACE as i32,
            )
            .expect_err("RENAME_NOREPLACE onto existing file must return EEXIST");
        assert_eq!(err.raw_os_error(), Some(libc::EEXIST));

        assert_eq!(
            worker
                .renameat2(
                    &parent,
                    &other_obj,
                    c"other.txt",
                    &parent,
                    Some(&dst_obj),
                    c"dst.txt",
                    0,
                )
                .unwrap(),
            0
        );
        assert_eq!(std::fs::read(&renamed).unwrap(), b"two");

        assert_eq!(
            worker.unlinkat(&parent, &other_obj, c"dst.txt", 0).unwrap(),
            0
        );
        assert!(!renamed.exists());

        assert_eq!(
            worker
                .unlinkat(&parent, &sub_obj, c"sub", libc::AT_REMOVEDIR)
                .unwrap(),
            0
        );
        assert!(!subdir.exists());
    }

    #[test]
    fn subprocess_worker_rejects_closure_effect_and_propagates_fail_closed_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("item");
        std::fs::write(&file, b"data").expect("write item");
        let parent = pin_opath(dir.path());
        let object = pin_opath(&file);

        let guard = subprocess_placeholder_for_test();
        let worker_a = guard.register().expect("register first subprocess worker");
        let worker_b = guard.register().expect("register second subprocess worker");
        worker_a.check().expect("worker A healthy");
        worker_b.check().expect("worker B healthy");

        let effect_err = worker_a
            .effect(&parent, &object, None, || Ok(()))
            .expect_err("closure-based effect must be unsupported on subprocess backend");
        assert_eq!(effect_err.kind(), io::ErrorKind::Unsupported);

        // Simulate a task_storage clear failure on the shared subprocess guard:
        // all registered workers and future registrations must fail closed.
        if let Backend::Subprocess(subprocess) = &guard.backend {
            subprocess.failed.store(true, Ordering::Release);
        }
        assert!(worker_a.check().is_err());
        assert!(worker_b.check().is_err());
        assert!(worker_a.unlinkat(&parent, &object, c"item", 0).is_err());
        assert!(
            worker_b
                .renameat2(&parent, &object, c"item", &parent, None, c"item2", 0)
                .is_err()
        );
        assert!(guard.register().is_err());
        assert!(file.exists());
    }
}

#[cfg(all(test, box_native_kernel_tests))]
mod tests;
