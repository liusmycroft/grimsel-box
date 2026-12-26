//! Research broker for the shared Linux Box launch path.
use super::notify;
use crate::run::telemetry::{DecisionRecorder, EffectiveDecision};
use policy::{
    ApprovedPath, FsOperation, FsResult, GovernedBox, Outcome, PathResolver, PolicyEngine,
    Principal, Request, RequestId,
};
use serde_json::{Value, json};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct BoxLookupError(io::Error);

/// A policy check failed for a reason other than a rule, after the broker answered `EACCES`.
#[derive(Debug, thiserror::Error)]
#[error("native policy history failed")]
pub(super) struct PolicyHistoryFailed;

/// How an entry request that deletes or renames executes its effect.
#[derive(Clone, Copy)]
pub(super) enum EntryExecution<'a> {
    /// The BPF LSM entry guard binds the effect to the approved identities.
    Guarded(&'a super::guard::Worker),
    /// No entry guard: only private `/tmp` entries change, serialized by this lock.
    ReadWritePrivateTmp(&'a std::sync::Mutex<()>),
}

/// Treat an outcome the history keeps for replay as recorded; any other failure stays fatal.
fn lookup_ro_runtime_cache(
    engine: &PolicyEngine,
    cache: Option<&RoRuntimeCache>,
    cache_identity: Option<(u64, u64)>,
    operation: FsOperation,
    reported: &str,
) -> std::result::Result<Option<policy::Decision>, ()> {
    if engine.is_residency_suspended() {
        return Err(());
    }
    Ok(match (cache, cache_identity) {
        (Some(cache), Some(identity)) => cache.lookup(
            engine.remote_policy_generation(),
            identity,
            operation,
            reported,
        ),
        _ => None,
    })
}

/// Treat an outcome the history keeps for replay as recorded; any other failure stays fatal.
fn kept(result: std::result::Result<(), policy::PolicyError>) -> Result<()> {
    match result {
        Ok(()) | Err(policy::PolicyError::OutcomeKept(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// The most read-only runtime decisions one monitor reuses before it starts over.
const RO_RUNTIME_CACHE_CAPACITY: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    generation: u64,
    policy_hash: String,
    device: u64,
    inode: u64,
    operation: FsOperation,
    path: String,
}

#[derive(Default)]
struct CacheEntries {
    epoch: Option<(u64, String)>,
    decisions: std::collections::HashMap<CacheKey, policy::Decision>,
}

/// Allowed read-only runtime decisions the remote authority marked reusable.
///
/// Each entry belongs to one `(generation, policy_hash)` epoch; a new epoch, a newer remote
/// generation, or a full cache empties it.
#[derive(Default)]
pub(super) struct RoRuntimeCache(std::sync::Mutex<CacheEntries>);

impl RoRuntimeCache {
    /// The cached decision for this object, or `None` after emptying a stale epoch.
    fn lookup(
        &self,
        current_generation: Option<u64>,
        identity: (u64, u64),
        operation: FsOperation,
        path: &str,
    ) -> Option<policy::Decision> {
        let mut entries = self.0.lock().ok()?;
        let (generation, policy_hash) = entries.epoch.clone()?;
        if current_generation != Some(generation) {
            entries.epoch = None;
            entries.decisions.clear();
            return None;
        }
        entries
            .decisions
            .get(&CacheKey {
                generation,
                policy_hash,
                device: identity.0,
                inode: identity.1,
                operation,
                path: path.to_string(),
            })
            .cloned()
    }

    /// Keep `decision` under the epoch `grant` names, ignoring any grant behind the current epoch.
    fn insert(
        &self,
        current_generation: Option<u64>,
        grant: &policy::RuntimeCacheGrant,
        identity: (u64, u64),
        operation: FsOperation,
        path: &str,
        decision: policy::Decision,
    ) {
        if current_generation.is_some_and(|current| grant.generation < current) {
            return;
        }
        let Ok(mut entries) = self.0.lock() else {
            return;
        };
        if entries
            .epoch
            .as_ref()
            .is_some_and(|(existing, _)| grant.generation < *existing)
        {
            return;
        }
        let epoch = (grant.generation, grant.policy_hash.clone());
        if entries.epoch.as_ref() != Some(&epoch)
            || entries.decisions.len() >= RO_RUNTIME_CACHE_CAPACITY
        {
            entries.decisions.clear();
            entries.epoch = Some(epoch);
        }
        entries.decisions.insert(
            CacheKey {
                generation: grant.generation,
                policy_hash: grant.policy_hash.clone(),
                device: identity.0,
                inode: identity.1,
                operation,
                path: path.to_string(),
            },
            decision,
        );
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0.lock().map_or(0, |entries| entries.decisions.len())
    }
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const RESOLVE_NO_MAGICLINKS: u64 = 2;
const RESOLVE_NO_SYMLINKS: u64 = 4;
const RESOLVE_IN_ROOT: u64 = 16;
#[cfg(target_arch = "aarch64")]
const KERNEL_LARGEFILE: i32 = 0o400000;
#[cfg(target_arch = "x86_64")]
const KERNEL_LARGEFILE: i32 = 0o100000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const KERNEL_LARGEFILE: i32 = libc::O_LARGEFILE;
const NO_LINKS: u64 = RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS;
const IN_ROOT: u64 = RESOLVE_IN_ROOT;
fn open(path: &str, flags: i32) -> io::Result<OwnedFd> {
    let path = CString::new(path)?;
    // SAFETY: CString supplies a live terminated path; open returns a new descriptor or an error.
    let fd = notify::checked(unsafe { libc::open(path.as_ptr(), flags, 0o600) })?;
    // SAFETY: The successful open returned a fresh descriptor; ownership transfers exactly once.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
fn openat2(root: i32, path: &[u8], flags: u64, mode: u64, resolve: u64) -> io::Result<OwnedFd> {
    let path = CString::new(path)?;
    let how = [flags, mode, resolve];
    // SAFETY: The terminated path and three-u64 open_how buffer remain live for this synchronous call.
    let fd = notify::checked(unsafe {
        libc::syscall(libc::SYS_openat2, root, path.as_ptr(), how.as_ptr(), 24) as i32
    })?;
    // SAFETY: The successful open returned a fresh descriptor; ownership transfers exactly once.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
struct RequestPath {
    directory: OwnedFd,
    relative: PathBuf,
    resolve: u64,
}

impl RequestPath {
    fn new(
        root: i32,
        request: &notify::Request,
        path: &Path,
        directory_arg: usize,
    ) -> Result<Self> {
        if path.as_os_str().is_empty() {
            return Err("unsupported path component".into());
        }
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
        if path.is_absolute() {
            return Ok(Self {
                directory: openat2(root, b"/", flags as u64, 0, IN_ROOT | NO_LINKS)?,
                relative: path.to_path_buf(),
                resolve: IN_ROOT | RESOLVE_NO_MAGICLINKS,
            });
        }
        let directory_fd = request.data.args[directory_arg] as i32;
        let source = if directory_fd == libc::AT_FDCWD {
            format!("/proc/{}/cwd", request.pid)
        } else if directory_fd >= 0 {
            format!("/proc/{}/fd/{directory_fd}", request.pid)
        } else {
            return Err(io::Error::from_raw_os_error(libc::EBADF).into());
        };
        let directory = open(&source, flags)?;
        let name = std::fs::read_link(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
        let in_box = openat2(
            root,
            name.as_os_str().as_bytes(),
            flags as u64,
            0,
            IN_ROOT | NO_LINKS,
        )?;
        if entry_identity(&directory, libc::S_IFDIR)? != entry_identity(&in_box, libc::S_IFDIR)? {
            return Err("request directory is outside the captured Box view".into());
        }
        Ok(Self {
            directory: openat2(root, b"/", flags as u64, 0, IN_ROOT | NO_LINKS)?,
            relative: name.join(path),
            resolve: IN_ROOT | RESOLVE_NO_MAGICLINKS,
        })
    }

    fn pin(&self, flags: i32) -> io::Result<OwnedFd> {
        openat2(
            self.directory.as_raw_fd(),
            self.relative.as_os_str().as_bytes(),
            (libc::O_PATH | libc::O_CLOEXEC | (flags & (libc::O_NOFOLLOW | libc::O_DIRECTORY)))
                as u64,
            0,
            self.resolve,
        )
    }
}

fn operations(flags: u64) -> Option<Vec<FsOperation>> {
    let flags = i32::try_from(flags).ok()?;
    if flags & libc::O_PATH != 0 {
        return Some(vec![FsOperation::ReadMetadata]);
    }
    let supported = libc::O_ACCMODE
        | libc::O_CLOEXEC
        | libc::O_TRUNC
        | libc::O_APPEND
        | libc::O_NONBLOCK
        | libc::O_NOCTTY
        | libc::O_NOFOLLOW
        | KERNEL_LARGEFILE
        | libc::O_DIRECTORY;
    if flags & !supported != 0 {
        return None;
    }
    match flags & libc::O_ACCMODE {
        libc::O_RDONLY if flags & (libc::O_TRUNC | libc::O_APPEND) == 0 => {
            Some(vec![FsOperation::ReadContent])
        }
        libc::O_WRONLY => Some(vec![FsOperation::WriteContent]),
        libc::O_RDWR => Some(vec![FsOperation::ReadContent, FsOperation::WriteContent]),
        _ => None,
    }
}

fn process_file(request: &notify::Request, path: &Path) -> Result<Option<PathBuf>> {
    if let Ok(relative) = path.strip_prefix("/proc/self") {
        if !["maps", "stat", "statm", "status", "cgroup"]
            .iter()
            .any(|name| relative == Path::new(name))
        {
            return Err("unsupported process file".into());
        }
        let status = std::fs::read_to_string(format!("/proc/{}/status", request.pid))?;
        let ids = status
            .lines()
            .find_map(|line| line.strip_prefix("NStgid:"))
            .ok_or("requester namespace process IDs absent")?;
        let id: u32 = ids
            .split_whitespace()
            .last()
            .ok_or("requester process ID absent")?
            .parse()?;
        if id < 2 {
            return Err("requester process ID is not a workload".into());
        }
        return Ok(Some(PathBuf::from(format!("/proc/{id}")).join(relative)));
    }
    if [
        "/proc/stat",
        "/proc/sys/vm/overcommit_memory",
        "/proc/sys/vm/mmap_min_addr",
    ]
    .iter()
    .any(|name| path == Path::new(name))
    {
        return Ok(Some(path.to_path_buf()));
    }
    Ok(None)
}

fn content_file(descriptor: &OwnedFd, path: &Path) -> io::Result<libc::stat> {
    // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
    notify::checked(unsafe { libc::fstat(descriptor.as_raw_fd(), &mut stat) })?;
    let kind = stat.st_mode & libc::S_IFMT;
    let runtime_device = kind == libc::S_IFCHR
        && ["/dev/null", "/dev/random", "/dev/urandom"]
            .iter()
            .any(|name| path == Path::new(name));
    if !matches!(kind, libc::S_IFREG | libc::S_IFDIR) && !runtime_device {
        return Err(io::Error::from_raw_os_error(libc::EACCES));
    }
    Ok(stat)
}

fn private_temporary_file(root: i32, path: &Path, object: &OwnedFd) -> io::Result<bool> {
    if !path.starts_with("/tmp") {
        return Ok(false);
    }
    let temporary = openat2(
        root,
        b"/tmp",
        (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        0,
        IN_ROOT | NO_LINKS,
    )?;
    // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
    let mut filesystem = unsafe { std::mem::zeroed::<libc::statfs>() };
    // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
    notify::checked(unsafe { libc::fstatfs(temporary.as_raw_fd(), &mut filesystem) })?;
    if filesystem.f_type != libc::TMPFS_MAGIC {
        return Ok(false);
    }
    let private_device = entry_identity(&temporary, libc::S_IFDIR)?.0;
    let host = open("/tmp", libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)?;
    // The launcher's private mount must differ from the host and contain the pinned object.
    Ok(private_device != entry_identity(&host, libc::S_IFDIR)?.0
        && private_device == entry_identity(object, 0)?.0)
}

struct Audit<'a> {
    recorder: &'a DecisionRecorder,
    pending: Vec<(FsOperation, policy::Decision)>,
    path: String,
    operation: FsOperation,
    allowed: bool,
    active: bool,
    reason: String,
}
impl<'a> Audit<'a> {
    fn new(recorder: &'a DecisionRecorder, path: String, operation: FsOperation) -> Self {
        Self {
            recorder,
            pending: Vec::new(),
            path,
            operation,
            allowed: false,
            active: true,
            reason: "native request did not complete".into(),
        }
    }
    fn refused(&mut self, reason: impl ToString) {
        self.reason = reason.to_string();
    }
}
fn action(operation: FsOperation) -> &'static str {
    match operation {
        FsOperation::ReadContent | FsOperation::ReadMetadata | FsOperation::Enumerate => "fs:read",
        FsOperation::RemoveFile | FsOperation::RemoveDir => "fs:delete",
        FsOperation::Rename => "fs:move",
        _ => "fs:write",
    }
}
impl Drop for Audit<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if self.pending.is_empty() {
            self.recorder.record(
                EffectiveDecision::enforcement_deny(
                    action(self.operation),
                    &self.path,
                    "native-filesystem-policy",
                    &self.reason,
                )
                .about(Some(telemetry::Subject::file(&self.path))),
            );
        }
        for (operation, decision) in &self.pending {
            let resource = decision.resource();
            let effective = if self.allowed || !decision.is_allow() {
                EffectiveDecision::from_policy(action(*operation), resource, decision)
            } else {
                EffectiveDecision::refused_check(
                    action(*operation),
                    resource,
                    decision,
                    "native-filesystem-policy",
                    &self.reason,
                )
            };
            self.recorder
                .record(effective.about(Some(telemetry::Subject::file(resource))));
        }
    }
}

fn record(
    engine: &PolicyEngine,
    governed: &GovernedBox,
    path: &ApprovedPath,
    operations: &[(FsOperation, RequestId)],
    result: FsResult,
) -> Result<()> {
    let reported = path.reported();
    for (operation, request_id) in operations {
        if matches!(result, FsResult::DescriptorIssued | FsResult::Completed) {
            super::fault::at("outcome")?;
        }
        kept(engine.record(
            governed,
            &Principal::agent(),
            request_id,
            &Outcome::Fs {
                path: Path::new(reported.as_ref()),
                operation: *operation,
                result,
            },
        ))?;
    }
    Ok(())
}

pub(super) fn file_request(
    resolver: &PathResolver,
    engine: &PolicyEngine,
    root: i32,
    listener: i32,
    request: &notify::Request,
    governed: &GovernedBox,
    recorder: &DecisionRecorder,
) -> Result<Value> {
    file_request_cached(
        resolver, engine, root, listener, request, governed, recorder, None,
    )
}

/// The cacheable identity of a plain read-only open of a regular file or directory.
fn cacheable_read(
    truncate: bool,
    flags: i32,
    operations: &[FsOperation],
    identity: &libc::stat,
) -> Option<(u64, u64)> {
    let kind = identity.st_mode & libc::S_IFMT;
    let plain = !truncate
        && flags & libc::O_ACCMODE == libc::O_RDONLY
        && flags & (libc::O_PATH | libc::O_TRUNC | libc::O_APPEND | libc::O_CREAT) == 0
        && matches!(
            operations,
            [FsOperation::ReadContent | FsOperation::Enumerate]
        )
        && matches!(kind, libc::S_IFREG | libc::S_IFDIR);
    plain.then_some((identity.st_dev, identity.st_ino))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn file_request_cached(
    resolver: &PathResolver,
    engine: &PolicyEngine,
    root: i32,
    listener: i32,
    request: &notify::Request,
    governed: &GovernedBox,
    recorder: &DecisionRecorder,
    cache: Option<&RoRuntimeCache>,
) -> Result<Value> {
    notify::valid(listener, request.id)?;
    let truncate = request.data.number == libc::SYS_truncate as i32;
    let flags = if truncate {
        libc::O_WRONLY | libc::O_CLOEXEC
    } else {
        request.data.args[2] as i32 & !(libc::O_CREAT | libc::O_EXCL)
    };
    let copied = notify::read_path(request, usize::from(!truncate))?;
    notify::valid(listener, request.id)?;
    let path = Path::new(std::str::from_utf8(&copied)?);
    let access = if flags & (libc::O_ACCMODE | libc::O_TRUNC) == 0 {
        FsOperation::ReadContent
    } else {
        FsOperation::WriteContent
    };
    let mut audit = Audit::new(recorder, path.display().to_string(), access);
    if request.data.number != libc::SYS_openat as i32 && !truncate {
        return Err("unexpected file syscall".into());
    }
    let Some(mut operations) = operations(flags as u64) else {
        static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            ::diagnostics::diag!(
                B0802,
                "native filesystem interception refused unsupported open flags"
            );
        }
        audit.refused("unsupported open flags");
        notify::reply(listener, request.id, libc::EACCES)?;
        return Ok(
            json!({"refusal": "unsupported flags", "flags":request.data.args[2], "path":path, "decisions": []}),
        );
    };
    if flags & libc::O_PATH != 0 && super::PATH_HANDLES.get() != Some(&true) {
        audit.refused("kernel cannot transfer path-only handles");
        notify::reply(listener, request.id, libc::EOPNOTSUPP)?;
        return Ok(json!({"refusal":"kernel cannot transfer path-only handles", "decisions":[]}));
    }
    // Resolve in the captured Box view before asking policy.
    let prepared = (|| -> Result<_> {
        if let Some(process_path) = process_file(request, path)? {
            if operations != [FsOperation::ReadContent] {
                return Err("process files permit only read-only opens".into());
            }
            let pinned = openat2(
                root,
                process_path.as_os_str().as_bytes(),
                (libc::O_PATH | libc::O_CLOEXEC) as u64,
                0,
                RESOLVE_IN_ROOT | NO_LINKS,
            )
            .map_err(BoxLookupError)?;
            content_file(&pinned, &process_path)?;
            // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
            let mut filesystem = unsafe { std::mem::zeroed::<libc::statfs>() };
            // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
            notify::checked(unsafe { libc::fstatfs(pinned.as_raw_fd(), &mut filesystem) })?;
            if filesystem.f_type != libc::PROC_SUPER_MAGIC {
                return Err("process file is outside the captured proc filesystem".into());
            }
            return Ok((resolver.approve_virtual(&process_path)?, pinned));
        }
        let resolved = RequestPath::new(root, request, path, 0)?;
        let pinned = resolved.pin(flags).map_err(BoxLookupError)?;
        let actual_path = std::fs::read_link(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
        // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
        let mut kind = unsafe { std::mem::zeroed::<libc::stat>() };
        // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
        notify::checked(unsafe { libc::fstat(pinned.as_raw_fd(), &mut kind) })?;
        if kind.st_mode & libc::S_IFMT == libc::S_IFLNK && flags & libc::O_PATH == 0 {
            return Err(Box::new(BoxLookupError(io::Error::from_raw_os_error(
                libc::ELOOP,
            ))));
        }
        let identity = if flags & libc::O_PATH != 0 {
            // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
            let mut identity = unsafe { std::mem::zeroed::<libc::stat>() };
            // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
            notify::checked(unsafe { libc::fstat(pinned.as_raw_fd(), &mut identity) })?;
            identity
        } else {
            content_file(&pinned, &actual_path)?
        };
        let link_handle = identity.st_mode & libc::S_IFMT == libc::S_IFLNK;
        if link_handle && flags & libc::O_PATH == 0 {
            return Err(Box::new(BoxLookupError(io::Error::from_raw_os_error(
                libc::ELOOP,
            ))));
        }
        if identity.st_mode & libc::S_IFMT == libc::S_IFDIR {
            if operations == [FsOperation::ReadContent] {
                operations = vec![FsOperation::Enumerate];
            } else if operations != [FsOperation::ReadMetadata] {
                return Err("directory open requests content mutation".into());
            }
        } else if flags & libc::O_DIRECTORY != 0 {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR).into());
        }
        if private_temporary_file(root, &actual_path, &pinned)? {
            return Ok((resolver.approve_virtual(&actual_path)?, pinned));
        }
        let canonical = if link_handle {
            std::fs::canonicalize(actual_path.parent().ok_or("link has no parent")?)?
                .join(actual_path.file_name().ok_or("link has no name")?)
        } else {
            std::fs::canonicalize(&actual_path)?
        };
        let approved = if link_handle {
            resolver.approve_host_entry(&canonical)?
        } else {
            resolver.approve_host(&canonical)?
        };
        // Policy and the captured Box view must identify the same object.
        let host = openat2(
            libc::AT_FDCWD,
            canonical.as_os_str().as_bytes(),
            (libc::O_PATH | libc::O_CLOEXEC | if link_handle { libc::O_NOFOLLOW } else { 0 })
                as u64,
            0,
            RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS,
        )?;
        // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
        let mut host_identity = unsafe { std::mem::zeroed::<libc::stat>() };
        // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
        notify::checked(unsafe { libc::fstat(host.as_raw_fd(), &mut host_identity) })?;
        if (identity.st_dev, identity.st_ino) != (host_identity.st_dev, host_identity.st_ino) {
            return Err("host and Box paths identify different files".into());
        }
        Ok((approved, pinned))
    })();
    let (approved, pinned) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            audit.refused(&error);
            let errno = error
                .downcast_ref::<BoxLookupError>()
                .and_then(|error| error.0.raw_os_error())
                .unwrap_or(libc::EACCES);
            notify::reply(listener, request.id, errno)?;
            return Ok(
                json!({"refusal": error.to_string(), "path":path, "flags":request.data.args[2], "broker_errno":errno, "decisions": []}),
            );
        }
    };
    let mut decisions = Vec::new();
    let mut permitted = Vec::new();
    // Only a plain read-only open of a regular file or directory can reuse a decision.
    let cache_identity = match cache {
        Some(_) => {
            // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
            let mut identity = unsafe { std::mem::zeroed::<libc::stat>() };
            // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
            notify::checked(unsafe { libc::fstat(pinned.as_raw_fd(), &mut identity) })?;
            cacheable_read(truncate, flags, &operations, &identity)
        }
        None => None,
    };
    let reported = approved.reported().to_string();
    let mut reusable: Option<(policy::RuntimeCacheGrant, policy::Decision)> = None;
    let Ok(cached) =
        lookup_ro_runtime_cache(engine, cache, cache_identity, operations[0], &reported)
    else {
        audit.refused("residency gate suspended; runtime cache locked");
        notify::reply(listener, request.id, libc::EACCES)?;
        return Ok(
            json!({"decisions": decisions, "outcome": "denied", "residency_suspended": true}),
        );
    };
    let hit = cached.is_some();
    if let Some(decision) = cached {
        // The authority marked this object's read reusable in this policy epoch: no new
        // decision or history record, only local telemetry of the reused verdict.
        decisions.push(json!({
            "operation": format!("{:?}", operations[0]),
            "allow": decision.is_allow(),
            "decision": format!("{decision:?}"),
            "resource": decision.resource(),
            "cached": true,
        }));
        audit.pending.push((operations[0], decision));
    }
    for operation in operations.iter().filter(|_| !hit) {
        super::fault::at("request")?;
        notify::valid(listener, request.id)?;
        let (decision, request_id, grant) = if cache_identity.is_some() {
            engine.decide_with_cache_grant(
                governed,
                &Principal::agent(),
                &Request::Fs {
                    path: &approved,
                    operation: *operation,
                },
            )
        } else {
            let (decision, request_id) = engine.decide(
                governed,
                &Principal::agent(),
                &Request::Fs {
                    path: &approved,
                    operation: *operation,
                },
            );
            (decision, request_id, None)
        };
        reusable = grant.map(|grant| (grant, decision.clone()));
        audit.pending.push((*operation, decision.clone()));
        if matches!(
            decision,
            policy::Decision::Deny {
                reason: policy::DenyReason::InternalFault,
                ..
            }
        ) {
            notify::reply(listener, request.id, libc::EACCES)?;
            return Err(PolicyHistoryFailed.into());
        }
        decisions.push(json!({
            "operation": format!("{operation:?}"),
            "allow": decision.is_allow(),
            "decision": format!("{decision:?}"),
            "resource": decision.resource(),
        }));
        if !decision.is_allow() {
            audit.refused("a required policy check denied the operation");
            // No filesystem effect ran. Earlier checks remain request-only.
            notify::reply(listener, request.id, libc::EACCES)?;
            return Ok(json!({"decisions": decisions, "outcome": "denied"}));
        }
        let request_id = request_id.ok_or("allowed native request has no history identifier")?;
        permitted.push((*operation, request_id));
    }
    super::fault::at("entry-verified")?;
    notify::valid(listener, request.id)?;
    let source = if flags & libc::O_PATH != 0 {
        pinned.try_clone()
    } else {
        open(
            &format!("/proc/self/fd/{}", pinned.as_raw_fd()),
            flags & !libc::O_NOFOLLOW,
        )
    };
    match source {
        Err(error) => {
            audit.refused(&error);
            record(engine, governed, &approved, &permitted, FsResult::Failed)?;
            let errno = error.raw_os_error().ok_or("open failed without errno")?;
            notify::reply(listener, request.id, errno)?;
            Ok(json!({"decisions": decisions, "outcome": "failed", "broker_errno": errno}))
        }
        Ok(source) => {
            if truncate {
                notify::valid(listener, request.id)?;
                // SAFETY: The owned descriptor remains live; ftruncate validates the scalar length.
                let effect = notify::checked(unsafe {
                    libc::ftruncate(source.as_raw_fd(), request.data.args[1] as libc::off_t)
                });
                audit.allowed = effect.is_ok();
                if let Err(error) = &effect {
                    audit.refused(error);
                }
                record(
                    engine,
                    governed,
                    &approved,
                    &permitted,
                    if effect.is_ok() {
                        FsResult::Completed
                    } else {
                        FsResult::Failed
                    },
                )?;
                let errno = effect.err().and_then(|error| error.raw_os_error());
                notify::reply(listener, request.id, errno.unwrap_or(0))?;
                return Ok(
                    json!({"decisions":decisions, "outcome": if errno.is_some() { "failed" } else { "completed" }, "broker_errno":errno}),
                );
            }
            // Publish a server-signed runtime grant before waking the workload so its next open
            // sees the entry on any worker instead of racing ahead of the outcome record.
            if let (Some(cache), Some(identity), Some((grant, decision))) =
                (cache, cache_identity, reusable)
                && !engine.is_residency_suspended()
            {
                cache.insert(
                    engine.remote_policy_generation(),
                    &grant,
                    identity,
                    operations[0],
                    &reported,
                    decision,
                );
            }
            match notify::inject(
                listener,
                request.id,
                source.as_raw_fd(),
                request.data.args[2] & libc::O_CLOEXEC as u64 != 0,
            ) {
                Ok(descriptor) => {
                    audit.allowed = true;
                    record(
                        engine,
                        governed,
                        &approved,
                        &permitted,
                        FsResult::DescriptorIssued,
                    )?;
                    Ok(
                        json!({"decisions": decisions, "outcome": "descriptor_issued", "fd": descriptor, "cached": hit}),
                    )
                }
                Err(error) => {
                    // An open with O_TRUNC may already have changed the file.
                    record(
                        engine,
                        governed,
                        &approved,
                        &permitted,
                        FsResult::Indeterminate,
                    )?;
                    Err(error.into())
                }
            }
        }
    }
}

struct Entry {
    path: ApprovedPath,
    parent: OwnedFd,
    leaf: CString,
    exists: bool,
    object: Option<OwnedFd>,
    /// Whether the parent lies on the sandbox's private `/tmp` mount.
    private: bool,
}

fn entry_identity(
    descriptor: &OwnedFd,
    expected: libc::mode_t,
) -> io::Result<(libc::dev_t, libc::ino_t)> {
    // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
    notify::checked(unsafe { libc::fstat(descriptor.as_raw_fd(), &mut stat) })?;
    let kind = stat.st_mode & libc::S_IFMT;
    if (expected != 0 && kind != expected)
        || (expected == 0 && !matches!(kind, libc::S_IFREG | libc::S_IFDIR | libc::S_IFLNK))
    {
        return Err(io::Error::from_raw_os_error(libc::EACCES));
    }
    Ok((stat.st_dev, stat.st_ino))
}

fn entry(
    resolver: &PathResolver,
    root: i32,
    request: &notify::Request,
    bytes: &[u8],
    directory_arg: usize,
) -> Result<Entry> {
    let path = Path::new(std::str::from_utf8(bytes)?);
    let resolved = RequestPath::new(root, request, path, directory_arg)?;
    let relative = resolved.relative.as_os_str().as_bytes();
    let end = relative
        .iter()
        .rposition(|byte| *byte != b'/')
        .ok_or("entry has no name")?
        + 1;
    let start = relative[..end]
        .iter()
        .rposition(|byte| *byte == b'/')
        .map_or(0, |index| index + 1);
    if matches!(&relative[start..end], b"." | b"..") {
        return Err(BoxLookupError(io::Error::from_raw_os_error(libc::EINVAL)).into());
    }
    let leaf = CString::new(&relative[start..])?;
    let flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
    let relative_parent = if start == 0 {
        b".".as_slice()
    } else {
        &relative[..start]
    };
    let parent = openat2(
        resolved.directory.as_raw_fd(),
        relative_parent,
        flags,
        0,
        resolved.resolve,
    )
    .map_err(BoxLookupError)?;
    let actual_parent = std::fs::read_link(format!("/proc/self/fd/{}", parent.as_raw_fd()))?;
    let private = private_temporary_file(root, &actual_parent, &parent)?;
    let parent_path = if private {
        actual_parent
    } else {
        std::fs::canonicalize(actual_parent)?
    };
    let host = if private {
        parent.try_clone()?
    } else {
        openat2(
            libc::AT_FDCWD,
            parent_path.as_os_str().as_bytes(),
            flags,
            0,
            NO_LINKS,
        )?
    };
    if entry_identity(&parent, libc::S_IFDIR)? != entry_identity(&host, libc::S_IFDIR)? {
        return Err("host and Box parent directories differ".into());
    }
    let flags = (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    let object = openat2(parent.as_raw_fd(), leaf.as_bytes(), flags, 0, NO_LINKS);
    let host_object = openat2(host.as_raw_fd(), leaf.as_bytes(), flags, 0, NO_LINKS);
    let object = match (object, host_object) {
        (Ok(object), Ok(host_object)) => {
            if entry_identity(&object, 0)? != entry_identity(&host_object, 0)? {
                return Err("host and Box directory entries differ".into());
            }
            Some(object)
        }
        (Err(box_error), Err(host_error))
            if box_error.raw_os_error() == Some(libc::ENOENT)
                && host_error.raw_os_error() == Some(libc::ENOENT) =>
        {
            None
        }
        _ => return Err("entry is inaccessible or different in the Box view".into()),
    };
    let name = parent_path.join(std::ffi::OsStr::from_bytes(leaf.as_bytes()));
    let approved = if private {
        resolver.approve_virtual(&name)?
    } else {
        resolver.approve_host_entry(&name)?
    };
    Ok(Entry {
        path: approved,
        parent,
        leaf,
        exists: object.is_some(),
        object,
        private,
    })
}

fn creation_entry(
    resolver: &PathResolver,
    root: i32,
    request: &notify::Request,
    mut source: Entry,
) -> Result<Entry> {
    if request.data.args[2] as i32 & (libc::O_EXCL | libc::O_NOFOLLOW) != 0 {
        return Ok(source);
    }
    for _ in 0..40 {
        let Some(object) = source.object.as_ref() else {
            return Ok(source);
        };
        // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
        let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
        // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
        notify::checked(unsafe { libc::fstat(object.as_raw_fd(), &mut stat) })?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFLNK {
            return Ok(source);
        }
        // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
        let mut filesystem = unsafe { std::mem::zeroed::<libc::statfs>() };
        // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
        notify::checked(unsafe { libc::fstatfs(object.as_raw_fd(), &mut filesystem) })?;
        if filesystem.f_type == libc::PROC_SUPER_MAGIC {
            return Err(BoxLookupError(io::Error::from_raw_os_error(libc::ELOOP)).into());
        }
        let mut target = [0_u8; 4096];
        // SAFETY: The live descriptor and writable output buffer remain valid for this synchronous call.
        let length = notify::checked(unsafe {
            libc::readlinkat(
                object.as_raw_fd(),
                c"".as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            ) as i32
        })? as usize;
        if length == target.len() {
            return Err(BoxLookupError(io::Error::from_raw_os_error(libc::ENAMETOOLONG)).into());
        }
        let target = Path::new(std::str::from_utf8(&target[..length])?);
        let target = source
            .path
            .as_path()
            .parent()
            .ok_or("link has no parent")?
            .join(target);
        source = entry(resolver, root, request, target.as_os_str().as_bytes(), 0)?;
    }
    Err(BoxLookupError(io::Error::from_raw_os_error(libc::ELOOP)).into())
}

impl Entry {
    fn verify(&self) -> io::Result<()> {
        let current = openat2(
            self.parent.as_raw_fd(),
            self.leaf.as_bytes(),
            (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
            0,
            NO_LINKS,
        );
        match (&self.object, current) {
            (Some(approved), Ok(current))
                if entry_identity(approved, 0)? == entry_identity(&current, 0)? =>
            {
                Ok(())
            }
            (None, Err(error)) if error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            _ => Err(io::Error::from_raw_os_error(libc::EACCES)),
        }
    }

    /// Whether this entry and its object, if any, both lie on the private `/tmp` mount.
    fn in_private_tmp(&self, root: i32) -> io::Result<bool> {
        if !self.private {
            return Ok(false);
        }
        match &self.object {
            Some(object) => private_temporary_file(root, self.path.as_path(), object),
            None => Ok(true),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn entry_request(
    execution: EntryExecution<'_>,
    resolver: &PathResolver,
    engine: &policy::PolicyEngine,
    root: i32,
    listener: i32,
    request: &notify::Request,
    governed: &GovernedBox,
    recorder: &DecisionRecorder,
) -> Result<Value> {
    notify::valid(listener, request.id)?;
    let number = request.data.number as libc::c_long;
    let symlink = number == libc::SYS_symlinkat;
    let mkdir = number == libc::SYS_mkdirat;
    let rmdir = number == libc::SYS_unlinkat && request.data.args[2] == libc::AT_REMOVEDIR as u64;
    let no_replace =
        number == libc::SYS_renameat2 && request.data.args[4] == libc::RENAME_NOREPLACE as u64;
    let bytes = notify::read_path(request, if symlink { 2 } else { 1 })?;
    let link_target = if symlink {
        Some(CString::new(notify::read_path(request, 0)?)?)
    } else {
        None
    };
    let rename = number == libc::SYS_renameat || number == libc::SYS_renameat2;
    let mut audit = Audit::new(
        recorder,
        String::from_utf8_lossy(&bytes).into_owned(),
        if rename {
            FsOperation::Rename
        } else if rmdir {
            FsOperation::RemoveDir
        } else if number == libc::SYS_unlinkat {
            FsOperation::RemoveFile
        } else if mkdir {
            FsOperation::CreateDir
        } else if symlink {
            FsOperation::Symlink
        } else {
            FsOperation::WriteContent
        },
    );
    let prepared = (|| -> Result<_> {
        if number == libc::SYS_openat
            && (request.data.args[2] & libc::O_CREAT as u64 == 0
                || operations(request.data.args[2] & !((libc::O_CREAT | libc::O_EXCL) as u64))
                    .is_none()
                || request.data.args[2] & libc::O_DIRECTORY as u64 != 0
                || request.data.args[3] & !0o777 != 0)
            || number == libc::SYS_unlinkat && request.data.args[2] != 0 && !rmdir
            || mkdir && request.data.args[2] & !0o777 != 0
            || number == libc::SYS_renameat2 && request.data.args[4] != 0 && !no_replace
        {
            return Err("unsupported entry flags or mode".into());
        }
        if mkdir {
            let path = Path::new(std::str::from_utf8(&bytes)?);
            let resolved = RequestPath::new(root, request, path, 0)?;
            if resolved.pin(0).is_ok() {
                return Err(BoxLookupError(io::Error::from_raw_os_error(libc::EEXIST)).into());
            }
        }
        let source = entry(resolver, root, request, &bytes, usize::from(symlink))?;
        let source = if number == libc::SYS_openat {
            creation_entry(resolver, root, request, source)?
        } else {
            source
        };
        let destination = if rename {
            Some(entry(
                resolver,
                root,
                request,
                &notify::read_path(request, 3)?,
                2,
            )?)
        } else {
            None
        };
        if let Some(object) = destination.as_ref().and_then(|entry| entry.object.as_ref())
            && entry_identity(object, libc::S_IFDIR).is_ok()
        {
            return Err("replacing an existing directory is not supported".into());
        }
        if number != libc::SYS_openat && !mkdir && !symlink && !source.exists {
            return Err("source entry does not exist".into());
        }
        Ok((source, destination))
    })();
    let (source, destination) = match prepared {
        Ok(value) => value,
        Err(error) => {
            audit.refused(&error);
            let errno = error
                .downcast_ref::<BoxLookupError>()
                .and_then(|error| error.0.raw_os_error())
                .unwrap_or(libc::EACCES);
            notify::reply(listener, request.id, errno)?;
            return Ok(json!({"refusal":error.to_string(), "broker_errno":errno, "decisions":[]}));
        }
    };
    notify::valid(listener, request.id)?;
    if (mkdir || symlink) && source.exists {
        notify::reply(listener, request.id, libc::EEXIST)?;
        return Ok(
            json!({"refusal":"creation target already exists", "decisions":[], "broker_errno":libc::EEXIST}),
        );
    }
    if number == libc::SYS_openat && source.exists {
        if request.data.args[2] & libc::O_EXCL as u64 != 0 {
            notify::reply(listener, request.id, libc::EEXIST)?;
            return Ok(
                json!({"refusal":"exclusive creation target already exists", "decisions":[], "broker_errno":libc::EEXIST}),
            );
        }
        audit.active = false;
        return file_request(
            resolver, engine, root, listener, request, governed, recorder,
        );
    }
    let replaces_entries = rename || number == libc::SYS_unlinkat;
    if replaces_entries && matches!(execution, EntryExecution::ReadWritePrivateTmp(_)) {
        // Without the entry guard only the sandbox's private /tmp, which no host process can
        // reach, keeps an approved identity stable; host-backed entries are refused outright,
        // before and regardless of policy or log-only mode.
        let private = source.in_private_tmp(root)?
            && match destination.as_ref() {
                Some(destination) => destination.in_private_tmp(root)?,
                None => true,
            };
        if !private {
            let reason = "read-write native mode deletes and renames only inside the private /tmp";
            audit.refused(reason);
            notify::reply(listener, request.id, libc::EACCES)?;
            return Ok(json!({"refusal":reason, "decisions":[], "broker_errno":libc::EACCES}));
        }
    }
    if no_replace && destination.as_ref().is_some_and(|entry| entry.exists) {
        audit.refused("RENAME_NOREPLACE destination already exists");
        notify::reply(listener, request.id, libc::EEXIST)?;
        return Ok(
            json!({"refusal":"rename destination already exists", "decisions":[], "broker_errno":libc::EEXIST}),
        );
    }
    let principal = Principal::agent();
    let mut decisions = Vec::new();
    let mut permitted: Vec<(&ApprovedPath, FsOperation, policy::RequestId)> = Vec::new();
    if rename {
        let destination = destination.as_ref().ok_or("rename destination absent")?;
        super::fault::at("request")?;
        notify::valid(listener, request.id)?;
        let record_pair_leg =
            |audit: &mut Audit<'_>, decisions: &mut Vec<Value>, leg: policy::FsPairDecision| {
                let path = if leg.on_destination {
                    &destination.path
                } else {
                    &source.path
                };
                audit.pending.push((leg.operation, leg.decision.clone()));
                decisions.push(json!({
                    "path": path.as_path(),
                    "operation": format!("{:?}", leg.operation),
                    "allow": leg.decision.is_allow(),
                    "decision": format!("{:?}", leg.decision),
                }));
            };
        let admitted = match engine.admit_fs_pair(
            governed,
            &principal,
            &source.path,
            &destination.path,
            FsOperation::Rename,
            |_| destination.exists.then_some(FsOperation::RemoveFile),
        ) {
            Ok(admitted) => admitted,
            Err(refusal) => {
                for leg in refusal.decisions {
                    record_pair_leg(&mut audit, &mut decisions, leg);
                }
                if matches!(
                    refusal.decision,
                    policy::Decision::Deny {
                        reason: policy::DenyReason::InternalFault,
                        ..
                    }
                ) {
                    notify::reply(listener, request.id, libc::EACCES)?;
                    return Err(PolicyHistoryFailed.into());
                }
                audit.refused("a required policy check denied the operation");
                // No filesystem effect ran. Earlier checks remain request-only.
                notify::reply(listener, request.id, libc::EACCES)?;
                return Ok(json!({"decisions": decisions, "outcome": "denied"}));
            }
        };
        for leg in admitted.decisions {
            record_pair_leg(&mut audit, &mut decisions, leg);
        }
        permitted.push((&source.path, FsOperation::Rename, admitted.source_move_id));
        permitted.push((
            &source.path,
            FsOperation::ReadContent,
            admitted.source_read_id,
        ));
        if let Some(removal_id) = admitted.removal_id {
            permitted.push((&destination.path, FsOperation::RemoveFile, removal_id));
        }
        permitted.push((
            &destination.path,
            FsOperation::Rename,
            admitted.destination_id,
        ));
        if destination.exists {
            if let Err(error) =
                super::fault::at("request").and_then(|()| notify::valid(listener, request.id))
            {
                for (_, _, request_id) in &permitted {
                    engine.discard_in_flight_request(request_id);
                }
                return Err(error.into());
            }
            let operation = FsOperation::WriteContent;
            let (decision, request_id) = engine.decide(
                governed,
                &principal,
                &Request::Fs {
                    path: &destination.path,
                    operation,
                },
            );
            audit.pending.push((operation, decision.clone()));
            if matches!(
                decision,
                policy::Decision::Deny {
                    reason: policy::DenyReason::InternalFault,
                    ..
                }
            ) {
                for (_, _, request_id) in &permitted {
                    engine.discard_in_flight_request(request_id);
                }
                notify::reply(listener, request.id, libc::EACCES)?;
                return Err(PolicyHistoryFailed.into());
            }
            decisions.push(json!({
                "path": destination.path.as_path(),
                "operation": format!("{operation:?}"),
                "allow": decision.is_allow(),
                "decision": format!("{decision:?}"),
            }));
            if !decision.is_allow() {
                for (_, _, request_id) in &permitted {
                    engine.discard_in_flight_request(request_id);
                }
                audit.refused("a required policy check denied the operation");
                // No filesystem effect ran. Earlier checks remain request-only.
                notify::reply(listener, request.id, libc::EACCES)?;
                return Ok(json!({"decisions": decisions, "outcome": "denied"}));
            }
            let request_id = match request_id {
                Some(request_id) => request_id,
                None => {
                    for (_, _, request_id) in &permitted {
                        engine.discard_in_flight_request(request_id);
                    }
                    return Err("allowed native request has no history identifier".into());
                }
            };
            permitted.push((&destination.path, operation, request_id));
        }
    } else {
        let mut checks = match number {
            libc::SYS_openat => {
                let mut checks = vec![(&source.path, FsOperation::WriteContent)];
                if request.data.args[2] as i32 & libc::O_ACCMODE != libc::O_WRONLY {
                    checks.push((&source.path, FsOperation::ReadContent));
                }
                checks
            }
            libc::SYS_mkdirat => vec![(&source.path, FsOperation::CreateDir)],
            libc::SYS_symlinkat => vec![(&source.path, FsOperation::Symlink)],
            libc::SYS_unlinkat => vec![(
                &source.path,
                if rmdir {
                    FsOperation::RemoveDir
                } else {
                    FsOperation::RemoveFile
                },
            )],
            _ => return Err("unrecognized entry syscall".into()),
        };
        for (path, operation) in checks.drain(..) {
            super::fault::at("request")?;
            notify::valid(listener, request.id)?;
            let (decision, request_id) =
                engine.decide(governed, &principal, &Request::Fs { path, operation });
            audit.pending.push((operation, decision.clone()));
            if matches!(
                decision,
                policy::Decision::Deny {
                    reason: policy::DenyReason::InternalFault,
                    ..
                }
            ) {
                for (_, _, request_id) in &permitted {
                    engine.discard_in_flight_request(request_id);
                }
                notify::reply(listener, request.id, libc::EACCES)?;
                return Err(PolicyHistoryFailed.into());
            }
            decisions.push(
                json!({"path":path.as_path(), "operation":format!("{operation:?}"),
                "allow":decision.is_allow(), "decision":format!("{decision:?}")}),
            );
            if !decision.is_allow() {
                for (_, _, request_id) in &permitted {
                    engine.discard_in_flight_request(request_id);
                }
                audit.refused("a required policy check denied the operation");
                // No filesystem effect ran. Earlier checks remain request-only.
                notify::reply(listener, request.id, libc::EACCES)?;
                return Ok(json!({"decisions":decisions, "outcome":"denied"}));
            }
            let request_id =
                request_id.ok_or("allowed native request has no history identifier")?;
            permitted.push((path, operation, request_id));
        }
    }
    super::fault::at("entry-checked")?;
    // Read-write mode serializes private /tmp deletes and renames from verification through
    // their effect, so no other mediated change can replace a verified entry in between.
    let private_tmp = match execution {
        EntryExecution::ReadWritePrivateTmp(lock) if replaces_entries => Some(
            lock.lock()
                .map_err(|error| io::Error::other(error.to_string()))?,
        ),
        _ => None,
    };
    let verified = source
        .verify()
        .and_then(|()| destination.as_ref().map_or(Ok(()), Entry::verify));
    if let Err(error) = verified {
        drop(private_tmp);
        audit.refused(&error);
        for (path, operation, request_id) in permitted {
            kept(engine.record(
                governed,
                &principal,
                &request_id,
                &Outcome::Fs {
                    path: Path::new(path.reported().as_ref()),
                    operation,
                    result: FsResult::Failed,
                },
            ))?;
        }
        notify::reply(listener, request.id, libc::EACCES)?;
        return Ok(
            json!({"decisions":decisions,"outcome":"failed","refusal":"directory entry changed after authorization"}),
        );
    }
    super::fault::at("entry-verified")?;
    notify::valid(listener, request.id)?;
    // SAFETY: Owned descriptors and CStrings outlive these synchronous calls, including the guarded closures.
    let effect = unsafe {
        match number {
            libc::SYS_openat | libc::SYS_mkdirat => {
                let status = std::fs::read_to_string(format!("/proc/{}/status", request.pid))?;
                let mask = status
                    .lines()
                    .find_map(|line| line.strip_prefix("Umask:"))
                    .ok_or("requester umask absent")?;
                let mask = u32::from_str_radix(mask.trim(), 8)?;
                if mask & !0o777 != 0 {
                    return Err("invalid requester umask".into());
                }
                notify::valid(listener, request.id)?;
                let previous = libc::umask(mask);
                let created = if mkdir {
                    notify::checked(libc::mkdirat(
                        source.parent.as_raw_fd(),
                        source.leaf.as_ptr(),
                        request.data.args[2] as libc::mode_t,
                    ))
                } else {
                    notify::checked(libc::openat(
                        source.parent.as_raw_fd(),
                        source.leaf.as_ptr(),
                        request.data.args[2] as i32 | libc::O_EXCL | libc::O_CLOEXEC,
                        request.data.args[3] as libc::mode_t,
                    ))
                };
                libc::umask(previous);
                created
            }
            libc::SYS_symlinkat => notify::checked(libc::symlinkat(
                link_target.as_ref().ok_or("link target absent")?.as_ptr(),
                source.parent.as_raw_fd(),
                source.leaf.as_ptr(),
            )),
            libc::SYS_unlinkat => {
                let flags = if rmdir { libc::AT_REMOVEDIR } else { 0 };
                match execution {
                    EntryExecution::Guarded(guard) => guard.unlinkat(
                        &source.parent,
                        source.object.as_ref().ok_or("unlink identity absent")?,
                        &source.leaf,
                        flags,
                    ),
                    EntryExecution::ReadWritePrivateTmp(_) => notify::checked(libc::unlinkat(
                        source.parent.as_raw_fd(),
                        source.leaf.as_ptr(),
                        flags,
                    )),
                }
            }
            _ => {
                let destination = destination.as_ref().ok_or("rename destination absent")?;
                let flags = if destination.exists {
                    0
                } else {
                    libc::RENAME_NOREPLACE
                };
                match execution {
                    EntryExecution::Guarded(guard) => guard.renameat2(
                        &source.parent,
                        source.object.as_ref().ok_or("rename identity absent")?,
                        &source.leaf,
                        &destination.parent,
                        destination.object.as_ref(),
                        &destination.leaf,
                        flags as i32,
                    ),
                    EntryExecution::ReadWritePrivateTmp(_) => notify::checked(libc::syscall(
                        libc::SYS_renameat2,
                        source.parent.as_raw_fd(),
                        source.leaf.as_ptr(),
                        destination.parent.as_raw_fd(),
                        destination.leaf.as_ptr(),
                        flags,
                    )
                        as i32),
                }
            }
        }
    };
    drop(private_tmp);
    let error = effect.as_ref().err();
    let (result, outcome) = if error.is_some() {
        (FsResult::Failed, "failed")
    } else if number == libc::SYS_openat {
        // SAFETY: The successful open returned a fresh descriptor; ownership transfers exactly once.
        let descriptor = unsafe {
            OwnedFd::from_raw_fd(
                *effect
                    .as_ref()
                    .map_err(|error| io::Error::other(error.to_string()))?,
            )
        };
        if let Err(error) = notify::inject(
            listener,
            request.id,
            descriptor.as_raw_fd(),
            request.data.args[2] as i32 & libc::O_CLOEXEC != 0,
        ) {
            for (path, operation, request_id) in &permitted {
                kept(engine.record(
                    governed,
                    &principal,
                    request_id,
                    &Outcome::Fs {
                        path: Path::new(path.reported().as_ref()),
                        operation: *operation,
                        result: FsResult::Indeterminate,
                    },
                ))?;
            }
            return Err(error.into());
        }
        audit.allowed = true;
        (FsResult::DescriptorIssued, "descriptor_issued")
    } else {
        (FsResult::Completed, "completed")
    };
    for (index, (path, operation, request_id)) in permitted.into_iter().enumerate() {
        // The first rename check authorizes the source mutation. Keep that check, but
        // report one completed move on the destination, as the Shell adapter does.
        // Select the check by role/order: source and destination can name the same path.
        if rename && index == 0 && matches!(result, FsResult::Completed) {
            continue;
        }
        if matches!(result, FsResult::DescriptorIssued | FsResult::Completed) {
            super::fault::at("outcome")?;
        }
        kept(engine.record(
            governed,
            &principal,
            &request_id,
            &Outcome::Fs {
                path: Path::new(path.reported().as_ref()),
                operation,
                result,
            },
        ))?;
    }
    if number != libc::SYS_openat || error.is_some() {
        audit.allowed = error.is_none();
        if let Some(error) = error {
            audit.refused(error);
        }
    }
    if let EntryExecution::Guarded(guard) = execution {
        guard.check()?;
    }
    let errno = error.and_then(io::Error::raw_os_error);
    if number != libc::SYS_openat || error.is_some() {
        notify::reply(listener, request.id, errno.unwrap_or(0))?;
    }
    Ok(json!({"decisions":decisions, "outcome":outcome, "broker_errno":errno}))
}

#[cfg(test)]
mod path_tests {
    use super::*;
    use std::os::unix::fs::symlink;
    fn request(directory: i32) -> notify::Request {
        let mut request = notify::Request {
            pid: std::process::id(),
            ..Default::default()
        };
        request.data.args[0] = directory as u64;
        request
    }
    fn root(path: &Path) -> OwnedFd {
        openat2(
            libc::AT_FDCWD,
            path.as_os_str().as_bytes(),
            (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            0,
            NO_LINKS,
        )
        .unwrap()
    }
    fn bytes(fd: &OwnedFd) -> Vec<u8> {
        std::fs::read(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap()
    }
    #[test]
    fn absolute_link_targets_and_parent_components_stay_in_the_captured_root() {
        let fixture = tempfile::tempdir().unwrap();
        std::fs::create_dir(fixture.path().join("directory")).unwrap();
        std::fs::write(fixture.path().join("file"), b"captured").unwrap();
        symlink("/directory/../file", fixture.path().join("link")).unwrap();
        let root = root(fixture.path());
        for path in ["/link", "/directory/../../file", "/directory/../link"] {
            let resolved = RequestPath::new(
                root.as_raw_fd(),
                &request(libc::AT_FDCWD),
                Path::new(path),
                0,
            )
            .unwrap();
            assert_eq!(bytes(&resolved.pin(libc::O_RDONLY).unwrap()), b"captured");
        }
        let outside = RequestPath::new(
            root.as_raw_fd(),
            &request(libc::AT_FDCWD),
            Path::new("/../../etc/passwd"),
            0,
        )
        .unwrap();
        assert_eq!(
            outside.pin(0).unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
    }
    #[test]
    fn directory_relative_links_and_parent_components_resolve() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("directory");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(fixture.path().join("file"), b"relative").unwrap();
        symlink("../file", directory.join("link")).unwrap();
        let root = root(Path::new("/"));
        let directory = self::root(&directory);
        for path in ["../file", "link", "./../directory/link"] {
            let resolved = RequestPath::new(
                root.as_raw_fd(),
                &request(directory.as_raw_fd()),
                Path::new(path),
                0,
            )
            .unwrap();
            assert_eq!(bytes(&resolved.pin(0).unwrap()), b"relative");
        }
    }
    #[test]
    fn path_only_nofollow_keeps_the_link_identity() {
        let fixture = tempfile::tempdir().unwrap();
        std::fs::write(fixture.path().join("file"), b"contents").unwrap();
        symlink("file", fixture.path().join("link")).unwrap();
        let root = root(fixture.path());
        let resolved = RequestPath::new(
            root.as_raw_fd(),
            &request(libc::AT_FDCWD),
            Path::new("/link"),
            0,
        )
        .unwrap();
        let link = resolved.pin(libc::O_PATH | libc::O_NOFOLLOW).unwrap();
        // SAFETY: Zero is a valid initial representation of this integer-only C output structure.
        let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
        // SAFETY: The descriptor is borrowed from a live owner and the output structure is writable.
        notify::checked(unsafe { libc::fstat(link.as_raw_fd(), &mut stat) }).unwrap();
        assert_eq!(stat.st_mode & libc::S_IFMT, libc::S_IFLNK);
        assert_eq!(
            operations((libc::O_PATH | libc::O_TRUNC | libc::O_WRONLY) as u64),
            Some(vec![FsOperation::ReadMetadata])
        );
        assert_eq!(
            operations((libc::O_RDONLY | libc::O_CLOEXEC | KERNEL_LARGEFILE) as u64),
            Some(vec![FsOperation::ReadContent])
        );
        assert_eq!(
            operations((libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC) as u64),
            Some(vec![FsOperation::WriteContent])
        );
        assert_eq!(
            operations((libc::O_RDWR | libc::O_CLOEXEC) as u64),
            Some(vec![FsOperation::ReadContent, FsOperation::WriteContent])
        );
        assert_eq!(operations((libc::O_RDONLY | libc::O_DIRECT) as u64), None);
        assert_eq!(operations((libc::O_RDWR | libc::O_TMPFILE) as u64), None);
    }
    #[test]
    fn magic_links_are_refused_and_a_pinned_target_survives_replacement() {
        let fixture = tempfile::tempdir().unwrap();
        let file = fixture.path().join("file");
        std::fs::write(&file, b"approved").unwrap();
        let root = root(Path::new("/"));
        let resolved =
            RequestPath::new(root.as_raw_fd(), &request(libc::AT_FDCWD), &file, 0).unwrap();
        let pinned = resolved.pin(0).unwrap();
        let magic = PathBuf::from(format!("/proc/self/fd/{}", pinned.as_raw_fd()));
        let resolved =
            RequestPath::new(root.as_raw_fd(), &request(libc::AT_FDCWD), &magic, 0).unwrap();
        assert_eq!(
            resolved.pin(0).unwrap_err().raw_os_error(),
            Some(libc::ELOOP)
        );
        std::fs::rename(&file, fixture.path().join("old")).unwrap();
        std::fs::write(&file, b"replacement").unwrap();
        assert_eq!(bytes(&pinned), b"approved");
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    fn allowed() -> policy::Decision {
        let engine = crate::test_support::open_policy(vec![policy::Policy {
            origin: "cache.dw".into(),
            text: "permit(principal, action, resource);".into(),
        }]);
        let resolver = PathResolver::over([PathBuf::from("/")]).unwrap();
        let path = resolver
            .approve_virtual(Path::new("/usr/lib/cached.so"))
            .unwrap();
        let (decision, _) = engine.decide(
            &GovernedBox::assigned("cache-test"),
            &Principal::agent(),
            &Request::Fs {
                path: &path,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        decision
    }

    fn grant(generation: u64, policy_hash: &str) -> policy::RuntimeCacheGrant {
        policy::RuntimeCacheGrant {
            generation,
            policy_hash: policy_hash.to_string(),
        }
    }

    #[test]
    fn entries_match_only_their_object_operation_path_and_epoch() {
        let cache = RoRuntimeCache::default();
        let decision = allowed();
        let read = FsOperation::ReadContent;
        assert!(cache.lookup(Some(1), (1, 2), read, "/usr/lib/a").is_none());
        cache.insert(
            Some(1),
            &grant(1, "h1"),
            (1, 2),
            read,
            "/usr/lib/a",
            decision.clone(),
        );
        assert!(cache.lookup(Some(1), (1, 2), read, "/usr/lib/a").is_some());
        assert!(cache.lookup(None, (1, 2), read, "/usr/lib/a").is_none());
        cache.insert(
            Some(1),
            &grant(1, "h1"),
            (1, 2),
            read,
            "/usr/lib/a",
            decision.clone(),
        );
        assert!(
            cache
                .lookup(Some(1), (1, 2), FsOperation::Enumerate, "/usr/lib/a")
                .is_none()
        );
        assert!(cache.lookup(Some(1), (1, 3), read, "/usr/lib/a").is_none());
        assert!(cache.lookup(Some(1), (1, 2), read, "/usr/lib/b").is_none());
        // A newer remote generation empties the stale epoch.
        assert!(cache.lookup(Some(2), (1, 2), read, "/usr/lib/a").is_none());
        assert_eq!(cache.len(), 0);
        // A grant for another epoch replaces every entry of the previous one.
        cache.insert(
            Some(2),
            &grant(2, "h2"),
            (1, 2),
            read,
            "/usr/lib/a",
            decision.clone(),
        );
        cache.insert(
            Some(3),
            &grant(3, "h3"),
            (4, 5),
            read,
            "/usr/lib/c",
            decision.clone(),
        );
        // A late response from an older generation must not replace or evict the current epoch.
        cache.insert(
            Some(3),
            &grant(2, "h2"),
            (9, 9),
            read,
            "/usr/lib/stale",
            decision.clone(),
        );
        assert_eq!(cache.len(), 1);
        assert!(cache.lookup(Some(3), (1, 2), read, "/usr/lib/a").is_none());
        assert!(
            cache
                .lookup(Some(3), (9, 9), read, "/usr/lib/stale")
                .is_none()
        );
        assert!(cache.lookup(Some(3), (4, 5), read, "/usr/lib/c").is_some());
    }

    #[test]
    fn a_full_cache_starts_over_instead_of_growing() {
        let cache = RoRuntimeCache::default();
        let decision = allowed();
        let epoch = grant(1, "h");
        for inode in 0..RO_RUNTIME_CACHE_CAPACITY as u64 {
            cache.insert(
                Some(1),
                &epoch,
                (1, inode),
                FsOperation::ReadContent,
                "/usr/lib/x",
                decision.clone(),
            );
        }
        assert_eq!(cache.len(), RO_RUNTIME_CACHE_CAPACITY);
        cache.insert(
            Some(1),
            &epoch,
            (2, 0),
            FsOperation::ReadContent,
            "/usr/lib/y",
            decision,
        );
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn residency_suspended_locks_out_ro_runtime_cache_lookup() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf);
                        let resp = serde_json::to_string(&dbox_proto::HeartbeatResponse {
                            ok: true,
                            server_ts_ns: 1,
                            current_generation: 1,
                            control: Some(dbox_proto::HeartbeatControlDirective {
                                desired_execution_state: policy::AgentExecutionState::Suspended,
                                fence_seq: 1,
                                workspace_mode: dbox_proto::WorkspacePlaneMode::EnteringPrivate,
                            }),
                        })
                        .expect("serialize");
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                            resp.len()
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut cfg = policy::RemoteGrimselConfig::new(format!("http://{addr}"), "a", "ws");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !engine.is_residency_suspended() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(engine.is_residency_suspended());

        let cache = RoRuntimeCache::default();
        cache.insert(
            Some(1),
            &grant(1, "h"),
            (10, 20),
            FsOperation::ReadContent,
            "/usr/lib/libc.so",
            allowed(),
        );
        assert!(
            lookup_ro_runtime_cache(
                &engine,
                Some(&cache),
                Some((10, 20)),
                FsOperation::ReadContent,
                "/usr/lib/libc.so",
            )
            .is_err(),
            "suspended engine must refuse cached ro_runtime reuse"
        );

        engine.shutdown_remote();
        stop.store(true, Ordering::Release);
        let _ = server.join();
    }

    #[test]
    fn only_plain_read_only_opens_of_files_and_directories_are_cacheable() {
        // SAFETY: Zero is a valid representation of this integer-only C structure.
        let mut file = unsafe { std::mem::zeroed::<libc::stat>() };
        file.st_mode = libc::S_IFREG;
        file.st_dev = 7;
        file.st_ino = 9;
        let read = [FsOperation::ReadContent];
        assert_eq!(
            cacheable_read(false, libc::O_RDONLY, &read, &file),
            Some((7, 9))
        );
        assert_eq!(
            cacheable_read(false, libc::O_RDONLY | libc::O_CLOEXEC, &read, &file),
            Some((7, 9))
        );
        for flags in [
            libc::O_WRONLY,
            libc::O_RDWR,
            libc::O_RDONLY | libc::O_TRUNC,
            libc::O_RDONLY | libc::O_APPEND,
            libc::O_RDONLY | libc::O_CREAT,
            libc::O_PATH,
        ] {
            assert_eq!(
                cacheable_read(false, flags, &read, &file),
                None,
                "{flags:o}"
            );
        }
        assert_eq!(cacheable_read(true, libc::O_RDONLY, &read, &file), None);
        assert_eq!(
            cacheable_read(
                false,
                libc::O_RDWR,
                &[FsOperation::ReadContent, FsOperation::WriteContent],
                &file
            ),
            None
        );
        let mut directory = file;
        directory.st_mode = libc::S_IFDIR;
        assert!(
            cacheable_read(
                false,
                libc::O_RDONLY | libc::O_DIRECTORY,
                &[FsOperation::Enumerate],
                &directory
            )
            .is_some()
        );
        let mut device = file;
        device.st_mode = libc::S_IFCHR;
        assert_eq!(cacheable_read(false, libc::O_RDONLY, &read, &device), None);
    }
}

#[cfg(test)]
#[path = "outcome_tests.rs"]
mod outcome_tests;
