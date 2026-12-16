//! Adapter from the policy facade to Monty's OS-call suspension seam.
//!
//! | | Shell adapter | this adapter |
//! |---|---|---|
//! | what arrives | `EffectAttempt` (the Shell already resolved it) | `OsFunctionCall` (a caller's spelling) |
//! | 1. classify | the granular `FsOperation` | `classify`, which also resolves the path |
//! | 2. decide | `PolicyEngine::decide` | `PolicyEngine::decide` |
//! | 3. permit or refuse | `Ok(EffectPermit)` / `Err(PermissionDenied)` | `Ok(ScriptPermit)` / `Err(ScriptRefusal)` |
//! | report | `EffectPermit::record_outcome` | [`ScriptPermit::record`] |
//! | unmapped input | denied | denied — and a *compile* error, see `classify` |
//!
//! [`Mediated`]: https://docs.rs/strands-shell

use std::path::{Path, PathBuf};

use monty_types::{ExcType, FileMode, MontyException, OsFunctionCall};

use crate::GovernedBox;
use crate::outcome::FsResult;
use crate::path::{ApprovedPath, normalize_virtual};
use crate::request::FsOperation;
use crate::{Decision, Outcome, PolicyEngine, Principal, Request, RequestId};

/// Binds one policy and Script principal to Monty's OS-call seam.
pub struct ScriptPolicyInterceptor<'p> {
    policy: &'p PolicyEngine,
    principal: Principal,
    /// Integration metadata for the box this boundary serves.
    governed: GovernedBox,
    /// The operator home a reported path is abbreviated against, when there is one.
    ///
    /// **Both interpreters must report the SAME spelling, or a rule cannot be authored.** The Shell
    /// reports `~/<relative>`; without this, a Python `fs:*` request carried the host path, so one
    /// `context.input.path` meant two different things depending on which alias served the request.
    /// That is fail-closed for a `permit` and **fail-open for a `forbid`**: a
    /// `forbid fs:read when path like "~/.ssh/*"` matched through `bin/zsh` and matched nothing
    /// through `bin/python3`.
    home: Option<std::path::PathBuf>,
}

/// One admitted Monty OS call, and the resolved identity it was admitted for.
#[must_use = "an admitted effect must report its outcome, or history loses it"]
#[derive(Debug)]
pub struct ScriptPermit<'p> {
    policy: &'p PolicyEngine,
    principal: Principal,
    /// Integration metadata for the box this boundary serves.
    governed: GovernedBox,
    admitted: Admitted,
    request_id: Option<RequestId>,
    source_move_id: Option<RequestId>,
    source_read_id: Option<RequestId>,
    removal_id: Option<RequestId>,
    /// Whether an outcome has been submitted, so `Drop` does not submit a second one.
    reported: bool,
}

/// What a permit remembers in order to record history.
#[derive(Debug)]
enum Admitted {
    /// A filesystem effect, against the path that was admitted.
    Filesystem {
        path: ApprovedPath,
        operation: FsOperation,
    },
    /// A rename whose source also owes its read outcome, and its move outcome when the rename fails.
    Rename {
        source_read_path: ApprovedPath,
        target_path: ApprovedPath,
        destination_removal: Option<FsOperation>,
    },
    /// A call with no resource a rule can name: a clock read, entropy, or a sleep.
    Ungoverned,
}

impl<'p> ScriptPolicyInterceptor<'p> {
    /// Bind a policy and principal to the seam.
    pub fn new(policy: &'p PolicyEngine, principal: Principal, governed: GovernedBox) -> Self {
        Self {
            policy,
            principal,
            governed,
            home: None,
        }
    }

    /// Report every path under `home` as `~/<relative>`, matching the Shell adapter.
    ///
    /// **Consuming, and both adapters must agree.** A path attribute whose spelling depends on which
    /// interpreter served the request cannot be authored against, and the asymmetry is fail-open for
    /// a `forbid`.
    #[must_use]
    pub fn reporting_under(mut self, home: impl Into<std::path::PathBuf>) -> Self {
        self.home = Some(home.into());
        self
    }

    /// Admit one suspended OS call.
    pub fn admit(&self, call: &OsFunctionCall) -> Result<ScriptPermit<'p>, ScriptRefusal> {
        let admitted = Self::classify(call, self.home.as_deref())
            .ok_or_else(|| ScriptRefusal::Unsupported(call.on_no_handler()))?;

        let admission = match &admitted {
            Admitted::Filesystem { path, operation } => self.policy.admit(
                &self.governed,
                &self.principal,
                &Request::Fs {
                    path,
                    operation: *operation,
                },
            ),
            Admitted::Rename { .. } => unreachable!("rename is admitted through admit_rename"),
            // The one kind admitted with no decision. See `Admitted::Ungoverned`.
            Admitted::Ungoverned => return Ok(self.permit(admitted, None)),
        };

        let request_id = admission.map_err(ScriptRefusal::Denied)?;
        Ok(self.permit(admitted, Some(request_id)))
    }

    /// The spelling a decision names for `path`.
    #[must_use]
    pub fn reported(&self, path: &str) -> String {
        resolve(path, self.home.as_deref()).reported().into_owned()
    }

    /// Issue a permit for an already-authorized effect.
    fn permit(&self, admitted: Admitted, request_id: Option<RequestId>) -> ScriptPermit<'p> {
        ScriptPermit {
            policy: self.policy,
            principal: self.principal.clone(),
            governed: self.governed.clone(),
            admitted,
            request_id,
            source_move_id: None,
            source_read_id: None,
            removal_id: None,
            reported: false,
        }
    }

    /// Resolve a call into the identity and verbs policy judges it under.
    fn classify(call: &OsFunctionCall, home: Option<&std::path::Path>) -> Option<Admitted> {
        let fs = |path: &str, operation| {
            Some(Admitted::Filesystem {
                path: resolve(path, home),
                operation,
            })
        };

        match call {
            // --- content reads ---
            OsFunctionCall::ReadText(p) | OsFunctionCall::ReadBytes(p) => {
                fs(p.as_str(), FsOperation::ReadContent)
            }

            // --- metadata reads ---
            //
            // `Stat` is metadata, not content: it is `read_metadata`, not
            // `read_content`. Upstream's glue maps it alongside content reads, which
            // makes an `fs:stat`-shaped rule permit `exists()` while refusing
            // `stat()`. Metadata is the enumeration channel and gets its own
            // operation so a rule can allow probing layout without disclosing bytes.
            //
            // `IsSymlink` answers a question about the link itself, without following
            // it. The vocabulary does not separate follow from no-follow — it starts
            // coarse — so every probe is one `read_metadata`.
            OsFunctionCall::Stat(p)
            | OsFunctionCall::Exists(p)
            | OsFunctionCall::IsFile(p)
            | OsFunctionCall::IsDir(p)
            | OsFunctionCall::IsSymlink(p) => fs(p.as_str(), FsOperation::ReadMetadata),

            // `resolve()` / `absolute()` perform no I/O — they are lexical path
            // arithmetic — but they answer a question about the namespace, so they are
            // metadata reads rather than content reads.
            OsFunctionCall::Resolve(p) | OsFunctionCall::Absolute(p) => {
                fs(p.as_str(), FsOperation::ReadMetadata)
            }

            // --- enumeration ---
            OsFunctionCall::Iterdir(p) => fs(p.as_str(), FsOperation::Enumerate),

            // --- content writes ---
            //
            // Writes, appends, and creating opens are one `write_content`: the
            // vocabulary does not separate create from truncate.
            OsFunctionCall::WriteText(a) => fs(a.path.as_str(), FsOperation::WriteContent),
            OsFunctionCall::WriteBytes(a) => fs(a.path.as_str(), FsOperation::WriteContent),
            OsFunctionCall::AppendText(a) => fs(a.path.as_str(), FsOperation::WriteContent),
            OsFunctionCall::AppendBytes(a) => fs(a.path.as_str(), FsOperation::WriteContent),

            // `open()` is judged by its mode, and a read-write mode grants both
            // capabilities, so it is admitted as the write it is: authorizing it as a
            // read would disclose a mutation under a read-only permit.
            OsFunctionCall::Open(a) => fs(a.path.as_str(), open_effect(a.mode)),

            // --- namespace mutation ---
            //
            // `Mkdir` names one path, so one decision covers it. `parents=True` does
            // not: it creates every missing ancestor, and admitting the leaf would let
            // a host doing the natural `create_dir_all(permit.path())` create
            // `/w/a` and `/w/a/b` with no decision at all. Refusing is the only
            // fail-closed answer available here, because `ScriptPermit` carries no way
            // to tell the caller "this one, but not recursively" — an obligation the
            // API cannot express is not an obligation.
            //
            // A script wanting a tree should create each level, which yields one
            // decision per directory. Admitting the whole walk would need a pair-style
            // attempt carrying every path, which the policy vocabulary does not have.
            OsFunctionCall::Mkdir(a) if a.parents => None,
            OsFunctionCall::Mkdir(a) => fs(a.path.as_str(), FsOperation::CreateDir),
            // Unlinking acts on the name, not on whatever it points at, so removing a
            // file and removing a directory stay distinct verbs.
            OsFunctionCall::Unlink(p) => fs(p.as_str(), FsOperation::RemoveFile),
            OsFunctionCall::Rmdir(p) => fs(p.as_str(), FsOperation::RemoveDir),

            // A rename has two identities and permission to move the source does not
            // carry permission to create the target. The caller admits each side, so
            // the pair is not classified here — see
            // [`ScriptPolicyInterceptor::admit_rename`].
            OsFunctionCall::Rename(_) => None,

            // --- environment ---
            //
            // `os.getenv("X")` and `os.environ` are **REFUSED**, not authorized.
            //
            // There is no `env:read` action in `policy/schema/actions.cedarschema`, so
            // there is no way to say "may read the environment" — and the obvious
            // workaround is unsound. Authorizing it as a read of a synthetic path like
            // `/<env>/X` fails because a script can *spell* that path:
            // `normalize_virtual_path("/<env>/X")` returns it unchanged, so one name
            // would cover two different effects. A rule meant for environment variables
            // would silently also permit a file read, and a broad `fs:read` rule would
            // silently permit reading the whole environment. Two effects sharing one
            // name is exactly the confusion an allowlist exists to prevent.
            //
            // Refusing is the fail-closed answer while the vocabulary is missing, and it
            // matters here specifically: the box projects credential *phantoms* into the
            // workload's environment (`box/src/boundary.rs`, `project_credentials`), so
            // "who may read the environment" is a real authorization question and not
            // one to answer by accident. The phantoms are not the secrets — the proxy
            // swaps them back at the boundary — but binding names and phantom values
            // are still not free to hand out.
            //
            // The fix is a schema addition (an `env:read` action over a variable-name
            // resource), after which this becomes an ordinary `fs`-style arm. Until then
            // a script that needs a value should be given it as a `MontyRun` input.
            // Pinned by `an_environment_read_is_refused_while_the_schema_cannot_name_it`.
            OsFunctionCall::Getenv(_) | OsFunctionCall::GetEnviron => None,

            // --- not governed ---
            OsFunctionCall::DateToday
            | OsFunctionCall::DateTimeNow(_)
            | OsFunctionCall::Time(_)
            | OsFunctionCall::Urandom(_)
            | OsFunctionCall::Sleep(_)
            | OsFunctionCall::SystemSleep(_)
            | OsFunctionCall::AsyncSleep(_)
            | OsFunctionCall::AsyncSystemSleep(_) => Some(Admitted::Ungoverned),
            // No catch-all arm, deliberately. `OsFunctionCall` is not `non_exhaustive`,
            // so this match is exhaustive and a variant added upstream is a *compile
            // error* here rather than a runtime denial. That is stronger than failing
            // closed: the new operation cannot reach a build at all until someone
            // states what it is. If upstream ever marks the enum `non_exhaustive`, add
            // `_ => None` — denied — and not a permissive default.
        }
    }

    /// Admit a rename, whose source content and two identities are authorized separately.
    ///
    /// `bound_at` answers what the rename replaces at the destination it is given, and the caller
    /// reads it only at a destination its floor approved.
    pub fn admit_rename(
        &self,
        call: &OsFunctionCall,
        bound_at: impl FnOnce(&Path) -> RenameDestination,
    ) -> Result<(PathBuf, PathBuf, ScriptPermit<'p>), ScriptRefusal> {
        let OsFunctionCall::Rename(args) = call else {
            return Err(ScriptRefusal::Unsupported(call.on_no_handler()));
        };

        let home = self.home.as_deref();
        let source = resolve(args.src.as_str(), home);
        let destination = resolve(args.dst.as_str(), home);

        let mut destination_removal = None;
        let admitted = self
            .policy
            .admit_fs_pair(
                &self.governed,
                &self.principal,
                &source,
                &destination,
                FsOperation::Rename,
                |dest_path| {
                    let removal = bound_at(dest_path).removal();
                    destination_removal = removal;
                    removal
                },
            )
            .map_err(|refusal| ScriptRefusal::Denied(refusal.decision))?;

        let permit = ScriptPermit {
            policy: self.policy,
            principal: self.principal.clone(),
            governed: self.governed.clone(),
            admitted: Admitted::Rename {
                source_read_path: source.clone(),
                target_path: destination.clone(),
                destination_removal,
            },
            request_id: Some(admitted.destination_id),
            source_move_id: Some(admitted.source_move_id),
            source_read_id: Some(admitted.source_read_id),
            removal_id: admitted.removal_id,
            reported: false,
        };
        Ok((
            source.as_path().to_path_buf(),
            destination.as_path().to_path_buf(),
            permit,
        ))
    }
}

/// What a rename finds bound at its destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameDestination {
    /// No name is bound, so the rename removes nothing.
    Unbound,
    /// A file, symlink, or other non-directory is bound.
    File,
    /// A directory is bound.
    Directory,
}

impl RenameDestination {
    /// Read what is bound at `path` without following a final symlink.
    ///
    /// An error other than not-found reports a file, so the removal leg is raised.
    #[must_use]
    pub fn bound_at(path: &Path) -> Self {
        match std::fs::symlink_metadata(path) {
            Ok(bound) if bound.is_dir() => Self::Directory,
            Ok(_) => Self::File,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::Unbound,
            Err(_) => Self::File,
        }
    }

    fn removal(self) -> Option<FsOperation> {
        match self {
            Self::Unbound => None,
            Self::File => Some(FsOperation::RemoveFile),
            Self::Directory => Some(FsOperation::RemoveDir),
        }
    }
}

/// Why a call was not admitted.
#[derive(Debug, Clone)]
pub enum ScriptRefusal {
    /// The call is not one this adapter admits.
    Unsupported(MontyException),
    /// Policy refused the effect.
    Denied(Decision),
}

impl ScriptRefusal {
    /// The `PermissionError` a script receives when this adapter renders the refusal itself.
    #[must_use]
    pub fn into_exception(self) -> MontyException {
        match self {
            Self::Unsupported(exception) => exception,
            Self::Denied(decision) => {
                MontyException::new(ExcType::PermissionError, Some(decision.to_string()))
            }
        }
    }
}

impl ScriptPermit<'_> {
    /// The resolved **virtual** path this effect was admitted for.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match &self.admitted {
            Admitted::Filesystem { path, .. } => Some(path.as_path()),
            Admitted::Rename { target_path, .. } => Some(target_path.as_path()),
            Admitted::Ungoverned => None,
        }
    }

    /// Report how the effect ended, submitting it as history.
    pub fn record(mut self, result: FsResult) -> Result<(), crate::PolicyError> {
        // Claim the report before submitting, so the `Drop` below does not submit a
        // second, contradictory outcome for the same effect.
        self.reported = true;
        self.submit(result)
    }

    fn record_fs_outcome(
        &self,
        request_id: &RequestId,
        path: &ApprovedPath,
        operation: FsOperation,
        result: FsResult,
    ) -> Result<(), crate::PolicyError> {
        let reported = path.reported();
        self.policy.record(
            &self.governed,
            &self.principal,
            request_id,
            &Outcome::Fs {
                path: std::path::Path::new(reported.as_ref()),
                operation,
                result,
            },
        )
    }

    /// Submit one outcome as history.
    fn submit(&self, result: FsResult) -> Result<(), crate::PolicyError> {
        let Some(request_id) = self.request_id.as_ref() else {
            // Ungoverned calls never submitted a policy request.
            return Ok(());
        };
        match &self.admitted {
            Admitted::Filesystem { path, operation } => {
                let recorded = self.record_fs_outcome(request_id, path, *operation, result);
                if matches!(result, FsResult::DescriptorIssued) {
                    self.policy.discard_in_flight(request_id);
                }
                recorded
            }
            Admitted::Rename {
                source_read_path,
                target_path,
                destination_removal,
            } => {
                let mut first_err: Option<crate::PolicyError> = None;
                let mut record_step = |step: Result<(), crate::PolicyError>| {
                    if let Err(err) = step
                        && first_err.is_none()
                    {
                        first_err = Some(err);
                    }
                };
                if let Some(source_read_id) = &self.source_read_id {
                    record_step(self.record_fs_outcome(
                        source_read_id,
                        source_read_path,
                        FsOperation::ReadContent,
                        result,
                    ));
                }
                // **A failed rename records `::error` against the source's move as well.** A
                // completed rename reports one move, on the destination, as the Shell and the
                // native broker do, so the source move stays request-only on success.
                if result.response_result().is_none()
                    && let Some(source_move_id) = &self.source_move_id
                {
                    record_step(self.record_fs_outcome(
                        source_move_id,
                        source_read_path,
                        FsOperation::Rename,
                        result,
                    ));
                }
                if let Some((removal, removal_id)) =
                    destination_removal.as_ref().zip(self.removal_id.as_ref())
                {
                    record_step(self.record_fs_outcome(removal_id, target_path, *removal, result));
                }
                record_step(self.record_fs_outcome(
                    request_id,
                    target_path,
                    FsOperation::Rename,
                    result,
                ));
                if let Some(source_move_id) = &self.source_move_id {
                    self.policy.discard_in_flight(source_move_id);
                }
                match first_err {
                    Some(err) => Err(err),
                    None => Ok(()),
                }
            }
            // Nothing to report: an ungoverned call has no filesystem identity.
            Admitted::Ungoverned => Ok(()),
        }
    }
}

impl Drop for ScriptPermit<'_> {
    /// Record an admitted effect whose outcome was never reported.
    fn drop(&mut self) {
        if !self.reported && self.submit(FsResult::Indeterminate).is_err() {
            diagnostics::diag!(P0301, "policy outcome recording was not confirmed");
        }
    }
}

/// The path policy decides on, normalized so `.` and `..` cannot alias it.
///
/// This is the approval, and it is deliberately lexical. A script path lives in the
/// interpreter's **virtual** namespace, so `std::fs::canonicalize` would answer about a
/// different namespace. The normalizer is shared with
/// [`PathResolver::approve_virtual`](crate::PathResolver::approve_virtual), so the two
/// cannot drift.
///
/// It follows no symlink. The crate's `AGENTS.md` records that gap and names the two
/// directions it runs in; the host compares its own canonical result against this value
/// and refuses a difference.
fn resolve(path: &str, home: Option<&std::path::Path>) -> ApprovedPath {
    ApprovedPath::under_home(normalize_virtual(path), home)
}

/// The operation an `open()` mode performs. Every writing mode — write, append, and
/// `r+` update — is one `write_content`.
fn open_effect(mode: FileMode) -> FsOperation {
    match mode {
        FileMode::Read(_) => FsOperation::ReadContent,
        FileMode::Write(_)
        | FileMode::WriteUpdate(_)
        | FileMode::Append(_)
        | FileMode::AppendUpdate(_)
        | FileMode::ReadUpdate(_) => FsOperation::WriteContent,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use dogwood_local_engine::fault_injection::{FaultInjector, FaultPoint};
    use monty_types::{MontyPath, PathStringDataArgs};

    use super::*;
    use crate::Policy;
    use crate::rerun;

    const WARNING: &str = "policy: warning[P0301]: policy outcome recording was not confirmed";

    struct ReleaseOnDrop(Arc<FaultInjector>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    fn sources() -> Vec<Policy> {
        vec![Policy {
            origin: PathBuf::from("script-store-faults.dw"),
            text: r#"permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);"#
                .to_string(),
        }]
    }

    fn write_text(path: &Path, data: &str) -> OsFunctionCall {
        OsFunctionCall::WriteText(PathStringDataArgs {
            path: MontyPath::new(path.to_str().expect("utf-8 path").to_string()),
            data: data.to_string(),
        })
    }

    fn interceptor(policy: &PolicyEngine) -> ScriptPolicyInterceptor<'_> {
        ScriptPolicyInterceptor::new(
            policy,
            Principal::agent(),
            GovernedBox::assigned("test-box"),
        )
    }

    #[test]
    fn a_rename_drop_records_each_uncertain_outcome_with_its_own_leg_id() {
        use crate::adapters::correlation_tests::{assert_pair, events, id};
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let policy = PolicyEngine::open(
            vec![Policy {
                origin: PathBuf::from("rename-correlation.dw"),
                text: r#"
                permit(principal, action == Box::Action::"fs:read", resource);
                permit(principal, action == Box::Action::"fs:move", resource);
                permit(principal, action == Box::Action::"fs:delete", resource);
            "#
                .to_string(),
            }],
            &path,
        )
        .expect("policy opens");
        let call = OsFunctionCall::Rename(monty_types::RenameCallArgs {
            src: MontyPath::new("/work/source".to_string()),
            dst: MontyPath::new("/work/target".to_string()),
        });
        let (_, _, permit) = interceptor(&policy)
            .admit_rename(&call, |_| RenameDestination::File)
            .expect("all rename legs admitted");
        drop(permit);
        drop(policy);
        let events = events(&path);
        assert_eq!(events.len(), 7, "four requests and three existing outcomes");
        assert_pair(&events[1], &events[4]);
        assert_pair(&events[2], &events[5]);
        assert_pair(&events[3], &events[6]);
        assert_eq!(
            events[..4]
                .iter()
                .map(id)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            4
        );
        assert!(
            events[4..].iter().all(|event| id(event) != id(&events[0])),
            "the source mutation remains request-only"
        );
    }

    /// A rename that another rule refuses at the source's read still leaves the source's
    /// `fs:move::request` in history, as a Shell `mv` does, so a rule that watches the source by its
    /// original path fires on the denied attempt.
    #[test]
    fn a_rename_refused_at_the_source_read_still_records_the_source_move_request() {
        use crate::adapters::correlation_tests::events;
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let policy = PolicyEngine::open(
            vec![Policy {
                origin: PathBuf::from("rename-watch.dw"),
                text: r#"
                permit(principal, action, resource);
                @id("no_secret_read")
                forbid(principal, action == Box::Action::"fs:read", resource)
                when { context.input.path == "/work/secret" };
                @id("after_a_secret_move_attempt")
                forbid(principal, action == Box::Action::"fs:write", resource)
                when temporal {
                    formerly within 1h Box::Action::"fs:move"::request{ input.path: "/work/secret" }
                };
            "#
                .to_string(),
            }],
            &path,
        )
        .expect("policy opens");
        let interceptor = interceptor(&policy);
        let call = OsFunctionCall::Rename(monty_types::RenameCallArgs {
            src: MontyPath::new("/work/secret".to_string()),
            dst: MontyPath::new("/work/x".to_string()),
        });
        let write = write_text(Path::new("/work/other"), "data");

        assert!(
            interceptor.admit(&write).is_ok(),
            "no move attempt is in history yet"
        );
        assert!(
            matches!(
                interceptor.admit_rename(&call, |_| RenameDestination::Unbound),
                Err(ScriptRefusal::Denied(_))
            ),
            "the source read is forbidden"
        );
        let Err(denied) = interceptor.admit(&write) else {
            panic!("the watch fires on the refused attempt");
        };
        let denied = denied.into_exception();
        let message = format!("{denied:?}");
        assert!(message.contains("after_a_secret_move_attempt"), "{message}");
        drop(interceptor);
        drop(policy);
        let requests: Vec<(String, String)> = events(&path)
            .into_iter()
            .filter(|event| event.kind() == "request" && event.action() == "fs:move")
            .map(
                |event| match event.field_path(&["input".to_string(), "path".to_string()]) {
                    Some(dogwood_language::Value::String(path)) => {
                        (event.action().to_string(), path.to_string())
                    }
                    other => panic!("a request names its path: {other:?}"),
                },
            )
            .collect();
        assert_eq!(
            requests,
            vec![("fs:move".to_string(), "/work/secret".to_string())],
            "the refused rename leaves the source move request"
        );
    }

    /// A failed rename records `::error` against the source's read and move legs as well as the
    /// destination's, and a completed rename leaves the source move request-only, so a tripwire
    /// counting failed probes of a source sees a `Path.rename` and a count of moves sees one.
    #[test]
    fn a_failed_rename_records_its_errors_against_the_source_and_a_completed_one_does_not() {
        use crate::adapters::correlation_tests::events;
        for (result, kind) in [
            (FsResult::Completed, "response"),
            (FsResult::Failed, "error"),
        ] {
            let history = tempfile::tempdir().expect("history directory");
            let path = history.path().join("dogwood.redb");
            let policy = PolicyEngine::open(
                vec![Policy {
                    origin: PathBuf::from("rename-outcomes.dw"),
                    text: r#"
                    permit(principal, action == Box::Action::"fs:read", resource);
                    permit(principal, action == Box::Action::"fs:move", resource);
                "#
                    .to_string(),
                }],
                &path,
            )
            .expect("policy opens");
            let call = OsFunctionCall::Rename(monty_types::RenameCallArgs {
                src: MontyPath::new("/work/source".to_string()),
                dst: MontyPath::new("/work/target".to_string()),
            });
            let (_, _, permit) = interceptor(&policy)
                .admit_rename(&call, |_| RenameDestination::Unbound)
                .expect("all three rename legs admitted");
            permit.record(result).expect("rename records");
            drop(policy);
            let outcomes: Vec<(String, String, String)> = events(&path)
                .into_iter()
                .filter(|event| event.kind() != "request")
                .map(|event| {
                    let path = match event.field_path(&["input".to_string(), "path".to_string()]) {
                        Some(dogwood_language::Value::String(path)) => path.to_string(),
                        other => panic!("an outcome names its path: {other:?}"),
                    };
                    (event.kind().to_string(), event.action().to_string(), path)
                })
                .collect();
            let expected =
                |action: &str, path: &str| (kind.to_string(), action.to_string(), path.to_string());
            let mut want = vec![expected("fs:read", "/work/source")];
            if kind == "error" {
                want.push(expected("fs:move", "/work/source"));
            }
            want.push(expected("fs:move", "/work/target"));
            assert_eq!(outcomes, want, "{result:?}");
        }
    }

    #[test]
    fn a_slow_store_holds_the_effect_until_decide_returns() {
        let history = tempfile::tempdir().expect("history directory");
        let workspace = tempfile::tempdir().expect("workspace");
        let target = workspace.path().join("held.txt");
        let faults = Arc::new(FaultInjector::new());
        let policy = PolicyEngine::open_with_faults(
            sources(),
            &history.path().join("dogwood.redb"),
            Arc::clone(&faults),
        )
        .expect("policy opens");
        let interceptor = interceptor(&policy);
        let call = write_text(&target, "after the verdict");
        let (performed, effects) = mpsc::channel();

        faults.arm(FaultPoint::AppendBeforeCommit);
        std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(Arc::clone(&faults));
            scope.spawn(|| {
                let permit = interceptor.admit(&call).expect("the write is permitted");
                fs::write(
                    permit.path().expect("a filesystem permit carries its path"),
                    "after the verdict",
                )
                .expect("the effect runs");
                permit
                    .record(FsResult::Completed)
                    .expect("the outcome records");
                performed.send(()).expect("the test is waiting");
            });
            assert!(
                faults.wait_until_reached(Duration::from_secs(30)),
                "the decision must reach the store's append"
            );
            assert!(
                matches!(
                    effects.recv_timeout(Duration::from_millis(200)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ),
                "no verdict may return while the store blocks"
            );
            assert!(
                !target.exists(),
                "the effect must not run before the decision is durable"
            );
            faults.release();
            effects
                .recv_timeout(Duration::from_secs(30))
                .expect("the decision completes once the store resumes");
        });

        assert_eq!(
            fs::read_to_string(&target).expect("the effect ran once the store resumed"),
            "after the verdict"
        );
    }

    #[test]
    fn a_failed_record_returns_the_store_fault_to_the_caller() {
        let history = tempfile::tempdir().expect("history directory");
        let workspace = tempfile::tempdir().expect("workspace");
        let target = workspace.path().join("written.txt");
        let policy = PolicyEngine::open(sources(), &history.path().join("dogwood.redb"))
            .expect("policy opens");
        let interceptor = interceptor(&policy);
        let permit = interceptor
            .admit(&write_text(&target, "kept"))
            .expect("the write is permitted");
        fs::write(
            permit.path().expect("a filesystem permit carries its path"),
            "kept",
        )
        .expect("the effect runs");

        policy.poison_store_for_test();

        let error = permit
            .record(FsResult::Completed)
            .expect_err("a store fault must reach the caller");
        assert!(error.to_string().contains("poisoned"), "{error}");
        let refusal = interceptor
            .admit(&write_text(&target, "again"))
            .expect_err("nothing is admitted after the store fault");
        assert!(
            refusal
                .into_exception()
                .message()
                .unwrap_or_default()
                .ends_with(" because the request could not be evaluated."),
        );
    }

    #[test]
    #[ignore = "runs only as the child process that a_failed_record_warns_once_and_names_no_path starts through rerun::stderr_of"]
    fn two_permits_meet_a_failed_store() {
        let history = tempfile::tempdir().expect("history directory");
        let workspace = tempfile::tempdir().expect("workspace");
        let secret = workspace.path().join("api-key.txt");
        let policy = PolicyEngine::open(sources(), &history.path().join("dogwood.redb"))
            .expect("policy opens");
        let interceptor = interceptor(&policy);
        let reported = interceptor
            .admit(&write_text(&secret, "hunter2"))
            .expect("the first write is permitted");
        let dropped = interceptor
            .admit(&write_text(&secret, "hunter2"))
            .expect("the second write is permitted");

        policy.poison_store_for_test();

        assert!(reported.record(FsResult::Completed).is_err());
        drop(dropped);
    }

    #[test]
    fn a_failed_record_warns_once_and_names_no_path() {
        let stderr = rerun::stderr_of(&rerun::test_name(
            module_path!(),
            "two_permits_meet_a_failed_store",
        ));
        let warnings: Vec<&str> = stderr
            .lines()
            // The adapters' only warning; every other policy line is the engine's own.
            .filter(|line| line.contains("policy outcome recording was not confirmed"))
            .collect();
        assert_eq!(warnings, vec![WARNING], "{stderr}");
        assert!(
            !stderr.contains("api-key") && !stderr.contains("hunter2"),
            "{stderr}"
        );
    }

    #[test]
    fn remote_script_rename_does_not_short_circuit_on_503_or_400_and_cleans_up_leg1() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        // 1. Transient 503 on rename legs: all legs are submitted and buffered, Leg 1 is cleared,
        //    and all 3 legs replay once server recovers.
        let fail_records = Arc::new(AtomicBool::new(true));
        let fail_bg = Arc::clone(&fail_records);
        let grimsel = crate::policy::MockGrimsel::start(move |line, _| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":1,"current_generation":1}"#.to_string(),
                )
            } else if line.starts_with("POST /v1/decide") {
                (
                    "200 OK",
                    r#"{"decision":"allow","ts_ns":1,"request_id":"r","generation":1,"policy_hash":"h"}"#
                        .to_string(),
                )
            } else if fail_bg.load(Ordering::Acquire) {
                ("503 Service Unavailable", "busy".to_string())
            } else {
                (
                    "200 OK",
                    r#"{"recorded":true,"ts_ns":2,"offset":1}"#.to_string(),
                )
            }
        });

        let mut cfg =
            crate::RemoteGrimselConfig::new(grimsel.url(), "agent-script-rename-a", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let policy = PolicyEngine::open_remote(cfg).expect("open remote");
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("from.txt");
        let dst = dir.path().join("to.txt");
        fs::write(&src, "from").expect("write src");
        fs::write(&dst, "to").expect("write dst");
        let interceptor = ScriptPolicyInterceptor::new(
            &policy,
            Principal::agent(),
            GovernedBox::assigned("test-box"),
        )
        .reporting_under(dir.path().to_path_buf());

        let rename_call = OsFunctionCall::Rename(monty_types::RenameCallArgs {
            src: MontyPath::new(src.to_string_lossy().into_owned()),
            dst: MontyPath::new(dst.to_string_lossy().into_owned()),
        });
        let (_, _, permit) = interceptor
            .admit_rename(&rename_call, |_| RenameDestination::File)
            .expect("rename admitted");
        assert_eq!(policy.in_flight_len_for_test(), 4);

        let err = permit
            .record(FsResult::Completed)
            .expect_err("503 must return OutcomeKept");
        assert!(matches!(err, crate::PolicyError::OutcomeKept(_)), "{err:?}");
        assert_eq!(policy.in_flight_len_for_test(), 0);

        fail_records.store(false, Ordering::Release);
        let follow = interceptor
            .admit(&write_text(&dst, "ok"))
            .expect("next admit replays buffered legs");
        follow.record(FsResult::Completed).expect("follow record");
        policy.shutdown_remote();

        let actions: Vec<_> = grimsel
            .requests()
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/record"))
            .filter_map(|(_, body)| body["event"]["action"]["id"].as_str().map(str::to_string))
            .collect();
        assert_eq!(
            actions,
            vec![
                "fs:read",
                "fs:delete",
                "fs:move",
                "fs:read",
                "fs:delete",
                "fs:move",
                "fs:write",
            ]
        );

        // 2. Permanent 400 on first leg: remaining legs still execute, returns Evaluation, Leg 1 cleared.
        let seq = Arc::new(AtomicUsize::new(0));
        let seq_bg = Arc::clone(&seq);
        let grimsel_b = crate::policy::MockGrimsel::start(move |line, _| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":1,"current_generation":1}"#.to_string(),
                )
            } else if line.starts_with("POST /v1/decide") {
                (
                    "200 OK",
                    r#"{"decision":"allow","ts_ns":1,"request_id":"r","generation":1,"policy_hash":"h"}"#
                        .to_string(),
                )
            } else if seq_bg.fetch_add(1, Ordering::AcqRel) == 0 {
                (
                    "400 Bad Request",
                    r#"{"error":{"code":"BAD","message":"bad","details":[]}}"#.to_string(),
                )
            } else {
                (
                    "200 OK",
                    r#"{"recorded":true,"ts_ns":2,"offset":1}"#.to_string(),
                )
            }
        });

        let mut cfg_b =
            crate::RemoteGrimselConfig::new(grimsel_b.url(), "agent-script-rename-b", "team-dev");
        cfg_b.heartbeat_interval = Duration::from_secs(60);
        let policy_b = PolicyEngine::open_remote(cfg_b).expect("open remote");
        let interceptor_b = ScriptPolicyInterceptor::new(
            &policy_b,
            Principal::agent(),
            GovernedBox::assigned("test-box"),
        )
        .reporting_under(dir.path().to_path_buf());
        let (_, _, permit_b) = interceptor_b
            .admit_rename(&rename_call, |_| RenameDestination::File)
            .expect("rename b admitted");
        let err_b = permit_b
            .record(FsResult::Completed)
            .expect_err("400 must fail");
        assert!(
            matches!(err_b, crate::PolicyError::Evaluation(_)),
            "400 must map to Evaluation, got: {err_b:?}"
        );
        assert_eq!(policy_b.in_flight_len_for_test(), 0);
        policy_b.shutdown_remote();

        let actions_b: Vec<_> = grimsel_b
            .requests()
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/record"))
            .filter_map(|(_, body)| body["event"]["action"]["id"].as_str().map(str::to_string))
            .collect();
        assert_eq!(actions_b, vec!["fs:read", "fs:delete", "fs:move"]);
    }

    #[test]
    fn remote_script_open_descriptor_issued_reclaims_in_flight_slots_past_capacity() {
        use std::time::Duration;

        let grimsel = crate::policy::MockGrimsel::start_keep_alive();
        let mut cfg =
            crate::RemoteGrimselConfig::new(grimsel.url(), "agent-script-open", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let policy = PolicyEngine::open_remote(cfg).expect("open remote");

        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("script-opened.txt");
        fs::write(&target, "hello").expect("write target");
        let interceptor = ScriptPolicyInterceptor::new(
            &policy,
            Principal::agent(),
            GovernedBox::assigned("test-box"),
        )
        .reporting_under(dir.path().to_path_buf());

        let open_call = OsFunctionCall::Open(monty_types::OpenCallArgs {
            path: MontyPath::new(target.to_string_lossy().into_owned()),
            mode: FileMode::Read(false),
        });

        for i in 0..4500usize {
            let permit = interceptor
                .admit(&open_call)
                .unwrap_or_else(|err| panic!("script open #{i} unexpectedly refused: {err:?}"));
            permit
                .record(FsResult::DescriptorIssued)
                .unwrap_or_else(|err| panic!("script open #{i} record failed: {err}"));
        }
        assert_eq!(policy.in_flight_len_for_test(), 0);

        let final_permit = interceptor
            .admit(&open_call)
            .expect("4501st script open must succeed");
        final_permit
            .record(FsResult::DescriptorIssued)
            .expect("4501st script open record");
        assert_eq!(policy.in_flight_len_for_test(), 0);
        policy.shutdown_remote();
    }
}
