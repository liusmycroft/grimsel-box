//! Linux commands start without the retired platform opt-ins.

#![cfg(target_os = "linux")]

#[path = "support/bounded_output.rs"]
mod bounded_output;
#[path = "support/fixture.rs"]
mod fixture;

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStringExt;
use std::process::{Command, Output};

const LEGACY_OPT_IN: &str = "EXPERIMENTAL_LINUX_SUPPORT";
const X86_OPT_IN: &str = "EXPERIMENTAL_X86_SUPPORT";

fn command(legacy: Option<&OsStr>, x86: Option<&OsStr>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_strands-box"));
    command
        .env_remove(LEGACY_OPT_IN)
        .env_remove(X86_OPT_IN)
        .args(args);
    if let Some(value) = legacy {
        command.env(LEGACY_OPT_IN, value);
    }
    if let Some(value) = x86 {
        command.env(X86_OPT_IN, value);
    }
    command.output().expect("execute the Box command")
}

fn values() -> Vec<Option<OsString>> {
    vec![
        None,
        Some(OsString::from("")),
        Some(OsString::from("TRUE")),
        Some(OsString::from("true")),
        Some(OsString::from("1")),
        Some(OsString::from("FALSE")),
        Some(OsString::from(" TRUE")),
        Some(OsString::from("TRUE ")),
        Some(OsString::from_vec(vec![0xff])),
    ]
}

#[test]
fn linux_run_validates_configuration_regardless_of_legacy_opt_in() {
    let directory = tempfile::tempdir().expect("create configuration parent");
    let config = directory.path().join("missing-linux-config.toml");
    for value in values() {
        let output = command(
            value.as_deref(),
            None,
            &[
                "run",
                "--config",
                config.to_str().expect("UTF-8 temporary path"),
            ],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("missing-linux-config.toml"), "{stderr}");
        assert!(!stderr.contains(LEGACY_OPT_IN), "{stderr}");
        assert!(!stderr.contains(X86_OPT_IN), "{stderr}");
    }
}

#[test]
fn linux_schema_validates_configuration_regardless_of_legacy_opt_in() {
    let directory = tempfile::tempdir().expect("create output parent");
    let destination = directory.path().join("schema");
    let config = directory.path().join("missing-linux-schema.toml");
    for value in values() {
        let output = command(
            value.as_deref(),
            None,
            &[
                "policy",
                "generate-schema",
                "--config",
                config.to_str().expect("UTF-8 temporary path"),
                "--output-dir",
                destination.to_str().expect("UTF-8 temporary path"),
            ],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("missing-linux-schema.toml"), "{stderr}");
        assert!(!stderr.contains(LEGACY_OPT_IN), "{stderr}");
        assert!(!stderr.contains(X86_OPT_IN), "{stderr}");
        assert!(!destination.exists());
    }
}

#[test]
fn linux_commands_validate_configuration_regardless_of_x86_opt_in() {
    let directory = tempfile::tempdir().expect("create configuration parent");
    let config = directory.path().join("missing-platform-config.toml");
    let destination = directory.path().join("schema");
    let config_text = config.to_str().expect("UTF-8 temporary path");
    let destination_text = destination.to_str().expect("UTF-8 temporary path");
    for value in values() {
        for args in [
            vec!["run", "--config", config_text],
            vec![
                "policy",
                "generate-schema",
                "--config",
                config_text,
                "--output-dir",
                destination_text,
            ],
        ] {
            let output = command(None, value.as_deref(), &args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{stderr}");
            assert!(stderr.contains("missing-platform-config.toml"), "{stderr}");
            assert!(!stderr.contains(X86_OPT_IN), "{stderr}");
            assert!(!destination.exists());
        }
    }
}

#[test]
fn linux_workload_runs_without_startup_opt_ins() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let configured = fixture::Request::with_policy(
        "linux-default-startup",
        "permit(principal, action, resource);",
    )
    .expect();
    let mut command = configured.command_for("/bin/bash");
    command
        .env_remove(LEGACY_OPT_IN)
        .env_remove(X86_OPT_IN)
        .args(["-c", "printf 'linux-startup-ok\n'"]);
    let output = bounded_output::bounded_output(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"linux-startup-ok\n");
}

#[test]
fn linux_help_and_version_remain_available_without_opt_in() {
    for args in [
        &["--help"][..],
        &["--version"][..],
        &["run", "--help"][..],
        &["policy", "generate-schema", "--help"][..],
    ] {
        let output = command(None, None, args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.stdout.is_empty());
    }
}

#[cfg(not(feature = "native-filesystem-policy"))]
#[test]
fn linux_native_policy_without_feature_is_refused_before_state_or_schema_creation() {
    let directory = tempfile::tempdir().expect("create the native-selection fixture");
    let config = directory.path().join("box.toml");
    let state = directory.path().join("state");
    let schema = directory.path().join("schema");
    let config_text = config.to_str().expect("UTF-8 configuration path");
    let schema_text = schema.to_str().expect("UTF-8 schema path");
    for selection in ["", "native-filesystem-policy = false\n"] {
        std::fs::write(
            &config,
            format!(
                "name = \"native-feature-refusal\"\nbox_dir = {state:?}\n\
                 [experimental-features]\nnative-filesystem-policy = true\n\
                 [agent]\ncommand = [\"/bin/true\"]\n{selection}"
            ),
        )
        .expect("write the enabled native policy configuration");
        for args in [
            vec!["run", "--config", config_text],
            vec![
                "policy",
                "generate-schema",
                "--config",
                config_text,
                "--output-dir",
                schema_text,
            ],
        ] {
            let output = command(None, None, &args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success(),
                "native selection without the feature must be refused"
            );
            assert!(
                stderr.contains("experimental feature `native-filesystem-policy` requires"),
                "{stderr}"
            );
            assert!(!state.exists(), "refusal must precede state creation");
            assert!(!schema.exists(), "refusal must precede schema creation");
        }
    }
    std::fs::write(
        &config,
        format!(
            "name = \"native-feature-refusal\"\nbox_dir = {state:?}\n\
             [experimental-features]\nnative-filesystem-policy = false\n"
        ),
    )
    .expect("write the disabled native policy control");
    let output = command(
        None,
        None,
        &[
            "policy",
            "generate-schema",
            "--config",
            config_text,
            "--output-dir",
            schema_text,
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        schema.exists(),
        "the disabled-feature control must generate a schema"
    );
}

#[cfg(all(target_arch = "x86_64", feature = "native-filesystem-policy"))]
#[test]
fn x86_native_policy_validates_configuration_and_requires_loader_capabilities() {
    let directory = tempfile::tempdir().expect("create the native-selection fixture");
    let config = directory.path().join("box.toml");
    let state = directory.path().join("state");
    let schema = directory.path().join("schema");
    let config_text = config.to_str().expect("UTF-8 configuration path");
    let schema_text = schema.to_str().expect("UTF-8 schema path");
    std::fs::write(
        &config,
        format!(
            "name = \"native-x86-selection\"\nbox_dir = {state:?}\n\
             [experimental-features]\nnative-filesystem-policy = true\n\
             [agent]\ncommand = [\"/bin/true\"]\n"
        ),
    )
    .expect("write the enabled native policy configuration");
    let run_output = command(None, None, &["run", "--config", config_text]);
    let stderr = String::from_utf8_lossy(&run_output.stderr);
    assert!(
        !run_output.status.success(),
        "unprivileged x86-64 run without CAP_BPF/CAP_PERFMON must refuse startup"
    );
    assert!(
        stderr.contains("native filesystem interception requires CAP_BPF and CAP_PERFMON"),
        "{stderr}"
    );
    assert!(
        !state.join("private").exists(),
        "capability refusal must precede private state creation"
    );
    let schema_output = command(
        None,
        None,
        &[
            "policy",
            "generate-schema",
            "--config",
            config_text,
            "--output-dir",
            schema_text,
        ],
    );
    assert!(
        schema_output.status.success(),
        "{}",
        String::from_utf8_lossy(&schema_output.stderr)
    );
    assert!(
        schema.exists(),
        "enabled x86-64 native policy must validate and generate a schema"
    );
}

/// A `box.toml` quoting helper.
#[cfg(all(
    any(target_arch = "aarch64", target_arch = "x86_64"),
    feature = "native-filesystem-policy"
))]
fn quoted(path: &std::path::Path) -> String {
    toml::Value::String(path.display().to_string()).to_string()
}

#[cfg(all(
    any(target_arch = "aarch64", target_arch = "x86_64"),
    feature = "native-filesystem-policy"
))]
#[test]
fn explicit_full_mode_refuses_startup_without_the_entry_guard_and_never_falls_back() {
    let directory = tempfile::tempdir().expect("create the full-mode fixture");
    let config = directory.path().join("box.toml");
    let state = directory.path().join("state");
    std::fs::write(
        &config,
        format!(
            "name = \"native-full-mode\"\nbox_dir = {}\n\
             [experimental-features]\nnative-filesystem-policy = true\n\
             native-filesystem-mode = \"full\"\n\
             [agent]\ncommand = [\"/bin/true\"]\n",
            quoted(&state)
        ),
    )
    .expect("write the full-mode configuration");
    let output = command(
        None,
        None,
        &["run", "--config", config.to_str().expect("UTF-8 path")],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "full mode without a loaded entry guard must refuse startup: {stderr}"
    );
    assert!(
        stderr.contains("native filesystem interception requires CAP_BPF and CAP_PERFMON")
            || stderr.contains("BPF LSM is not active")
            || stderr.contains("PIDFD_THREAD"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("read-write native policy checks"),
        "full mode must not run in read-write mode: {stderr}"
    );
    assert!(
        !state.join("private").exists(),
        "the refusal precedes private state creation"
    );
}

#[cfg(all(
    any(target_arch = "aarch64", target_arch = "x86_64"),
    feature = "native-filesystem-policy"
))]
mod read_write {
    use super::{bounded_output, fixture, quoted};
    use std::io::{Read as _, Write as _};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    /// The workload script: each check prints `<name>:ok` or `<name>:FAIL`, then a verdict.
    const SCRIPT: &str = r#"
import ctypes, errno, os, sys
W = sys.argv[1]
results = []

def check(name, action, expected=None):
    try:
        action()
        ok = expected is None
        detail = "succeeded"
    except OSError as error:
        ok = error.errno == expected
        detail = "errno %d" % error.errno
    results.append(ok)
    print("%s:%s (%s)" % (name, "ok" if ok else "FAIL", detail), flush=True)

def read(path):
    with open(path) as handle:
        return handle.read()

def write(path, text):
    with open(path, "w") as handle:
        handle.write(text)

libc = ctypes.CDLL(None, use_errno=True)

def renameat2(source, destination, flags):
    if libc.renameat2(-100, source.encode(), -100, destination.encode(), flags) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))

check("read", lambda: read(W + "/public.txt"))
check("forbidden_read", lambda: read(W + "/protected.txt"), errno.EACCES)
check("listdir", lambda: os.listdir(W + "/list_dir"))
check("create", lambda: write(W + "/created.txt", "created"))
check("overwrite", lambda: write(W + "/created.txt", "overwritten"))
check("mkdir", lambda: os.mkdir(W + "/new_dir"))
check("symlink", lambda: os.symlink("public.txt", W + "/new_link"))
check("truncate", lambda: os.truncate(W + "/trunc.txt", 3))
T = "/tmp/rw-e2e"
check("tmp_mkdir", lambda: os.mkdir(T))
check("tmp_create", lambda: write(T + "/a.txt", "a"))
check("tmp_rename", lambda: os.rename(T + "/a.txt", T + "/b.txt"))
check("tmp_create_second", lambda: write(T + "/c.txt", "c"))
check("tmp_noreplace_new", lambda: renameat2(T + "/b.txt", T + "/d.txt", 1))
check("tmp_noreplace_existing", lambda: renameat2(T + "/c.txt", T + "/d.txt", 1), errno.EEXIST)
check("tmp_replace", lambda: os.rename(T + "/c.txt", T + "/d.txt"))
check("tmp_link", lambda: os.link(T + "/d.txt", T + "/e.txt"), errno.EPERM)
check("tmp_unlink", lambda: os.unlink(T + "/d.txt"))
check("tmp_rmdir", lambda: os.rmdir(T))
check("workspace_unlink", lambda: os.unlink(W + "/keep.txt"), errno.EACCES)
check("workspace_rename", lambda: os.rename(W + "/keep.txt", W + "/moved.txt"), errno.EACCES)
check("workspace_noreplace", lambda: renameat2(W + "/keep.txt", W + "/moved.txt", 1), errno.EACCES)
check("workspace_rmdir", lambda: os.rmdir(W + "/list_dir"), errno.EACCES)
check("workspace_link", lambda: os.link(W + "/public.txt", W + "/hard.txt"), errno.EPERM)
print("ALL_OK" if all(results) else "SOME_FAILED", flush=True)
"#;

    /// A fresh fixture under `/var/tmp`, so the private `/tmp` cannot shadow the workspace.
    fn fixture_root() -> tempfile::TempDir {
        tempfile::tempdir_in("/var/tmp").expect("read-write fixture root")
    }

    fn python() -> PathBuf {
        std::fs::canonicalize("/usr/bin/python3").expect("python3 is installed")
    }

    fn read_grants(workspace: &Path) -> String {
        let mut grants = vec![workspace.display().to_string()];
        for candidate in ["/usr/lib", "/usr/lib64"] {
            let candidate = Path::new(candidate);
            if candidate.exists() {
                grants.push(candidate.display().to_string());
                if let Ok(resolved) = std::fs::canonicalize(candidate) {
                    grants.push(resolved.display().to_string());
                }
            }
        }
        grants.sort();
        grants.dedup();
        toml::Value::Array(grants.into_iter().map(toml::Value::String).collect()).to_string()
    }

    fn seed(workspace: &Path) {
        std::fs::create_dir_all(workspace.join("list_dir")).unwrap();
        std::fs::write(workspace.join("list_dir/entry.txt"), "entry").unwrap();
        std::fs::write(workspace.join("public.txt"), "public").unwrap();
        std::fs::write(workspace.join("protected.txt"), "protected").unwrap();
        std::fs::write(workspace.join("trunc.txt"), "0123456789").unwrap();
        std::fs::write(workspace.join("keep.txt"), "keep").unwrap();
        std::fs::write(workspace.join(".env"), "SECRET=1\n").unwrap();
        std::fs::write(workspace.join("check.py"), SCRIPT).unwrap();
    }

    fn has_native_handoff(path: &Path) -> bool {
        std::fs::read(path)
            .map(|bytes| bytes.windows(8).any(|window| window == b"BOXFS\0\x02\0"))
            .unwrap_or(false)
    }

    /// Ensure the sibling trampoline carries `native-filesystem-policy`, building it once if not.
    fn ensure_native_trampoline() {
        static READY: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        READY.get_or_init(|| {
            let box_bin = fixture::box_binary();
            let trampoline = box_bin.with_file_name("strands-box-contain-trampoline");
            if has_native_handoff(&trampoline) {
                return;
            }
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let mut build = Command::new(cargo);
            build.args([
                "build",
                "-p",
                "strands-box-containment",
                "--features",
                "native-filesystem-policy",
                "--bin",
                "strands-box-contain-trampoline",
            ]);
            if box_bin
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|name| name == "release")
            {
                build.arg("--release");
            }
            let output = build
                .output()
                .expect("run cargo to build native strands-box-contain-trampoline");
            assert!(
                output.status.success() && has_native_handoff(&trampoline),
                "strands-box-contain-trampoline at {} lacks `native-filesystem-policy`; run \
                 `cargo build -p strands-box-containment --features native-filesystem-policy \
                 --bin strands-box-contain-trampoline`\n{}",
                trampoline.display(),
                String::from_utf8_lossy(&output.stderr)
            );
        });
    }

    fn run_box(config: &Path, home: &Path, workspace: &Path) -> std::process::Output {
        ensure_native_trampoline();
        let mut command = Command::new(fixture::box_binary());
        command
            .args(["run", "--config"])
            .arg(config)
            .env("HOME", home)
            .env_remove("BOX_NATIVE_TEST_FAULT")
            .current_dir(workspace)
            .stdin(Stdio::null());
        for name in [
            "GRIMSEL_URL",
            "DBOX_URL",
            "DBOX_PDP_URL",
            "GRIMSEL_BOX_DIR",
            "GRIMSEL_AGENT_ID",
            "DBOX_AGENT_ID",
            "GRIMSEL_GROUP_ID",
            "DBOX_GROUP_ID",
            "GRIMSEL_SCOPED_TOKEN",
            "DBOX_SCOPED_TOKEN",
            "DBOX_TOKEN",
        ] {
            command.env_remove(name);
        }
        bounded_output::bounded_output(command)
    }

    fn find_history(directory: &Path) -> Option<PathBuf> {
        for entry in std::fs::read_dir(directory).ok()?.flatten() {
            let path = entry.path();
            if path.file_name().is_some_and(|name| name == "dogwood.redb") {
                return Some(path);
            }
            if path.is_dir()
                && let Some(found) = find_history(&path)
            {
                return Some(found);
            }
        }
        None
    }

    /// `(action, kind, path, operation)` for every `fs:*` event in a durable history.
    fn history_events(history: &Path) -> Vec<(String, String, String, String)> {
        let log = dogwood_local_engine::DurableLog::open(history).expect("open dogwood.redb");
        let mut events = Vec::new();
        log.scan_from(0, |_offset, bytes| {
            let record = dogwood_local_engine::Record::decode(bytes).expect("decode record");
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
        .expect("scan dogwood.redb");
        events
    }

    fn assert_workload_checks(output: &std::process::Output, workspace: &Path) {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(
            stdout.lines().any(|line| line == "ALL_OK"),
            "every workload check must pass:\n{stdout}\n{stderr}"
        );
        assert!(!stdout.contains(":FAIL"), "{stdout}");
        assert_eq!(
            std::fs::read_to_string(workspace.join("created.txt")).unwrap(),
            "overwritten"
        );
        assert!(workspace.join("new_dir").is_dir());
        assert_eq!(
            std::fs::read_link(workspace.join("new_link")).unwrap(),
            Path::new("public.txt")
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("trunc.txt")).unwrap(),
            "012"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("keep.txt")).unwrap(),
            "keep"
        );
        assert!(!workspace.join("moved.txt").exists());
        assert!(!workspace.join("hard.txt").exists());
        assert!(workspace.join("list_dir").is_dir());
        assert!(
            stderr.contains("read-write native policy checks"),
            "the startup disclosure states read-write coverage: {stderr}"
        );
    }

    #[test]
    fn read_write_mode_runs_a_native_workload_against_the_local_history() {
        if !fixture::namespace_launcher_is_usable() {
            return;
        }
        let root = fixture_root();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        let workspace = root_path.join("workspace");
        seed(&workspace);
        let python = python();
        std::fs::write(
            root_path.join("policy.dw"),
            "permit(principal, action, resource);\n\
             @id(\"deny_protected\")\n\
             forbid(principal, action == Box::Action::\"fs:read\", resource)\n\
             when { context.input.path == \"~/workspace/protected.txt\" };\n",
        )
        .unwrap();
        let command = toml::Value::Array(
            [
                python.display().to_string(),
                "-I".to_string(),
                "-B".to_string(),
                workspace.join("check.py").display().to_string(),
                workspace.display().to_string(),
            ]
            .into_iter()
            .map(toml::Value::String)
            .collect(),
        );
        let state = root_path.join("state");
        std::fs::write(
            root_path.join("box.toml"),
            format!(
                "name = \"native-read-write\"\nbox_dir = {}\npolicy = \"policy.dw\"\n\
                 [experimental-features]\nnative-filesystem-policy = true\n\
                 native-filesystem-mode = \"read-write\"\n\
                 [agent]\ncommand = {command}\nworkspace = {}\n\
                 [agent.filesystem]\nread = {}\nwrite = [{}]\nexec = [{}]\n",
                quoted(&state),
                quoted(&workspace),
                read_grants(&workspace),
                quoted(&workspace),
                quoted(&python),
            ),
        )
        .unwrap();
        let output = run_box(&root_path.join("box.toml"), &root_path, &workspace);
        assert_workload_checks(&output, &workspace);

        let history = find_history(&state).expect("the box keeps a local dogwood.redb");
        let events = history_events(&history);
        let count = |action: &str, kind: &str, path: &str, operation: &str| {
            events
                .iter()
                .filter(|(a, k, p, o)| a == action && k == kind && p == path && o == operation)
                .count()
        };
        // Native reads, writes, and creations reach the durable history.
        assert!(
            count(
                "fs:read",
                "response",
                "~/workspace/public.txt",
                "read_content"
            ) >= 1
        );
        assert_eq!(
            count(
                "fs:read",
                "response",
                "~/workspace/protected.txt",
                "read_content"
            ),
            0
        );
        assert!(
            count(
                "fs:read",
                "request",
                "~/workspace/protected.txt",
                "read_content"
            ) >= 1
        );
        assert_eq!(
            count("fs:read", "response", "~/workspace/list_dir", "enumerate"),
            1
        );
        assert_eq!(
            count(
                "fs:write",
                "response",
                "~/workspace/created.txt",
                "write_content"
            ),
            2
        );
        assert_eq!(
            count("fs:write", "response", "~/workspace/new_dir", "create_dir"),
            1
        );
        assert_eq!(
            count("fs:write", "response", "~/workspace/new_link", "symlink"),
            1
        );
        assert_eq!(
            count(
                "fs:write",
                "response",
                "~/workspace/trunc.txt",
                "write_content"
            ),
            1
        );
        // Private /tmp deletes and renames are authorized and recorded: `d.txt` is removed once
        // by the overwriting rename of `c.txt -> d.txt` and once by the explicit `unlink`.
        assert_eq!(
            count("fs:delete", "response", "/tmp/rw-e2e/d.txt", "remove_file"),
            2,
            "{events:?}"
        );
        assert_eq!(
            count("fs:delete", "response", "/tmp/rw-e2e", "remove_dir"),
            1
        );
        assert_eq!(
            count("fs:move", "response", "/tmp/rw-e2e/b.txt", "rename"),
            1
        );
        assert_eq!(
            count("fs:move", "response", "/tmp/rw-e2e/d.txt", "rename"),
            2
        );
        // Host-backed entry changes never reach policy.
        assert!(
            !events.iter().any(|(action, _, path, _)| {
                (action == "fs:delete" || action == "fs:move") && path.starts_with("~/workspace/")
            }),
            "workspace deletes and renames are refused before policy: {events:?}"
        );
    }

    /// Requests a mock remote PDP received, by endpoint.
    #[derive(Default)]
    struct Seen {
        decides: Vec<(String, String)>,
        records: Vec<String>,
    }

    /// A loopback Grimsel PDP that allows everything and marks `/usr/lib/` reads reusable.
    struct RuntimeCachePdp {
        address: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        seen: Arc<Mutex<Seen>>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    fn read_request(stream: &mut std::net::TcpStream) -> Option<(String, String)> {
        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 8192];
        let header_end = loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
            let read = stream.read(&mut chunk).ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let headers = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
        let length = headers
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buffer.len() < header_end + length {
            let read = stream.read(&mut chunk).ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        Some((
            headers.lines().next().unwrap_or_default().to_string(),
            String::from_utf8_lossy(&buffer[header_end..header_end + length]).into_owned(),
        ))
    }

    impl RuntimeCachePdp {
        fn start() -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind PDP");
            listener.set_nonblocking(true).expect("nonblocking PDP");
            let address = listener.local_addr().expect("PDP address");
            let stop = Arc::new(AtomicBool::new(false));
            let seen = Arc::new(Mutex::new(Seen::default()));
            let (stop_bg, seen_bg) = (Arc::clone(&stop), Arc::clone(&seen));
            let handle = std::thread::spawn(move || {
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let seen = Arc::clone(&seen_bg);
                            std::thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream
                                    .set_read_timeout(Some(std::time::Duration::from_secs(5)));
                                let Some((line, body)) = read_request(&mut stream) else {
                                    return;
                                };
                                let reply = serve(&line, &body, &seen);
                                let _ = stream.write_all(
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                                         Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                                        reply.len()
                                    )
                                    .as_bytes(),
                                );
                            });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                address,
                stop,
                seen,
                handle: Some(handle),
            }
        }
    }

    impl Drop for RuntimeCachePdp {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn event_fields(event: &serde_json::Value) -> (String, String, String) {
        let event = dbox_proto::event_from_json(event, 0).expect("wire event");
        let path = match event.field_path(&["input".into(), "path".into()]) {
            Some(dbox_proto::Value::String(path)) => path.clone(),
            _ => String::new(),
        };
        (
            event.action().to_string(),
            path,
            dbox_proto::extract_request_id(&event).unwrap_or_default(),
        )
    }

    fn serve(line: &str, body: &str, seen: &Mutex<Seen>) -> String {
        if line.starts_with("POST /v1/decide") {
            let request: dbox_proto::DecideRequest =
                serde_json::from_str(body).expect("DecideRequest");
            let (action, path, request_id) = event_fields(&request.event);
            let cacheable = action == "fs:read" && path.starts_with("/usr/lib/");
            seen.lock().unwrap().decides.push((action, path));
            serde_json::to_string(&dbox_proto::DecideResponse {
                decision: dbox_proto::DecisionKind::Allow,
                ts_ns: 1,
                request_id,
                generation: 1,
                policy_hash: "runtime-cache".to_string(),
                model_hash: String::new(),
                determining_policies: vec![dbox_proto::PolicyRuleInfo {
                    id: "allow-all".to_string(),
                    revision: "1".to_string(),
                }],
                errors: Vec::new(),
                taint_version: None,
                delegation_task_id: None,
                ro_runtime_cacheable: cacheable,
            })
            .expect("serialize decide")
        } else if line.starts_with("POST /v1/record") {
            let request: dbox_proto::RecordRequest =
                serde_json::from_str(body).expect("RecordRequest");
            let (_, path, _) = event_fields(&request.event);
            let mut seen = seen.lock().unwrap();
            let offset = seen.records.len() as u64;
            seen.records.push(path);
            serde_json::to_string(&dbox_proto::RecordResponse {
                recorded: true,
                ts_ns: 1,
                offset,
            })
            .expect("serialize record")
        } else {
            serde_json::to_string(&dbox_proto::HeartbeatResponse {
                ok: true,
                server_ts_ns: 1,
                current_generation: 1,
                ..Default::default()
            })
            .expect("serialize heartbeat")
        }
    }

    #[test]
    fn read_write_mode_with_remote_grimsel_reuses_runtime_reads_but_not_secret_reads() {
        if !fixture::namespace_launcher_is_usable() {
            return;
        }
        let pdp = RuntimeCachePdp::start();
        let root = fixture_root();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        let workspace = root_path.join("workspace");
        seed(&workspace);
        let python = python();
        let runtime = std::process::Command::new(&python)
            .args(["-I", "-c", "import os; print(os.__file__)"])
            .output()
            .expect("locate os.py");
        let runtime = String::from_utf8(runtime.stdout)
            .unwrap()
            .trim()
            .to_string();
        assert!(runtime.starts_with("/usr/lib/"), "{runtime}");
        std::fs::write(
            workspace.join("repeat.py"),
            format!(
                "import sys\n\
                 for _ in range(20):\n    open({runtime:?}).read()\n\
                 for _ in range(5):\n    open(sys.argv[1] + '/.env').read()\n\
                 print('REPEAT_OK', flush=True)\n"
            ),
        )
        .unwrap();
        let command = toml::Value::Array(
            [
                python.display().to_string(),
                "-I".to_string(),
                "-B".to_string(),
                workspace.join("repeat.py").display().to_string(),
                workspace.display().to_string(),
            ]
            .into_iter()
            .map(toml::Value::String)
            .collect(),
        );
        let state = root_path.join("state");
        std::fs::write(
            root_path.join("box.toml"),
            format!(
                "name = \"native-read-write-remote\"\nbox_dir = {}\n\
                 [experimental-features]\nnative-filesystem-policy = true\n\
                 native-filesystem-mode = \"read-write\"\n\
                 [grimsel]\nurl = \"http://{}\"\nagent_id = \"rw-agent\"\n\
                 group_id = \"rw-group\"\n\
                 [agent]\ncommand = {command}\nworkspace = {}\n\
                 [agent.filesystem]\nread = {}\nwrite = [{}]\nexec = [{}]\n",
                quoted(&state),
                pdp.address,
                quoted(&workspace),
                read_grants(&workspace),
                quoted(&workspace),
                quoted(&python),
            ),
        )
        .unwrap();
        let output = run_box(&root_path.join("box.toml"), &root_path, &workspace);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("REPEAT_OK"), "{stdout}\n{stderr}");
        let seen = pdp.seen.lock().unwrap();
        let decided = |path: &str| {
            seen.decides
                .iter()
                .filter(|(action, decided)| action == "fs:read" && decided == path)
                .count()
        };
        let recorded = |path: &str| seen.records.iter().filter(|p| *p == path).count();
        // Twenty runtime reads: the first is decided and recorded, the rest reuse it.
        assert_eq!(decided(&runtime), 1, "{:?}", seen.decides);
        assert_eq!(recorded(&runtime), 1);
        // The secret is never marked reusable, so each of its five reads is decided and recorded.
        assert_eq!(decided("~/workspace/.env"), 5, "{:?}", seen.decides);
        assert_eq!(recorded("~/workspace/.env"), 5);
    }
}
