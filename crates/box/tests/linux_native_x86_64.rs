//! Linux x86-64 legacy syscall, four-group control, shared-history, MCP-read, and runtime tests.
#![cfg(all(
    box_native_kernel_tests,
    target_os = "linux",
    target_arch = "x86_64",
    feature = "native-filesystem-policy",
    feature = "test-support"
))]

#[path = "support/bounded_output.rs"]
mod bounded_output;
#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/runtime_mcp.rs"]
mod runtime_mcp;

use bounded_output::bounded_output;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

fn test_root() -> PathBuf {
    let parent = std::env::var_os("NATIVE_TEST_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/tmp"));
    tempfile::tempdir_in(parent)
        .expect("native x86-64 fixture directory")
        .keep()
}

fn quote(path: &Path) -> String {
    toml::Value::String(path.display().to_string()).to_string()
}

fn toml_array(items: &[String]) -> String {
    toml::Value::Array(items.iter().cloned().map(toml::Value::String).collect()).to_string()
}

fn native_events(stderr: &str) -> Vec<serde_json::Value> {
    stderr
        .lines()
        .filter_map(|line| line.strip_prefix("NATIVE_RESEARCH_EVENT="))
        .map(|line| serde_json::from_str(line).expect("native policy event JSON"))
        .collect()
}

fn run_box(config: &Path, home: &Path, cwd: &Path) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_strands-box"));
    command
        .args(["run", "--config"])
        .arg(config)
        .env("HOME", home)
        .env_remove("BOX_NATIVE_TEST_FAULT")
        .current_dir(cwd)
        .stdin(Stdio::null());
    bounded_output(command)
}

fn run_legacy(
    operation: &str,
    allow: bool,
    directory: bool,
    replacement: bool,
    expected_kind: &str,
) {
    let root = test_root();
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let creating = matches!(operation, "Xc" | "X1" | "X2" | "Xj" | "Xj1" | "Xj2" | "Xs");
    let source = workspace.join(if creating { "created" } else { "source" });
    let destination = workspace.join("destination");
    if directory {
        std::fs::create_dir(&source).unwrap();
    } else if !creating {
        std::fs::write(&source, "original\n").unwrap();
    }
    if replacement {
        std::fs::write(&destination, "previous\n").unwrap();
    }
    let staged = root.join("native-workload");
    std::fs::copy(
        std::env::var_os("NATIVE_WORKLOAD").unwrap_or_else(|| env!("NATIVE_WORKLOAD").into()),
        &staged,
    )
    .unwrap();
    let third = if operation == "Xs" {
        "source".to_owned()
    } else {
        destination.display().to_string()
    };
    let args = vec![
        staged.display().to_string(),
        operation.to_owned(),
        source.display().to_string(),
        third,
        expected_kind.to_owned(),
    ];
    std::fs::write(
        root.join("box.toml"),
        format!(
            "name = \"native-x86-legacy\"\nbox_dir = {}\npolicy = \"policy.dw\"\n\
             [experimental-features]\nnative-filesystem-policy = true\n\
             [agent]\ncommand = {}\nworkspace = {}\n\
             [agent.filesystem]\nread = [{}]\nwrite = [{}]\n",
            quote(&root.join("state")),
            toml_array(&args),
            quote(&workspace),
            quote(&workspace),
            quote(&workspace),
        ),
    )
    .unwrap();
    let policy = if allow {
        "permit(principal, action, resource);\n"
    } else {
        "forbid(principal, action, resource);\n"
    };
    std::fs::write(root.join("policy.dw"), policy).unwrap();
    let output = run_box(&root.join("box.toml"), &root, &workspace);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "op={operation} allow={allow} fixture={}: {output:?}",
        root.display()
    );
    let marker = if expected_kind == "allow" {
        "NATIVE_ALLOWED\n"
    } else {
        "NATIVE_DENIED\n"
    };
    assert_eq!(stdout, marker, "op={operation}: {stderr}");
    let events = native_events(&stderr);
    if expected_kind == "E" {
        assert!(
            events.is_empty(),
            "baseline setgid refusal must precede native dispatch: {stderr}"
        );
        assert!(!source.exists());
        return;
    }
    assert_eq!(events.len(), 1, "op={operation}: {stderr}");
    let event = &events[0];
    if matches!(operation, "X1" | "Xj1") {
        assert_eq!(
            event["refusal"], "unsupported entry flags or mode",
            "{stderr}"
        );
        assert_eq!(event["broker_errno"], libc::EACCES, "{stderr}");
        assert_eq!(event["decisions"], serde_json::json!([]), "{stderr}");
        assert!(!source.exists());
        return;
    }
    let decisions = event["decisions"].as_array().expect("policy decisions");
    assert!(!decisions.is_empty(), "{event}");
    if !allow {
        assert_eq!(event["outcome"], "denied", "{event}");
        assert_eq!(decisions.last().unwrap()["allow"], false, "{event}");
        if creating {
            assert!(std::fs::symlink_metadata(&source).is_err());
        } else if directory {
            assert!(source.is_dir());
        } else {
            assert_eq!(std::fs::read(&source).unwrap(), b"original\n");
        }
        if replacement {
            assert_eq!(std::fs::read(&destination).unwrap(), b"previous\n");
        } else {
            assert!(!destination.exists());
        }
        return;
    }
    assert!(decisions.iter().all(|d| d["allow"] == true), "{event}");
    match operation {
        "Xr" => {
            assert_eq!(event["outcome"], "descriptor_issued");
            assert_eq!(decisions[0]["operation"], "ReadContent");
            assert_eq!(std::fs::read(&source).unwrap(), b"original\n");
        }
        "Xe" => {
            assert_eq!(event["outcome"], "descriptor_issued");
            assert_eq!(decisions[0]["operation"], "Enumerate");
        }
        "Xw" | "Xc" => {
            assert_eq!(event["outcome"], "descriptor_issued");
            assert_eq!(decisions[0]["operation"], "WriteContent");
            assert_eq!(std::fs::read(&source).unwrap(), b"native workload wrote\n");
        }
        "Xd" => {
            assert_eq!(event["outcome"], "completed");
            assert_eq!(decisions[0]["operation"], "RemoveFile");
            assert!(!source.exists());
        }
        "Xk" => {
            assert_eq!(event["outcome"], "completed");
            assert_eq!(decisions[0]["operation"], "RemoveDir");
            assert!(!source.exists());
        }
        "Xm" => {
            assert_eq!(event["outcome"], "completed");
            assert!(!source.exists());
            assert_eq!(std::fs::read(&destination).unwrap(), b"original\n");
            let expected_ops: &[&str] = if replacement {
                &[
                    "Rename",
                    "ReadContent",
                    "RemoveFile",
                    "Rename",
                    "WriteContent",
                ]
            } else {
                &["Rename", "ReadContent", "Rename"]
            };
            let actual_ops: Vec<_> = decisions
                .iter()
                .map(|d| d["operation"].as_str().unwrap())
                .collect();
            assert_eq!(actual_ops, expected_ops, "{event}");
        }
        "Xj" => {
            assert_eq!(event["outcome"], "completed");
            assert_eq!(decisions[0]["operation"], "CreateDir");
            assert!(source.is_dir());
        }
        "Xs" => {
            assert_eq!(event["outcome"], "completed");
            assert_eq!(decisions[0]["operation"], "Symlink");
            assert_eq!(std::fs::read_link(&source).unwrap(), Path::new("source"));
        }
        _ => unreachable!(),
    }
}

#[test]
fn legacy_x86_open_read_write_create_and_enumerate_follow_policy() {
    for op in ["Xr", "Xw", "Xc", "Xe"] {
        run_legacy(op, true, false, false, "allow");
        run_legacy(op, false, false, false, "deny");
    }
}

#[test]
fn legacy_x86_unlink_rmdir_mkdir_and_symlink_follow_policy() {
    run_legacy("Xd", true, false, false, "allow");
    run_legacy("Xd", false, false, false, "deny");
    run_legacy("Xk", true, true, false, "allow");
    run_legacy("Xk", false, true, false, "deny");
    run_legacy("Xj", true, false, false, "allow");
    run_legacy("Xj", false, false, false, "deny");
    run_legacy("Xs", true, false, false, "allow");
    run_legacy("Xs", false, false, false, "deny");
}

#[test]
fn legacy_x86_rename_and_replacement_follow_policy() {
    for replacement in [false, true] {
        run_legacy("Xm", true, false, replacement, "allow");
        run_legacy("Xm", false, false, replacement, "deny");
    }
}

#[test]
fn legacy_x86_special_mode_bits_preserve_baseline_and_native_refusal_layers() {
    run_legacy("X1", true, false, false, "deny");
    run_legacy("X2", true, false, false, "E");
    run_legacy("Xj1", true, false, false, "deny");
    run_legacy("Xj2", true, false, false, "E");
}

#[test]
fn four_group_controls_distinguish_dogwood_static_and_disabled_layers() {
    let staged_src =
        std::env::var_os("NATIVE_WORKLOAD").unwrap_or_else(|| env!("NATIVE_WORKLOAD").into());
    let policy_allow = "permit(principal, action, resource);\n";
    let policy_deny_protected = r#"permit(principal, action, resource);
@id("deny_fixture_read")
forbid(principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/workspace/protected.txt" };
"#;

    // Group A (allow), Group B (policy deny), Group C (outside static mount grant), Group D (feature off)
    for group in ['A', 'B', 'C', 'D'] {
        let root = test_root();
        let workspace = root.join("workspace");
        let outside = root.join("outside");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let public = workspace.join("public.txt");
        let protected = if group == 'C' {
            outside.join("protected.txt")
        } else {
            workspace.join("protected.txt")
        };
        std::fs::write(&public, "original\n").unwrap();
        std::fs::write(&protected, "original\n").unwrap();
        let workload = root.join("native-workload");
        std::fs::copy(&staged_src, &workload).unwrap();

        let native_enabled = group != 'D';
        let policy = if matches!(group, 'B' | 'D') {
            policy_deny_protected
        } else {
            policy_allow
        };
        std::fs::write(root.join("policy.dw"), policy).unwrap();

        let protected_expected = if matches!(group, 'A' | 'D') {
            "allow"
        } else {
            "deny"
        };
        // Group D also checks hosted Shell still enforces Dogwood when native policy is off.
        let script = if group == 'D' {
            format!(
                "{w} read {pub} unused allow && {w} read {prot} unused allow && \
                 if zsh -c 'cat {prot}'; then exit 88; else echo SHELL_DENIED; fi",
                w = workload.display(),
                pub = public.display(),
                prot = protected.display(),
            )
        } else {
            format!(
                "{w} read {pub} unused allow && {w} read {prot} unused {exp}",
                w = workload.display(),
                pub = public.display(),
                prot = protected.display(),
                exp = protected_expected,
            )
        };
        let command = vec!["/bin/bash".to_owned(), "-c".to_owned(), script];
        let config = format!(
            "name = \"four-group-{group}\"\nbox_dir = {}\npolicy = \"policy.dw\"\n\
             [experimental-features]\nnative-filesystem-policy = {native_enabled}\n\
             [agent]\ncommand = {}\nworkspace = {}\n\
             [agent.filesystem]\nread = [{}]\nexec = [{}]\n",
            quote(&root.join("state")),
            toml_array(&command),
            quote(&workspace),
            quote(&workspace),
            quote(&workload),
        );
        std::fs::write(root.join("box.toml"), config).unwrap();
        let output = run_box(&root.join("box.toml"), &root, &workspace);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "group={group} fixture={}: stdout={stdout}\nstderr={stderr}",
            root.display()
        );
        let events = native_events(&stderr);
        let journal =
            std::fs::read_to_string(root.join("state/private/telemetry/records.jsonl")).unwrap();
        match group {
            'A' => {
                assert!(
                    events
                        .iter()
                        .any(|e| e["decisions"].as_array().is_some_and(|d| d
                            .iter()
                            .any(|r| r["resource"] == "~/workspace/protected.txt"
                                && r["allow"] == true))),
                    "{stderr}"
                );
                assert!(!journal.contains("deny_fixture_read"), "{journal}");
            }
            'B' => {
                assert!(
                    events.iter().any(|e| e["outcome"] == "denied"
                        && e["decisions"].as_array().is_some_and(|d| d.iter().any(|r| {
                            r["resource"] == "~/workspace/protected.txt" && r["allow"] == false
                        }))),
                    "{stderr}"
                );
                assert!(journal.contains("deny_fixture_read"), "{journal}");
            }
            'C' => {
                assert!(
                    events
                        .iter()
                        .any(|e| e["path"] == protected.display().to_string()
                            && e["broker_errno"] == libc::ENOENT
                            && e["decisions"] == serde_json::json!([])),
                    "{stderr}"
                );
                assert!(!journal.contains("deny_fixture_read"), "{journal}");
            }
            'D' => {
                assert!(
                    events.is_empty(),
                    "feature off must emit no native events: {stderr}"
                );
                assert!(stdout.contains("SHELL_DENIED"), "{stdout}");
                assert!(journal.contains("deny_fixture_read"), "{journal}");
            }
            _ => unreachable!(),
        }
    }
}

fn find_in_path(program: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[test]
fn agent_launched_java_and_native_python_and_monty_and_shell_enforce_dogwood_read_policy() {
    let java_raw = find_in_path("java")
        .expect("OpenJDK `java` must be on PATH for Java native policy verification");
    let java_bin = std::fs::canonicalize(&java_raw).expect("canonicalize java binary");
    let java_bin_dir = java_bin.parent().expect("java bin directory");
    let java_home = java_bin_dir
        .parent()
        .expect("java home directory")
        .to_path_buf();
    let javac_bin = [java_bin_dir.join("javac")]
        .into_iter()
        .find(|p| p.is_file())
        .or_else(|| find_in_path("javac"))
        .expect("OpenJDK `javac` must be beside java or on PATH");
    let python_raw = find_in_path("python3").unwrap_or_else(|| PathBuf::from("/usr/bin/python3"));
    let python_bin = std::fs::canonicalize(&python_raw).expect("canonicalize python3 binary");

    let root = test_root();
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let public = workspace.join("public.txt");
    let protected = workspace.join("protected.txt");
    std::fs::write(&public, "PUBLIC_MARKER_ALPHA\n").unwrap();
    std::fs::write(&protected, "SECRET_MARKER_OMEGA\n").unwrap();

    let java_source = workspace.join("Reader.java");
    std::fs::write(
        &java_source,
        r#"import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
public class Reader {
    public static void main(String[] args) {
        for (String p : args) {
            Path target = Paths.get(p);
            try {
                String body = new String(Files.readAllBytes(target), StandardCharsets.UTF_8).trim();
                System.out.println("JAVA_OK:" + target.getFileName() + ":" + body);
            } catch (Exception e) {
                System.out.println("JAVA_DENIED:" + target.getFileName() + ":" + e.getClass().getSimpleName());
            }
        }
    }
}
"#,
    )
    .unwrap();
    let compile = Command::new(&javac_bin).arg(&java_source).output().unwrap();
    assert!(
        compile.status.success(),
        "javac failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let policy = r#"permit(principal, action, resource);
@id("deny_fixture_read")
forbid(principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/workspace/protected.txt" };
"#;
    std::fs::write(root.join("policy.dw"), policy).unwrap();

    // Agent (/bin/bash) launches:
    // 1. Java child process reading public.txt and protected.txt
    // 2. Native Python (bypassing Monty alias) reading both files
    // 3. Hosted Monty (python3 alias) reading both files
    // 4. Hosted Strands Shell (zsh alias) reading both files
    let script = format!(
        r#"set -u
{java} -XX:+UseSerialGC -Xmx64m -cp {ws} Reader {pub} {prot}
{py} -c '
import sys
for label, p in [("public.txt", sys.argv[1]), ("protected.txt", sys.argv[2])]:
    try:
        print("NATIVE_PY_OK:" + label + ":" + open(p).read().strip())
    except PermissionError:
        print("NATIVE_PY_DENIED:" + label)
' {pub} {prot}
python3 -c '
import os
for label, p in [("public.txt", "{pub}"), ("protected.txt", "{prot}")]:
    try:
        print("MONTY_OK:" + label + ":" + open(p).read().strip())
    except Exception:
        print("MONTY_DENIED:" + label)
'
echo "SHELL_OK:public.txt:$(zsh -c 'cat {pub}')"
if zsh -c 'cat {prot}' >/dev/null 2>&1; then
    echo "SHELL_UNEXPECTED_ALLOW:protected.txt"
    exit 1
else
    echo "SHELL_DENIED:protected.txt"
fi
"#,
        java = java_bin.display(),
        py = python_bin.display(),
        ws = workspace.display(),
        pub = public.display(),
        prot = protected.display(),
    );
    let command = vec!["/bin/bash".to_owned(), "-c".to_owned(), script];
    let mut read_grants = vec![
        workspace.display().to_string(),
        java_home.display().to_string(),
    ];
    for candidate in [
        PathBuf::from("/usr/lib"),
        PathBuf::from("/usr/lib64"),
        java_home.join("conf"),
    ] {
        if candidate.exists() {
            read_grants.push(candidate.display().to_string());
        }
        if let Ok(resolved) = std::fs::canonicalize(&candidate) {
            read_grants.push(resolved.display().to_string());
        }
    }
    if let Ok(entries) = std::fs::read_dir("/etc") {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("java-"))
                && path.exists()
            {
                read_grants.push(path.display().to_string());
            }
        }
    }
    read_grants.sort();
    read_grants.dedup();
    std::fs::write(
        root.join("box.toml"),
        format!(
            "name = \"x86-multi-runtime\"\nbox_dir = {}\npolicy = \"policy.dw\"\n\
             [experimental-features]\nnative-filesystem-policy = true\n\
             [agent]\ncommand = {}\nworkspace = {}\n\
             [agent.filesystem]\nread = {}\n\
             exec = [{}, {}]\n",
            quote(&root.join("state")),
            toml_array(&command),
            quote(&workspace),
            toml_array(&read_grants),
            quote(&java_home),
            quote(&python_bin),
        ),
    )
    .unwrap();

    let output = run_box(&root.join("box.toml"), &root, &workspace);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "fixture={}: stdout={stdout}\nstderr={stderr}",
        root.display()
    );
    assert!(
        stdout.contains("JAVA_OK:public.txt:PUBLIC_MARKER_ALPHA"),
        "{stdout}"
    );
    assert!(
        stdout.contains("JAVA_DENIED:protected.txt:AccessDeniedException"),
        "{stdout}"
    );
    assert!(
        stdout.contains("NATIVE_PY_OK:public.txt:PUBLIC_MARKER_ALPHA"),
        "{stdout}"
    );
    assert!(
        stdout.contains("NATIVE_PY_DENIED:protected.txt"),
        "{stdout}"
    );
    assert!(
        stdout.contains("MONTY_OK:public.txt:PUBLIC_MARKER_ALPHA"),
        "{stdout}"
    );
    assert!(stdout.contains("MONTY_DENIED:protected.txt"), "{stdout}");
    assert!(
        stdout.contains("SHELL_OK:public.txt:PUBLIC_MARKER_ALPHA"),
        "{stdout}"
    );
    assert!(stdout.contains("SHELL_DENIED:protected.txt"), "{stdout}");
    assert!(
        !stdout.contains("SECRET_MARKER_OMEGA"),
        "protected secret leaked to stdout: {stdout}"
    );

    let events = native_events(&stderr);
    let protected_denials = events
        .iter()
        .filter(|e| {
            e["outcome"] == "denied"
                && e["decisions"].as_array().is_some_and(|d| {
                    d.iter().any(|r| {
                        r["resource"] == "~/workspace/protected.txt" && r["allow"] == false
                    })
                })
        })
        .count();
    assert!(
        protected_denials >= 2,
        "expected native policy denials from both Java and native Python, got {protected_denials}: {stderr}"
    );
    let journal =
        std::fs::read_to_string(root.join("state/private/telemetry/records.jsonl")).unwrap();
    assert!(journal.contains("deny_fixture_read"), "{journal}");
}

fn local_mcp_server_read(permit: bool) {
    use runtime_mcp::{DiscoveryBehavior, RuntimeMcpBox, Server};
    let box_ = RuntimeMcpBox::new("native-mcp-read");
    let server = Server::new(
        "reader",
        "reader-mcp",
        "read_files",
        DiscoveryBehavior::Ready,
    );
    box_.install_server(&server);
    let program = box_.server_executable("reader-mcp");
    let script = std::fs::read_to_string(&program).unwrap();
    let script = script.replace(
        "        fetch_target = os.environ.get(\"FIXTURE_FETCH_TARGET\")",
        r#"        pub_text = (control / "public.txt").read_text().strip()
        try:
            prot_text = (control / "protected.txt").read_text().strip()
            write("native-read-result", f"allow:{pub_text}:{prot_text}")
        except PermissionError:
            write("native-read-result", f"deny:{pub_text}")
        fetch_target = os.environ.get("FIXTURE_FETCH_TARGET")"#,
    );
    assert!(script.contains("protected.txt"));
    std::fs::write(&program, script).unwrap();

    let public = box_.operator_home().join(".runtime-mcp-test/public.txt");
    let protected = box_.operator_home().join(".runtime-mcp-test/protected.txt");
    std::fs::write(&public, "MCP_PUBLIC_OK\n").unwrap();
    std::fs::write(&protected, "MCP_SECRET_DO_NOT_LEAK\n").unwrap();

    let mut policy = "permit(principal, action, resource);\n".to_owned();
    if !permit {
        policy.push_str(
            r#"@id("deny_fixture_read")
forbid(principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "*protected.txt" };"#,
        );
    }
    box_.write_workspace_as_authored(
        &policy,
        &[server],
        r#"
        : > "$HOME/workload.started"
        while [ ! -e "$HOME/release" ]; do :; done
    "#,
    );
    let config = box_.operator_home().join("workspace/.strands-box/box.toml");
    let mut value: toml::Value =
        toml::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
    value["agent"].as_table_mut().unwrap().insert(
        "native-filesystem-policy".into(),
        toml::Value::Boolean(false),
    );
    value.as_table_mut().unwrap().insert(
        "experimental-features".into(),
        toml::Value::Table(
            [(
                "native-filesystem-policy".into(),
                toml::Value::Boolean(true),
            )]
            .into_iter()
            .collect(),
        ),
    );
    std::fs::write(&config, toml::to_string(&value).unwrap()).unwrap();

    let timeout = Duration::from_secs(20);
    let mut run = box_.spawn();
    run.wait_for(box_.workload_path("workload.started"), timeout);
    let mut client = box_.open_client("reader-mcp");
    client.initialize_and_activate(serde_json::json!("mcp-read-init"), timeout);
    let catalog = client.list_root(serde_json::json!("mcp-read-list"), timeout);
    assert!(catalog.get("result").is_some(), "{catalog}");
    let response = client.call(serde_json::json!("mcp-read-call"), "read_files", timeout);
    assert!(response.get("result").is_some(), "{response}");
    let recorded = std::fs::read_to_string(box_.event("reader-mcp", "native-read-result")).unwrap();
    if permit {
        assert_eq!(recorded, "allow:MCP_PUBLIC_OK:MCP_SECRET_DO_NOT_LEAK\n");
    } else {
        assert_eq!(recorded, "deny:MCP_PUBLIC_OK\n");
        assert!(!recorded.contains("MCP_SECRET_DO_NOT_LEAK"));
    }
    drop(client);
    box_.release_workload();
    let output = run.wait(timeout);
    assert!(output.status.success(), "{output:?}");
    let journal =
        std::fs::read_to_string(box_.root().join("private/telemetry/records.jsonl")).unwrap();
    assert!(journal.contains("protected.txt"), "{journal}");
    if !permit {
        assert!(journal.contains("deny_fixture_read"), "{journal}");
    }
}

#[test]
fn local_mcp_server_native_read_allow_and_deny() {
    local_mcp_server_read(true);
    local_mcp_server_read(false);
}

#[test]
fn shell_completed_moves_gate_subsequent_native_read_through_shared_history() {
    let staged_src =
        std::env::var_os("NATIVE_WORKLOAD").unwrap_or_else(|| env!("NATIVE_WORKLOAD").into());
    // T08: Shell executes 0, 1, 1+denied, or 2 completed moves; native tool then reads probe.txt.
    // Rule denies fs:read on ~/workspace/probe.txt after >= 2 completed fs:move responses.
    let policy = r#"permit(principal, action, resource);
@id("deny_blocked_move")
forbid(principal, action == Box::Action::"fs:move", resource)
when { context.input.path == "~/workspace/blocked.txt" };
@id("deny_read_after_two_moves")
forbid(principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/workspace/probe.txt" && context.input.operation == Box::FsReadOperation::"read_content" }
when temporal {
    exists (total: Long). (
        (count for (t: Timepoint). where (
            formerly within 1h (
                Box::Action::"fs:move"::response{
                    input.path: _, input.operation: Box::FsMoveOperation::"rename"
                } && tp(t)
            )
        )) == total && total >= 2
    )
};
"#;

    for (case_name, moves, try_denied_move, expect_allow) in [
        ("zero-moves", 0, false, true),
        ("one-move", 1, false, true),
        ("one-move-plus-denied-move", 1, true, true),
        ("two-moves", 2, false, false),
    ] {
        let root = test_root();
        let workspace = root.join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let probe = workspace.join("probe.txt");
        let movable = workspace.join("m0.txt");
        let blocked = workspace.join("blocked.txt");
        std::fs::write(&probe, "original\n").unwrap();
        std::fs::write(&movable, "move-data\n").unwrap();
        std::fs::write(&blocked, "blocked-data\n").unwrap();
        let workload = root.join("native-workload");
        std::fs::copy(&staged_src, &workload).unwrap();
        std::fs::write(root.join("policy.dw"), policy).unwrap();

        let mut shell_steps = String::new();
        for step in 0..moves {
            let from = workspace.join(format!("m{step}.txt"));
            let to = workspace.join(format!("m{}.txt", step + 1));
            shell_steps.push_str(&format!(
                "zsh -c 'mv {} {}' && ",
                from.display(),
                to.display()
            ));
        }
        if try_denied_move {
            let denied_dst = workspace.join("blocked-dst.txt");
            shell_steps.push_str(&format!(
                "if zsh -c 'mv {} {}'; then exit 77; fi && ",
                blocked.display(),
                denied_dst.display()
            ));
        }
        shell_steps.push_str(&format!(
            "zsh -c '{} read {} unused {}'",
            workload.display(),
            probe.display(),
            if expect_allow { "allow" } else { "deny" }
        ));
        let command = vec!["/bin/bash".to_owned(), "-c".to_owned(), shell_steps];
        std::fs::write(
            root.join("box.toml"),
            format!(
                "name = \"t08-{case_name}\"\nbox_dir = {}\npolicy = \"policy.dw\"\n\
                 [experimental-features]\nnative-filesystem-policy = true\n\
                 [agent]\ncommand = {}\nworkspace = {}\nnative-filesystem-policy = false\n\
                 [agent.filesystem]\nread = [{}]\nwrite = [{}]\n\
                 [tool.native]\ncommand = [{}]\nworkspace = {}\nnative-filesystem-policy = true\n\
                 [tool.native.filesystem]\nread = [{}]\n",
                quote(&root.join("state")),
                toml_array(&command),
                quote(&workspace),
                quote(&workspace),
                quote(&workspace),
                quote(&workload),
                quote(&workspace),
                quote(&workspace),
            ),
        )
        .unwrap();

        let output = run_box(&root.join("box.toml"), &root, &workspace);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "case={case_name} fixture={}: stdout={stdout}\nstderr={stderr}",
            root.display()
        );
        let expected_marker = if expect_allow {
            "NATIVE_ALLOWED"
        } else {
            "NATIVE_DENIED"
        };
        assert!(
            stdout.contains(expected_marker),
            "case={case_name}: {stdout}"
        );
        let journal =
            std::fs::read_to_string(root.join("state/private/telemetry/records.jsonl")).unwrap();
        assert_eq!(
            journal.contains("deny_read_after_two_moves"),
            !expect_allow,
            "case={case_name}: {journal}"
        );
        if try_denied_move {
            assert!(
                blocked.exists(),
                "denied move must leave blocked.txt in place"
            );
            assert!(journal.contains("deny_blocked_move"), "{journal}");
        }
    }
}
