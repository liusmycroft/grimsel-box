#!/usr/bin/env python3
"""Consistency checks for deploy/openhands/seccomp-grimsel-box.json.

Run: python3 deploy/openhands/test_seccomp_profile.py
"""

import json
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
PROFILE = HERE / "seccomp-grimsel-box.json"
SYSCALL_TABLE = (
    REPO / "crates/containment/src/backend/linux/namespace/syscall.rs"
)

# Outer syscalls the namespace launcher and the native filesystem broker need
# in addition to ordinary workload syscalls.
REQUIRED_OUTER = {
    "unshare", "clone", "clone3", "mount", "umount2", "pivot_root", "chroot",
    "seccomp", "process_vm_readv", "openat2", "pidfd_open", "setns", "prctl",
    "capget", "capset", "ioctl", "openat", "execve",
}

# High-risk syscalls that must stay refused in every deployment.
REQUIRED_DENIED = {
    "init_module", "finit_module", "delete_module", "bpf", "kexec_load",
    "kexec_file_load", "ptrace", "reboot", "swapon", "swapoff",
    "perf_event_open", "io_uring_setup", "io_uring_enter", "io_uring_register",
    "process_vm_writev", "open_by_handle_at", "userfaultfd",
}


def load():
    return json.loads(PROFILE.read_text())


def names(profile, action):
    result = set()
    for rule in profile["syscalls"]:
        if rule["action"] == action:
            result.update(rule["names"])
    return result


class SeccompProfileTest(unittest.TestCase):
    def test_default_action_denies(self):
        profile = load()
        self.assertEqual(profile["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertEqual(profile.get("defaultErrnoRet"), 1)

    def test_architectures_cover_x86_64_and_aarch64_only(self):
        self.assertEqual(
            set(load()["architectures"]),
            {"SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"},
        )

    def test_rule_actions_are_known(self):
        for rule in load()["syscalls"]:
            self.assertIn(rule["action"], {"SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO"})
            self.assertTrue(rule["names"])
            self.assertEqual(rule["names"], sorted(set(rule["names"])))

    def test_outer_syscalls_are_allowed(self):
        allowed = names(load(), "SCMP_ACT_ALLOW")
        self.assertEqual(REQUIRED_OUTER - allowed, set())

    def test_high_risk_syscalls_are_not_allowed(self):
        profile = load()
        allowed = names(profile, "SCMP_ACT_ALLOW")
        denied = names(profile, "SCMP_ACT_ERRNO")
        self.assertEqual(REQUIRED_DENIED & allowed, set())
        self.assertEqual(REQUIRED_DENIED - denied, set())

    def test_no_syscall_is_both_allowed_and_denied(self):
        profile = load()
        self.assertEqual(
            names(profile, "SCMP_ACT_ALLOW") & names(profile, "SCMP_ACT_ERRNO"),
            set(),
        )

    def test_every_workload_permitted_syscall_is_allowed(self):
        text = SYSCALL_TABLE.read_text()
        start = text.index("pub(crate) const WORKLOAD_PERMITTED")
        end = text.index("\n];", start)
        permitted = set(re.findall(r'name:\s*"([a-z0-9_]+)"', text[start:end]))
        self.assertGreater(len(permitted), 100)
        missing = permitted - names(load(), "SCMP_ACT_ALLOW")
        self.assertEqual(
            missing,
            set(),
            "the container profile would block syscalls the workload filter permits",
        )


if __name__ == "__main__":
    unittest.main()
