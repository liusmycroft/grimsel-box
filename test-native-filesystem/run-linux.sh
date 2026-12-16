#!/usr/bin/env bash
# Run Linux kernel tests with privileges confined to the test processes.
set -euo pipefail
if [[ $(uname -s) != Linux ]]; then
    echo "Linux native filesystem tests require a Linux ARM64 or x86-64 host." >&2
    exit 1
fi
case "$(uname -m)" in
    aarch64)
        target="aarch64-unknown-linux-gnu"
        runner_var="CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER"
        ;;
    x86_64)
        target="x86_64-unknown-linux-gnu"
        runner_var="CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"
        ;;
    *)
        echo "Linux native filesystem tests require an ARM64 or x86-64 Linux host." >&2
        exit 1
        ;;
esac
repo=$(dirname "$(dirname "$(realpath "${BASH_SOURCE[0]}")")")
cd "$repo"
sudo -n true
export NATIVE_TEST_ROOT=${NATIVE_TEST_ROOT:-$(mktemp -d /var/tmp/box-native-tests.XXXXXXXX)}
mkdir -p "$NATIVE_TEST_ROOT"
echo "Native test fixtures: $NATIVE_TEST_ROOT"
# Cargo invokes this runner for tests, while builds retain the caller's privileges.
caps=$(setpriv --list-caps)
if grep -qx 'bpf' <<<"$caps"; then
    cap_bpf="bpf"
else
    cap_bpf="cap_39"
fi
if grep -qx 'perfmon' <<<"$caps"; then
    cap_perfmon="perfmon"
else
    cap_perfmon="cap_38"
fi
loader_caps="-all,+${cap_bpf},+${cap_perfmon}"
export "$runner_var=sudo -n setpriv --reuid=$(id -u) --regid=$(id -g) --clear-groups --bounding-set=$loader_caps --inh-caps=$loader_caps --ambient-caps=$loader_caps --no-new-privs env NATIVE_TEST_ROOT=$NATIVE_TEST_ROOT"
unset CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS="--cfg box_native_kernel_tests"
cargo build --locked --target "$target" -p strands-box -p strands-box-containment --all-features
cargo test --locked --target "$target" -p strands-box --all-features --lib run::native_enforcement:: -- --nocapture --test-threads=1
cargo test --locked --target "$target" -p strands-box --all-features --test linux_native_research --test linux_native_paths --test linux_native_directories --test linux_native_policy_semantics --test linux_native_failures -- --nocapture --test-threads=1
if [[ $(uname -m) == x86_64 ]]; then
    cargo test --locked --target "$target" -p strands-box --all-features --test linux_native_x86_64 -- --nocapture --test-threads=1
fi
env "$runner_var=sudo -n env NATIVE_TEST_ROOT=$NATIVE_TEST_ROOT" \
  cargo test --locked --target "$target" -p strands-box --all-features --test linux_native_root
export RUSTFLAGS="--cfg box_native_kernel_tests --cfg box_native_test_faults"
cargo build --locked --target "$target" -p strands-box -p strands-box-containment --all-features
cargo test --locked --target "$target" -p strands-box --all-features --test linux_native_failures --test linux_native_entry_races -- --nocapture --test-threads=1
