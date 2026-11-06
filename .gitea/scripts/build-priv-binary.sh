#!/usr/bin/env bash
# Builds the node helper `hlctrl-priv` for x86_64-unknown-linux-musl, checks that the
# result is a static executable, smoke-tests it, and stages it with its checksum:
#
#   <OUT_DIR>/hlctrl-priv-x86_64-unknown-linux-musl
#   <OUT_DIR>/hlctrl-priv-x86_64-unknown-linux-musl.sha256   (`sha256sum` format)
#
# The smoke test runs `hlctrl-priv --version` and requires it to print the root
# Cargo.toml's [workspace.package] version.
#
# This is the binary a release signs and publishes (stash-tested-priv.sh keeps it,
# release.yml signs that file), so it is built from nothing a CI cache supplied: the
# cargo caches (~/.cargo/registry, ~/.cargo/git, target/) are written by jobs that run
# unarmed PR code, and cargo trusts an extracted registry source and a fingerprinted
# rlib as they are. The build therefore uses a fresh CARGO_HOME and a fresh target
# directory in a temp dir removed on exit: `cargo fetch --locked` downloads every
# dependency and checks it against Cargo.lock's checksum, then the build runs
# `--frozen` (offline, lock unchanged). Nothing the job's restored cache holds is read.
#
# The musl target must already be installed (dtolnay/rust-toolchain `targets:`).
# Run from the repository root.
#
# Inputs (env):
#   OUT_DIR   where to stage the files (default: dist/hlctrl-priv)
set -euo pipefail
shopt -s inherit_errexit

target=x86_64-unknown-linux-musl
name=hlctrl-priv-x86_64-unknown-linux-musl
out_dir="${OUT_DIR:-dist/hlctrl-priv}"

build_root=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/priv-build.XXXXXX")
trap 'rm -rf "${build_root}"' EXIT
export CARGO_HOME="${build_root}/cargo-home" CARGO_TARGET_DIR="${build_root}/target"
cargo fetch --locked --target "${target}"
cargo build --release --frozen -p hlctrl-priv --target "${target}"
bin="${CARGO_TARGET_DIR}/${target}/release/hlctrl-priv"

# A static glibc-free binary is what lets one file run on every node. `file` calls a
# non-PIE one "statically linked" and a PIE one "static-pie linked"; glibc's ldd says
# "not a dynamic executable" for the first and "statically linked" for the second.
described=$(file -b "${bin}")
echo "file: ${described}"
case "${described}" in
  *"statically linked"* | *"static-pie linked"*) ;;
  *)
    echo "::error::${bin} is not statically linked: ${described}"
    exit 1
    ;;
esac
ldd_out=$(ldd "${bin}" 2>&1 || true)
echo "ldd: ${ldd_out}"
case "${ldd_out}" in
  *"not a dynamic executable"* | *"statically linked"*) ;;
  *)
    echo "::error::ldd reports ${bin} as dynamic: ${ldd_out}"
    exit 1
    ;;
esac

expected=$(awk '
  /^\[/ { in_table = ($0 == "[workspace.package]") }
  in_table && /^version *=/ { sub(/^version *= *"/, ""); sub(/".*$/, ""); print; exit }
' Cargo.toml)
if [ -z "${expected}" ]; then
  echo "::error::no [workspace.package] version in Cargo.toml"
  exit 1
fi
reported=$("${bin}" --version)
if [ "${reported}" != "hlctrl-priv ${expected}" ]; then
  echo "::error::'${bin} --version' printed '${reported}', expected 'hlctrl-priv ${expected}'"
  exit 1
fi
echo "smoke test ok: ${reported}"

# The sample policy must pass the helper's own validation (the file is not root-owned
# here, and this runner is not the node, hence the two flags).
"${bin}" check-policy packaging/policy.example.yaml --no-owner-check --no-host-check

mkdir -p "${out_dir}"
install -m 0755 "${bin}" "${out_dir}/${name}"
(cd "${out_dir}" && sha256sum "${name}" >"${name}.sha256")
cat "${out_dir}/${name}.sha256"
