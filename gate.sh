#!/bin/sh
set -eu
cd "$(dirname "$0")"
[ -d "$HOME/.cargo/bin" ] && PATH="$HOME/.cargo/bin:$PATH"

cargo fmt --check
cargo clippy --all-targets --quiet -- -D warnings
# The Windows build, checked (not linked or run: there is no Windows host), so a
# Windows-only branch cannot rot. rust-toolchain.toml installs its target.
cargo clippy --all-targets --target x86_64-pc-windows-msvc --quiet -- -D warnings
# Each platform built besides macOS, checked with the release's flags before the
# tests run (the dry release below builds them all, later and slower).
packaging/release.sh check
# No C on any target (ADR 0010; opcore's decision record 1): `cargo tree -i`
# prints nothing, or fails, for a crate that is not built.
for c in cc cmake; do
    if cargo tree --quiet -e build,normal --target all -i "$c" 2>/dev/null | grep -q .; then
        echo "gate: $c, which builds C, is in the dependency tree: cargo tree --target all -i $c"
        exit 1
    fi
done
slimfit check
require_version() {
    said=$("$1" --version 2>&1) || said="no $1: $said"
    has=$(printf '%s\n' "$said" | sed -nE "s/^$1 ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p")
    if [ "$(printf '%s\n' "$2" "$has" | sort -t. -k1,1n -k2,2n -k3,3n | sed -n 1p)" != "$2" ]; then
        echo "gate: \`$1 check\` needs $1 $2 or newer, got '$said'. Run brew upgrade sunfmin/tap/$1 (or brew install sunfmin/tap/$1)." >&2
        exit 1
    fi
}
require_version truefit 0.1.44
truefit check
docfit check
# Check the five development builds, then the release build and formula.
for s in packaging/release.sh packaging/push_file_test.sh packaging/release_test.sh packaging/desc_test.sh; do sh -n "$s"; done
packaging/push_file_test.sh
packaging/release_test.sh
packaging/desc_test.sh
DIST=.slimfit/out/dist packaging/release.sh dry
require_version sendoff 0.1.2
sendoff check
# Without tags, a build still stamps the
# development form: Cargo.toml's version + the commit count + the hash.
tagless=$PWD/.slimfit/out/tagless
rm -rf "$tagless"
git clone --quiet --no-tags . "$tagless"
CARGO_TARGET_DIR=$PWD/.slimfit/out/tagless-target cargo build --release --quiet --manifest-path "$tagless/Cargo.toml"
want="optokens $(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)+$(git -C "$tagless" rev-list --count HEAD).g$(git -C "$tagless" rev-parse --short HEAD)"
said=$(.slimfit/out/tagless-target/release/optokens --version)
[ "$said" = "$want" ] || { echo "gate: a tagless clone says '$said', not '$want'"; exit 1; }
echo "gate: ok"
