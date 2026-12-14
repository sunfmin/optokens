#!/bin/sh
# The fast gate (factorium.toml): fmt, clippy (native and for Windows), the release's check of the other platforms, no crate that builds C, then slimfit runs the tests once and checks them against .slimfit/baseline.json, then truefit checks every tie it judges without the real system (its stand-ins' contracts and the decisions' promises), then docfit checks this repo's own documents, then the release script short of publishing, its desc, its push racing another cut's and its cut on stand-ins, then the version a tagless clone stamps.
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
# Every tie truefit judges without the real system, in one run (`truefit
# check --help`): each stand-in declared and answering its cases, each promise
# a decision makes checked by its test. A truefit older than 0.1.44, the first
# with `check`, is refused here naming the upgrade, never run in an older
# step's place.
truefit_said=$(truefit --version 2>&1) || truefit_said="no truefit: $truefit_said"
truefit_has=$(printf '%s\n' "$truefit_said" | sed -n 's/^truefit \([0-9]*\.[0-9]*\.[0-9]*\).*/\1/p')
if [ "$(printf '%s\n' 0.1.44 "$truefit_has" | sort -t. -k1,1n -k2,2n -k3,3n | sed -n 1p)" != 0.1.44 ]; then
    echo "gate: \`truefit check\` needs truefit 0.1.44 or newer, and this is: $truefit_said. Upgrade it: brew upgrade sunfmin/tap/truefit (or brew install sunfmin/tap/truefit)." >&2
    exit 1
fi
truefit check
docfit check
# The release script, as far as it goes without publishing: all five platforms
# built (macOS as one universal binary), each binary's arch checked, the
# formula and the Scoop manifest written.
for s in packaging/release.sh packaging/push_file_test.sh packaging/cut_test.sh packaging/desc_test.sh; do sh -n "$s"; done
packaging/push_file_test.sh
packaging/cut_test.sh
packaging/desc_test.sh
for good in v0.1.0 v1.22.333; do packaging/release.sh check-tag "$good"; done
for bad in "" v1 v1.2 1.2.3 v1.2.3.4 v1..3 v1.2.x "v1.2.3;x"; do
    if packaging/release.sh check-tag "$bad" 2>/dev/null; then echo "gate: release.sh takes \"$bad\""; exit 1; fi
done
DIST=.slimfit/out/dist packaging/release.sh dry
# A cut fails on a macOS binary not signed with Developer ID (ADR 0022): the
# dry build's is signed ad hoc by the linker alone.
if packaging/release.sh signed .slimfit/out/dist/macos/optokens 2>/dev/null; then
    echo "gate: release.sh signed takes an ad hoc signature"
    exit 1
fi
# Without tags (factorium's promotion clone), a build still stamps the
# development form: Cargo.toml's version + the commit count + the hash.
tagless=$PWD/.slimfit/out/tagless
rm -rf "$tagless"
git clone --quiet --no-tags . "$tagless"
CARGO_TARGET_DIR=$PWD/.slimfit/out/tagless-target cargo build --release --quiet --manifest-path "$tagless/Cargo.toml"
want="optokens $(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)+$(git -C "$tagless" rev-list --count HEAD).g$(git -C "$tagless" rev-parse --short HEAD)"
said=$(.slimfit/out/tagless-target/release/optokens --version)
[ "$said" = "$want" ] || { echo "gate: a tagless clone says '$said', not '$want'"; exit 1; }
echo "gate: ok"
