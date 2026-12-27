#!/bin/sh
# Exercise the tap's offline build and each archive with stand-ins for Rust and lipo.
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() {
    echo "release_test: $1" >&2
    for f in log out; do
        echo "--- $f" >&2
        cat "$tmp/$f" >&2
    done
    exit 1
}
: >"$tmp/log"
: >"$tmp/out"
repo=$tmp/repo
mkdir -p "$repo/packaging" "$tmp/bin" "$tmp/home"
cp "$root/packaging/release.sh" "$repo/packaging/release.sh"
cp "$root/Cargo.toml" "$root/rust-toolchain.toml" "$repo/"

# stand_in <program>: its script, from stdin.
stand_in() {
    { echo '#!/bin/sh' && cat; } >"$tmp/bin/$1"
    chmod +x "$tmp/bin/$1"
}

for tool in gh curl; do
    stand_in "$tool" <<'MOCK'
echo "unexpected $0 $*" >>"$LOG"
exit 1
MOCK
done

# The builds: cargo writes each target's binary, which says its version.
stand_in cargo <<'MOCK'
echo "cargo $*" >>"$LOG"
while [ "$1" != --target ]; do shift; done
exe=
case "$2" in *windows*) exe=.exe ;; esac
mkdir -p "target/$2/release"
printf '#!/bin/sh\necho "optokens %s"\n' "$OPTOKENS_RELEASE" >"target/$2/release/optokens$exe"
chmod +x "target/$2/release/optokens$exe"
MOCK
stand_in rustup <<MOCK
case "\$1 \$2" in
"which cargo") echo "$tmp/bin/cargo" ;;
"target list") printf '%s\n' aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl x86_64-pc-windows-msvc ;;
esac
MOCK
stand_in lipo <<'MOCK'
case "$1" in
-create) cp "$4" "$3" ;;
-archs) echo "x86_64 arm64" ;;
esac
MOCK
stand_in file <<'MOCK'
case "$2" in
*aarch64-unknown-linux-musl*) echo "ELF 64-bit LSB executable, ARM aarch64, ${LINKAGE:-statically} linked" ;;
*x86_64-unknown-linux-musl*) echo "ELF 64-bit LSB pie executable, x86-64, ${LINKAGE:-static-pie} linked" ;;
*) echo "Mach-O universal binary" ;;
esac
MOCK
export PATH="$tmp/bin:/usr/bin:/bin" HOME="$tmp/home" LOG="$tmp/log"
cd "$repo"
packaging/release.sh build v1.2.3 out >"$tmp/out" 2>&1 || fail "build needs a published release"
[ "$(out/optokens --version)" = "optokens 1.2.3" ] || fail "version"
[ "$(grep -c '^cargo build ' "$LOG")" = 2 ] || fail "expected both Mac targets"
grep -Fqx '    url "@URL@"' out/optokens.rb || fail "Mac URL"
grep -Fqx '    sha256 "@SHA256@"' out/optokens.rb || fail "Mac hash"
for p in linux-arm64 linux-x86_64 windows-x86_64; do
    packaging/release.sh archive v1.2.3 "$p" >"$tmp/out" 2>&1 || fail "archive $p"
    name=optokens-1.2.3-$p
    case "$p" in
    linux-*)
        [ "$(tar -tzf "dist/$name.tar.gz")" = optokens ] || fail "$p archive layout"
        grep -Fq "url \"https://github.com/sunfmin/optokens/releases/download/v1.2.3/$name.tar.gz\"" out/optokens.rb || fail "$p URL"
        arch=$(echo "${p#linux-}" | tr '[:lower:]' '[:upper:]')
        grep -Fq "sha256 \"@LINUX_${arch}_SHA256@\"" out/optokens.rb || fail "$p hash"
        if LINKAGE=dynamically packaging/release.sh archive v1.2.4 "$p" >"$tmp/out" 2>&1; then
            fail "accepted a dynamically linked $p build"
        fi
        [ ! -f "dist/optokens-1.2.4-$p.tar.gz" ] || fail "packed a dynamically linked $p build"
        ;;
    windows-*) [ "$(unzip -Z1 "dist/$name.zip")" = optokens.exe ] || fail "$p archive layout" ;;
    esac
done
if grep -q '^unexpected ' "$LOG"; then fail "a build used the network"; fi
echo "release_test: ok"
