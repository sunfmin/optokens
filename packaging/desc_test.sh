#!/bin/sh
# release.sh's desc: Cargo.toml's description passes check-desc, each kind of
# desc the installers must not show is refused, and dry refuses a bad one
# before it builds anything.
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() {
    echo "desc_test: $1" >&2
    exit 1
}
"$root/packaging/release.sh" check-desc >/dev/null 2>&1 || fail "Cargo.toml's description is refused: $("$root/packaging/release.sh" check-desc 2>&1)"
long=$(printf 'Keeps %080d' 0)
for bad in "" "optokens keeps secrets" "Optokens keeps secrets" "The x binary: parses a command" "Parses a command line" "Keeps secrets." "$long"; do
    if "$root/packaging/release.sh" check-desc "$bad" >/dev/null 2>&1; then
        fail "check-desc took '$bad'"
    fi
done
repo=$tmp/repo
mkdir -p "$repo/packaging"
cp "$root/packaging/release.sh" "$repo/packaging/release.sh"
printf '[package]\nname = "optokens"\ndescription = "The x binary: parses a command"\n' >"$repo/Cargo.toml"
if out=$("$repo/packaging/release.sh" dry 2>&1); then
    fail "dry took the desc 'The x binary: parses a command'"
fi
case "$out" in
"release: the desc 'The x binary: parses a command' says"*) ;;
*) fail "dry did not refuse for the desc: $out" ;;
esac
echo "desc_test: ok"
