#!/bin/sh
# release.sh's desc: Cargo.toml's description passes check-desc, each kind of
# desc the installers must not show is refused, and dry refuses a bad one
# before it builds anything, as it refuses a skill not saying `Use when`.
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
# A skill whose description does not begin `Use when` is refused, naming the
# rule, before anything is built; folded or quoted, it is read on one line.
printf '[package]\nname = "optokens"\ndescription = "Keeps secrets"\n' >"$repo/Cargo.toml"
mkdir -p "$repo/skills/optokens"
for skill in 'description: "Keeps secrets. Use when a task needs one"' 'description: >\n  Keeps secrets.\n  Use when a task needs one'; do
    printf -- "---\nname: optokens\n$skill\n---\n" >"$repo/skills/optokens/SKILL.md"
    if out=$("$repo/packaging/release.sh" dry 2>&1); then
        fail "dry took a skill description not beginning Use when"
    fi
    case "$out" in
    "release: skills/optokens/SKILL.md's description does not begin with \`Use when\`, saying when an agent should reach for optokens: Keeps secrets. Use when a task needs one") ;;
    *) fail "dry did not refuse for the skill's description: $out" ;;
    esac
done
echo "desc_test: ok"
