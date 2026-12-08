#!/bin/sh
# release.sh cut, with a stand-in for each program it builds, signs and
# publishes with: which of the tap's runs it runs again, what it says of a red
# one, and what it undoes. Nothing is fetched, built or published.
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() {
    echo "cut_test: $1" >&2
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

# stand_in <program>: its script, from stdin.
stand_in() {
    { echo '#!/bin/sh' && cat; } >"$tmp/bin/$1"
    chmod +x "$tmp/bin/$1"
}

# gh answers as GitHub does and applies --jq with jq. $GH/plan names how each
# dispatched run goes, a line a run, the last line again for every run after:
#   ok      its step runs, and it ends green 195s after its dispatch
#   red     its step fails, 60s after
#   lost    GitHub gives it no runner, and fails it 903s after, as it does
#   stopped someone cancels it in the queue, 60s after
#   nojobs  its workflow does not start, so it has no job
# Time is $GH/clock: `sleep` moves it and `date +%s` reads it, so a cut waits
# its real limits in no time.
stand_in gh <<'MOCK'
echo "gh $*" >>"$LOG"
jq= last=
for a in "$@"; do
    [ "$last" = --jq ] && jq=$a
    last=$a
done
answer() { if [ -n "$jq" ]; then jq -r "$jq"; else cat; fi; }
now=$(cat "$GH/clock")
runs=$(ls "$GH/runs" | sort -n)
# of <run>: its kind, and its status and conclusion now.
of() {
    read -r kind at <"$GH/runs/$1"
    case $kind in
    ok) ends=195 conclusion=success ;;
    red) ends=60 conclusion=failure ;;
    lost) ends=903 conclusion=failure ;;
    stopped) ends=60 conclusion=cancelled ;;
    nojobs) ends=0 conclusion=startup_failure ;;
    esac
    status=completed
    [ $((now - at)) -ge "$ends" ] || status=queued conclusion=
}
case "$1 $2" in
"release view" | "release upload" | "run cancel") ;;
"workflow run")
    n=$(($(echo "$runs" | grep -c .) + 1))
    kind=$(sed -n "${n}p" "$GH/plan")
    echo "${kind:-$(tail -n1 "$GH/plan")} $now" >"$GH/runs/$n"
    ;;
"run list")
    for r in $runs; do echo "{\"databaseId\": $r, \"displayTitle\": \"optokens v1.2.3\"}"; done | jq -s . | answer
    ;;
"run view")
    of "$3"
    case " $* " in
    *" --log-failed "*) [ "$kind" != red ] || echo "the failed step's log" ;;
    *) echo "{\"status\": \"$status\", \"conclusion\": \"$conclusion\"}" | answer ;;
    esac
    ;;
"api repos/sunfmin/homebrew-tap/actions/runs/"*)
    r=${2%/jobs}
    r=${r##*/}
    # The first read of each run's jobs fails, as GitHub's API at times does:
    # gh prints the error's body on stdout, --jq not applied, run 2's with no
    # newline after it.
    [ -f "$GH/read$r" ] || {
        : >"$GH/read$r"
        printf '{"message":"Server Error","status":"502"}'
        [ "$r" = 2 ] || echo
        exit 1
    }
    of "$r"
    case $kind in
    nojobs) echo '{"jobs": []}' ;;
    lost | stopped) echo "{\"jobs\": [{\"id\": 90$r, \"steps\": [], \"runner_id\": 0}]}" ;;
    *) echo "{\"jobs\": [{\"id\": 90$r, \"steps\": [{\"name\": \"Build\"}], \"runner_id\": 7}]}" ;;
    esac | answer
    ;;
"api repos/sunfmin/homebrew-tap/check-runs/90"*)
    r=${2%/annotations}
    of "${r##*/90}"
    case $kind in
    lost) echo '[{"annotation_level": "failure", "message": "The job was not acquired by Runner of type hosted even after multiple attempts"}]' ;;
    red) echo '[{"annotation_level": "failure", "message": "Process completed with exit code 1."}]' ;;
    *) echo '[]' ;;
    esac | answer
    ;;
"api repos/sunfmin/homebrew-tap/contents/Formula/optokens.rb")
    printf '  version "1.2.3"\n    url "https://tap/macos.tar.gz"\n    sha256 "%s"\n' \
        "$(shasum -a 256 "$GH/macos.tar.gz" | cut -d' ' -f1)"
    ;;
"repo clone") git clone --quiet "$GH/bucket.git" "$4" 2>/dev/null ;;
*)
    echo "the stand-in gh has no: $*" >&2
    exit 1
    ;;
esac
MOCK
stand_in sleep <<'MOCK'
echo $(($(cat "$GH/clock") + $1)) >"$GH/clock"
MOCK
stand_in date <<'MOCK'
cat "$GH/clock"
MOCK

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
*aarch64-unknown-linux*) echo "ELF 64-bit LSB executable, ARM aarch64, statically linked" ;;
*x86_64-unknown-linux*) echo "ELF 64-bit LSB executable, x86-64, statically linked" ;;
*windows*) echo "PE32+ executable (console) x86-64" ;;
*) echo "Mach-O universal binary" ;;
esac
MOCK
# Every download is the published macOS archive, signed.
stand_in curl <<'MOCK'
while [ "$1" != -o ]; do shift; done
cp "$GH/macos.tar.gz" "$2"
MOCK
stand_in codesign <<'MOCK'
[ "$1" = -dv ] || exit 0
printf 'Authority=Developer ID Application: A Person (ABCDE12345)\nTeamIdentifier=ABCDE12345\n' >&2
MOCK
for t in zig cargo-zigbuild cargo-xwin ruby; do stand_in "$t" </dev/null; done

# Origin logs each push.
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init --quiet --bare -b main "$tmp/origin.git"
cat >"$tmp/origin.git/hooks/post-receive" <<'HOOK'
#!/bin/sh
while read -r old new ref; do
    case "$new" in *[!0]*) echo "pushed $ref" ;; *) echo "took away $ref" ;; esac >>"$LOG"
done
HOOK
chmod +x "$tmp/origin.git/hooks/post-receive"
git -C "$repo" init --quiet -b main
git -C "$repo" add packaging
git -C "$repo" commit --quiet -m seed
git -C "$repo" remote add origin "$tmp/origin.git"

# cut_as <RELEASE_WAIT_LIMIT, or nothing for the default> <kind of run>...:
# `release.sh cut v1.2.3`, its runs going as the kinds say, polled each minute.
GH=$tmp/gh
cut_as() {
    wait=$1
    shift
    rm -rf "$GH"
    mkdir -p "$GH/runs"
    echo 1000 >"$GH/clock"
    printf '%s\n' "$@" >"$GH/plan"
    echo macos >"$GH/optokens"
    tar -czf "$GH/macos.tar.gz" -C "$GH" optokens
    git init --quiet --bare -b main "$GH/bucket.git"
    : >"$tmp/log"
    env -u DIST HOME="$tmp/home" PATH="$tmp/bin:/usr/bin:/bin" LOG="$tmp/log" GH="$GH" \
        RELEASE_POLL=60 RELEASE_WAIT_LIMIT="$wait" \
        sh "$repo/packaging/release.sh" cut v1.2.3 >"$tmp/out" 2>&1
}
# logged <n> <pattern> <what>: the log holds <n> lines of <pattern>.
logged() {
    found=$(grep -c -- "$2" "$tmp/log") || true
    [ "$found" = "$1" ] || fail "$3: $found, not $1"
}
# said <pattern> <what>: the cut printed it.
said() {
    grep -q -- "$1" "$tmp/out" || fail "the cut did not say $2"
}
# undone: the tag was pushed once and taken away after.
undone() {
    logged 1 '^pushed refs/tags/v1.2.3$' "the tag's pushes"
    logged 1 '^took away refs/tags/v1.2.3$' "the times the tag was taken away"
}

# Two runs GitHub never gave a runner, then a green one, fit in the default
# limit, on one build, one upload and one push of the tag.
cut_as '' lost lost ok || fail "the cut failed though its third run was to be green"
logged 3 '^gh workflow run ' "dispatches after two lost runs"
logged 5 '^cargo ' "builds, one a target"
logged 1 '^gh release upload ' "uploads of the archives"
logged 0 '^gh run cancel ' "cancelled runs"
undone
[ "$(grep -c 'The job was not acquired by Runner of type hosted' "$tmp/out")" = 2 ] ||
    fail "the cut did not say of each lost run why it ran it again"
said '^release: optokens v1.2.3 is published' "it published"

# A run whose step failed fails the cut at once, with its annotations and log.
cut_as '' red ok && fail "the cut passed a run whose step failed"
logged 1 '^gh workflow run ' "dispatches after a failed step"
logged 0 '^gh run cancel ' "cancelled runs"
undone
said "the failed step's log" "the failed log"
said 'Process completed with exit code 1' "the annotations"

# A run someone cancelled in the queue, or whose workflow did not start, had
# no runner either, and is not run again.
for kind in stopped nojobs; do
    cut_as '' "$kind" ok && fail "the cut passed a run that was $kind"
    logged 1 '^gh workflow run ' "dispatches after a run that was $kind"
    undone
done

# No run is ever given a runner: the cut ends within its limit, naming why, and
# cancels the run still queued before it takes the tag away.
cut_as '' lost && fail "the cut passed with no run ever started"
[ "$(cat "$GH/clock")" -le 3460 ] || fail "the cut waited past its 2400s and a poll"
logged 3 '^gh workflow run ' "dispatches within the limit"
logged 1 '^gh run cancel 3 ' "cancels of the run still queued"
undone
[ "$(grep -n '^gh run cancel ' "$tmp/log" | cut -d: -f1)" -lt "$(grep -n '^took away ' "$tmp/log" | cut -d: -f1)" ] ||
    fail "the tag was taken away before the run was cancelled"
said "still 'queued ' after 2400s: .*; GitHub gave no runner to run 1 2$" "why it gave up"

# A lost run that ends with the limit up is not run again, nor cancelled.
cut_as 905 lost && fail "the cut passed with its one run lost"
logged 1 '^gh workflow run ' "dispatches with the limit up"
logged 0 '^gh run cancel ' "cancels of a run that has ended"
undone
said "ended 'completed failure'; GitHub gave no runner to run 1$" "why it gave up"
echo "cut_test: ok"
