#!/bin/sh
# release.sh cut, with a stand-in for each program it builds, signs and
# publishes with: which of the tap's runs it runs again, what it says of a red
# one, what it undoes, when it exits 75 for want of a runner, that the tap's
# release serves the archives before the tap's run, what each of its two parts
# does alone, and TERM in the second.
# Nothing is fetched, built or published.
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
cp "$root/Cargo.toml" "$repo/Cargo.toml"

# stand_in <program>: its script, from stdin.
stand_in() {
    { echo '#!/bin/sh' && cat; } >"$tmp/bin/$1"
    chmod +x "$tmp/bin/$1"
}

# gh answers as GitHub does and applies --jq with jq. $GH/plan names how each
# dispatched run goes, a line a run, the last line again for every run after;
# $GH/release how the tap's release is before the cut, `draft` or `published`
# (no file: not there); an archive named in $GH/lost is never served:
#   ok      its step runs, and it ends green 195s after its dispatch
#   red     its step fails, 60s after
#   lost    GitHub gives it no runner, and fails it 903s after, as it does
#   partly  as lost, but only its macOS job: one beside it ran, green, and one
#           was skipped
#   mixed   as partly, but the job that ran failed
#   busy    as partly, but the job beside the macOS one goes on until the end
#   skipped it fails with no job but a skipped one
#   stopped someone cancels it in the queue, 60s after
#   nojobs  its workflow does not start, so it has no job
#   approval it waits for someone to approve it, and has had no runner
#   unsent  TERM comes as it is dispatched, and GitHub never has it
#   unanswered GitHub makes it, and `gh workflow run` fails, its answer lost
# Time is $GH/clock: `sleep` moves it and `date +%s` reads it, so a cut waits
# its real limits in no time. TERM comes in the first sleep that ends at
# $GH/term or later: factorium sends it to every process of the cut, so to the
# sleep and the script both.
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
    lost | partly | mixed | busy | skipped) ends=903 conclusion=failure ;;
    stopped) ends=60 conclusion=cancelled ;;
    nojobs) ends=0 conclusion=startup_failure ;;
    approval) ends=99999 conclusion=cancelled ;;
    esac
    status=completed
    [ $((now - at)) -ge "$ends" ] || {
        conclusion=
        case $kind in ok | red | partly | mixed | busy) status=in_progress ;; approval) status=waiting ;; *) status=queued ;; esac
    }
}
# went <conclusion>: a job's, as JSON: null while its run goes on.
went() { if [ "$status" = completed ]; then echo "\"$1\""; else echo null; fi; }
case "$1 $2" in
"release view")
    [ -f "$GH/release" ] || {
        echo "release not found" >&2
        exit 1
    }
    if [ "$(cat "$GH/release")" = draft ]; then d=true; else d=false; fi
    echo "{\"isDraft\": $d}" | answer
    ;;
# What the release holds, in $GH/assets: a draft's too, served only once it is
# published.
"release create" | "release upload")
    [ "$2" = upload ] || [ ! -f "$GH/release" ] || {
        echo "a release with the same tag name already exists" >&2
        exit 1
    }
    [ -f "$GH/release" ] || echo published >"$GH/release"
    mkdir -p "$GH/assets"
    for a in "$@"; do
        [ -f "$a" ] || continue
        grep -qxF "$(basename "$a")" "$GH/lost" 2>/dev/null || cp "$a" "$GH/assets/"
    done
    ;;
"release edit")
    case " $* " in *" --draft=false "*) echo published >"$GH/release" ;; esac
    ;;
"run cancel") ;;
"workflow run")
    n=$(($(echo "$runs" | grep -c .) + 1))
    kind=$(sed -n "${n}p" "$GH/plan")
    [ "$kind" != unsent ] || {
        kill -TERM "$PPID"
        exit 143
    }
    echo "${kind:-$(tail -n1 "$GH/plan")} $now" >"$GH/runs/$n"
    [ "$kind" != unanswered ] || {
        echo "HTTP 502: Server Error" >&2
        exit 1
    }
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
    partly | mixed | busy)
        case $kind in mixed) ran='"failure"' ;; busy) ran=$(went success) ;; *) ran='"success"' ;; esac
        cat <<JOBS
{"jobs": [{"id": 80$r, "conclusion": $ran, "steps": [{"name": "Test"}], "runner_id": 7},
    {"id": 81$r, "conclusion": "skipped", "steps": [], "runner_id": null},
    {"id": 90$r, "conclusion": $(went cancelled), "steps": [], "runner_id": 0}]}
JOBS
        ;;
    skipped) echo "{\"jobs\": [{\"id\": 81$r, \"conclusion\": \"skipped\", \"steps\": [], \"runner_id\": null}]}" ;;
    lost | stopped | approval) echo "{\"jobs\": [{\"id\": 81$r, \"conclusion\": \"skipped\", \"steps\": [], \"runner_id\": null},
        {\"id\": 90$r, \"conclusion\": $(went cancelled), \"steps\": [], \"runner_id\": 0}]}" ;;
    *) echo "{\"jobs\": [{\"id\": 90$r, \"conclusion\": $(went "$conclusion"), \"steps\": [{\"name\": \"Build\"}], \"runner_id\": 7}]}" ;;
    esac | answer
    ;;
"api repos/sunfmin/homebrew-tap/check-runs/90"*)
    r=${2%/annotations}
    of "${r##*/90}"
    case $kind in
    lost | partly | mixed) echo '[{"annotation_level": "failure", "message": "The job was not acquired by Runner of type hosted even after multiple attempts"}]' ;;
    red) echo '[{"annotation_level": "failure", "message": "Process completed with exit code 1."}]' ;;
    *) echo '[]' ;;
    esac | answer
    ;;
"api repos/sunfmin/homebrew-tap/check-runs/8"*) echo '[]' | answer ;;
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
[ -f "$GH/term" ] && [ "$(cat "$GH/clock")" -ge "$(cat "$GH/term")" ] || exit 0
kill -TERM "$PPID"
exit 143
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
# A download from the tap's release is its archive once it is published, as
# GitHub serves it; any other, the published macOS archive, signed.
stand_in curl <<'MOCK'
while [ "$1" != -o ]; do shift; done
case "$3" in
*/releases/download/optokens-v1.2.3/*)
    a=$GH/assets/$(basename "$3")
    [ "$(cat "$GH/release" 2>/dev/null)" = published ] && [ -f "$a" ] || {
        echo "curl: (22) The requested URL returned error: 404" >&2
        exit 22
    }
    cp "$a" "$2"
    ;;
*) cp "$GH/macos.tar.gz" "$2" ;;
esac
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

# github <kind of run>...: GitHub before a cut, its runs to go as the kinds
# say, the tap's release as $RELEASE says (draft, published, or nothing: not
# there), the archive $LOST names never served.
GH=$tmp/gh
github() {
    rm -rf "$GH"
    mkdir -p "$GH/runs"
    echo 1000 >"$GH/clock"
    printf '%s\n' "$@" >"$GH/plan"
    [ -z "${RELEASE:-}" ] || echo "$RELEASE" >"$GH/release"
    [ -z "${LOST:-}" ] || echo "$LOST" >"$GH/lost"
    echo macos >"$GH/optokens"
    tar -czf "$GH/macos.tar.gz" -C "$GH" optokens
    git init --quiet --bare -b main "$GH/bucket.git"
}
# release <argument>...: release.sh on that GitHub, polled each minute, its
# limit $wait (nothing for the default).
wait=
release() {
    : >"$tmp/log"
    env -u DIST HOME="$tmp/home" PATH="$tmp/bin:/usr/bin:/bin" LOG="$tmp/log" GH="$GH" \
        RELEASE_POLL=60 RELEASE_WAIT_LIMIT="$wait" \
        sh "$repo/packaging/release.sh" "$@" >"$tmp/out" 2>&1
}
# cut_as <RELEASE_WAIT_LIMIT, or nothing for the default> <kind of run>...:
# `release.sh cut v1.2.3` on a GitHub of those runs.
cut_as() {
    wait=$1
    shift
    github "$@"
    release cut v1.2.3
}
# exits <code> <RELEASE_WAIT_LIMIT, or nothing> <kind of run>...: cut_as ends
# with that exit code: 75 tells factorium that the release host had no room, and
# to cut again by itself; 1, that something is wrong.
exits() {
    code=$1 got=0
    shift
    cut_as "$@" || got=$?
    [ "$got" = "$code" ] || fail "the cut whose runs go '$*' (limit first) exited $got, not $code"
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
# cancelled_first: the one run cancelled was, before the tag was taken away.
cancelled_first() {
    [ "$(grep -n '^gh run cancel ' "$tmp/log" | cut -d: -f1)" -lt "$(grep -n '^took away ' "$tmp/log" | cut -d: -f1)" ] ||
        fail "the tag was taken away before the run was cancelled"
}

# Two runs GitHub never gave a runner, then a green one, fit in the default
# limit, on one build, one upload and one push of the tag.
cut_as '' lost lost ok || fail "the cut failed though its third run was to be green"
logged 3 '^gh workflow run ' "dispatches after two lost runs"
logged 5 '^cargo ' "builds, one a target"
logged 0 '^gh release upload ' "uploads to a release not there"
logged 1 '^gh release create ' "releases made"
logged 0 '^gh run cancel ' "cancelled runs"
undone
[ "$(grep -c 'The job was not acquired by Runner of type hosted' "$tmp/out")" = 2 ] ||
    fail "the cut did not say of each lost run why it ran it again"
said '^release: optokens v1.2.3 is published' "it published"

# So is a run whose macOS job alone was never given a runner, beside jobs that
# ran green or were skipped.
cut_as '' partly ok || fail "the cut failed though only its macOS job had no runner, and its second run was green"
logged 2 '^gh workflow run ' "dispatches after a run whose macOS job had no runner"
undone
[ "$(grep -c 'The job was not acquired by Runner of type hosted' "$tmp/out")" = 1 ] ||
    fail "the cut did not say why it ran the run again"

# A run with a job that ran and failed is not run again, whatever another job
# lacked; nor is one none of whose jobs waited for a runner.
for kind in mixed skipped; do
    exits 1 '' "$kind" ok
    logged 1 '^gh workflow run ' "dispatches after a run that was $kind"
    undone
done

# A run whose step failed fails the cut at once, with its annotations and log.
exits 1 '' red ok
logged 1 '^gh workflow run ' "dispatches after a failed step"
logged 0 '^gh run cancel ' "cancelled runs"
undone
said "the failed step's log" "the failed log"
said 'Process completed with exit code 1' "the annotations"

# A run someone cancelled in the queue, or whose workflow did not start, had
# no runner either, and is not run again.
for kind in stopped nojobs; do
    exits 1 '' "$kind" ok
    logged 1 '^gh workflow run ' "dispatches after a run that was $kind"
    undone
done

# Nor is one that ran and failed, or was cancelled, after a run that lacked a
# runner: the last run decides.
for kind in red mixed stopped; do
    exits 1 '' lost "$kind"
    logged 2 '^gh workflow run ' "dispatches of a lost run and one that was $kind"
    undone
done

# No run is ever given a runner: the cut ends within its limit with exit 75,
# naming why, and cancels the run still queued before it takes the tag away.
exits 75 '' lost
[ "$(cat "$GH/clock")" -le 3460 ] || fail "the cut waited past its 2400s and a poll"
logged 3 '^gh workflow run ' "dispatches within the limit"
logged 1 '^gh run cancel 3 ' "cancels of the run still queued"
undone
cancelled_first
said "still 'queued ' after 2400s: .*; GitHub gave no runner to run 1 2$" "why it gave up"

# A dispatch that fails though GitHub made its run, the first or one after a
# run never given a runner, fails the cut, which cancels that run before it
# takes the tag away.
unanswered() {
    cut_as '' "$@" && fail "the cut passed a dispatch that failed"
    logged "$#" '^gh workflow run ' "dispatches up to the one that failed"
    logged 1 '^gh run cancel ' "cancelled runs after a dispatch that failed"
    logged 1 "^gh run cancel $# " "cancels of the run whose dispatch failed"
    undone
    cancelled_first
}
unanswered unanswered
unanswered lost unanswered

# The limit up on a run still going is want of a runner when a job waits for one
# and those that ran are green, or when a run before it lacked one, which took
# the time this one needed, and no job of it failed. It is none when a job
# failed, whatever another waits for or the run before lacked; nor, with no run
# lost before it, when a job has its runner and goes on; nor when the run waits
# for a person.
for case in "75 partly" "75 lost partly" "75 lost ok" "75 lost busy" \
    "1 ok" "1 busy" "1 mixed" "1 lost mixed" "1 approval" "1 lost approval"; do
    runs=${case#* }
    # shellcheck disable=SC2086 # a kind a word
    case $runs in lost*) exits "${case%% *}" 1100 $runs ;; *) exits "${case%% *}" 100 $runs ;; esac
    logged 1 '^gh run cancel ' "cancels of the run going at the limit"
    undone
    cancelled_first
done

# A lost run that ends with the limit up is not run again, nor cancelled.
exits 75 905 lost
logged 1 '^gh workflow run ' "dispatches with the limit up"
logged 0 '^gh run cancel ' "cancels of a run that has ended"
undone
said "ended 'completed failure'; GitHub gave no runner to run 1$" "why it gave up"

# A release a failed try left there as a draft takes the archives again and is
# published before the tap's run is dispatched; one there published is left
# published.
RELEASE=draft cut_as '' ok || fail "the cut failed on a release left as a draft"
logged 1 '^gh release upload .* --clobber ' "uploads to the draft"
logged 0 '^gh release create ' "releases made over the draft"
logged 1 '^gh release edit optokens-v1.2.3 -R sunfmin/homebrew-tap --draft=false$' "publishes of the draft"
[ "$(grep -n '^gh release edit ' "$tmp/log" | cut -d: -f1)" -lt "$(grep -n '^gh workflow run ' "$tmp/log" | cut -d: -f1)" ] ||
    fail "the draft was not published before the tap's run was dispatched"
RELEASE=published cut_as '' ok || fail "the cut failed on a release already published"
logged 1 '^gh release upload .* --clobber ' "uploads to the published release"
logged 0 '^gh release edit ' "edits of a release already published"
[ "$(cat "$GH/release")" = published ] || fail "the published release did not stay published"

# An archive the tap's release does not serve fails the cut before the tap's
# run, naming its URL; nothing was pushed to undo.
LOST=optokens-1.2.3-windows-x86_64.zip RELEASE=published cut_as '' ok && fail "the cut passed with an archive not served"
logged 0 '^gh workflow run ' "dispatches with an archive not served"
logged 0 '^pushed ' "pushes with an archive not served"
said 'https://github.com/sunfmin/homebrew-tap/releases/download/optokens-v1.2.3/optokens-1.2.3-windows-x86_64.zip cannot be downloaded' "the URL it could not download"

# The cut's two parts, as factorium.toml's [cut] runs them. prepare, its step,
# builds and puts the archives on the tap's release, and neither tags nor
# dispatches. An assignment before a function outlives its call in a POSIX sh.
unset LOST RELEASE
wait=
github lost lost ok
release prepare v1.2.3 || fail "prepare failed"
logged 5 '^cargo ' "prepare's builds, one a target"
logged 1 '^gh release create ' "releases prepare made"
logged 0 '^pushed ' "tags prepare pushed"
logged 0 '^gh workflow run ' "runs prepare dispatched"

# publish, its wait, builds nothing, and its limit counts from its own start,
# however long ago prepare's was.
echo 9000 >"$GH/clock"
release publish v1.2.3 || fail "publish failed after prepare"
logged 0 '^cargo ' "builds of publish"
logged 0 '^gh release ' "changes publish made to the tap's release"
logged 3 '^gh workflow run ' "runs publish dispatched"
undone
git -C "$GH/bucket.git" show HEAD:bucket/optokens.json | grep -q '"version": "1.2.3"' ||
    fail "publish did not push the Scoop manifest"

# publish hands factorium the 75 of a cut GitHub gave no runner.
github lost
release prepare v1.2.3 || fail "prepare failed"
got=0
release publish v1.2.3 || got=$?
[ "$got" = 75 ] || fail "publish with no run ever started exited $got, not 75"
undone

# publish takes only what prepare left for this version at this commit.
publish_refused() {
    release publish "$1" && fail "publish passed $2"
    said "packaging/release.sh prepare $1" "to prepare it $2"
    logged 0 '^pushed ' "tags pushed $2"
}
publish_refused v1.2.4 "for a version not prepared"
git -C "$repo" commit --quiet --allow-empty -m later
publish_refused v1.2.3 "at a commit not prepared"

# terminated <clock, or nothing> <kind of run>...: publish, TERM sent at that
# time.
terminated() {
    at=$1
    shift
    github "$@"
    release prepare v1.2.3 || fail "prepare failed"
    [ -z "$at" ] || echo "$at" >"$GH/term"
    release publish v1.2.3 && fail "publish passed though TERM ended it"
    logged 0 '^gh run cancel ' "runs cancelled on TERM"
    logged 1 '^pushed refs/tags/v1.2.3$' "the tag's pushes before TERM"
}

# TERM with a run going leaves the tag and the run both, and says so.
terminated 1060 ok
logged 0 '^took away ' "the times TERM took away the tag of a run going"
said '^release: stopped: .*v1.2.3.*/actions/runs/1' "what it left"
git -C "$tmp/origin.git" update-ref -d refs/tags/v1.2.3

# TERM with no run going, after one never given a runner or before the first
# was dispatched, takes the tag away: nothing would ever publish it.
terminated 2000 lost ok
logged 1 '^gh workflow run ' "dispatches before TERM"
undone
terminated '' unsent
undone
logged 1 '^gh run list ' "looks for a run, the one before the dispatch alone, when TERM leaves 2s"
echo "cut_test: ok"
