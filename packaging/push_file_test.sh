#!/bin/sh
# A bad Windows download never reaches Scoop. A good manifest lands even
# when another tool updates the bucket between the clone and the push.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

git init --quiet --bare -b main "$work/tap.git"
git clone --quiet "file://$work/tap.git" "$work/seed" 2>/dev/null
echo seed >"$work/seed/README"
git -C "$work/seed" add README
git -C "$work/seed" commit --quiet -m seed
git -C "$work/seed" push --quiet origin HEAD

mkdir "$work/bin"
cat >"$work/bin/gh" <<GH
#!/bin/sh
# gh repo clone <repo> <dir> -- <git clone args>
[ "\$1 \$2 \$3" = "repo clone sunfmin/scoop-bucket" ] || { echo "stand-in gh: \$*" >&2; exit 2; }
dir=\$4
shift 5
git clone "\$@" "file://$work/tap.git" "\$dir"
if [ ! -e "$work/raced" ]; then
    touch "$work/raced"
    git clone --quiet "file://$work/tap.git" "$work/other"
    mkdir -p "$work/other/bucket"
    echo other >"$work/other/bucket/other.json"
    git -C "$work/other" add bucket/other.json
    git -C "$work/other" commit --quiet -m "other 1.0.0"
    git -C "$work/other" push --quiet origin HEAD
fi
GH
cat >"$work/bin/curl" <<'SH'
#!/bin/sh
set -eu
while [ "$1" != -o ]; do shift; done
name=$(basename "$2")
[ "$3" = "https://github.com/sunfmin/optokens/releases/download/v9.9.9/$name" ] || exit 1
cp "$assets/$name" "$2"
SH
chmod +x "$work/bin/gh" "$work/bin/curl"

export PATH="$work/bin:$PATH" assets="$work"
zip=optokens-9.9.9-windows-x86_64.zip
echo mine >"$work/$zip"
echo wrong >"$work/SHA256SUMS"
if packaging/release.sh scoop v9.9.9 2>"$work/err"; then exit 1; fi
grep -q 'does not match SHA256SUMS' "$work/err"
[ ! -e "$work/raced" ]
(cd "$work" && shasum -a 256 "$zip" >SHA256SUMS)
packaging/release.sh scoop v9.9.9 2>"$work/err" || {
    cat "$work/err" >&2
    echo "push_file_test: the Scoop update failed after the other tool pushed" >&2
    exit 1
}
[ -e "$work/raced" ] || { echo "push_file_test: the other tool never pushed" >&2; exit 1; }
grep -q 'rebasing' "$work/err" || { echo "push_file_test: the push was never rejected, so nothing raced" >&2; exit 1; }
got=$(git -C "$work/tap.git" log --format=%s main | tr '\n' ',')
[ "$got" = "optokens 9.9.9,other 1.0.0,seed," ] || {
    echo "push_file_test: the bucket's history is '$got'" >&2
    exit 1
}
git -C "$work/tap.git" show main:bucket/optokens.json | jq -e \
    --arg url "https://github.com/sunfmin/optokens/releases/download/v9.9.9/$zip" \
    --arg hash "$(cut -d' ' -f1 "$work/SHA256SUMS")" \
    '.version == "9.9.9" and .architecture."64bit" == { url: $url, hash: $hash }' >/dev/null
echo "push_file_test: ok"
