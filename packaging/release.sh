#!/bin/sh
# sendoff and the tap call build for the universal Mac binary and formula.
# The gate cross-builds Linux and Windows with dry. On a tag the native
# runners build those archives, then sendoff calls scoop (ADR 0029).
set -eu
cd "$(dirname "$0")/.."

PATH="$PATH:$HOME/.cargo/bin:$HOME/.local/share/mise/shims"
export PATH

NAME=optokens
REPO=https://github.com/sunfmin/optokens
BUCKET=sunfmin/scoop-bucket
# The universal macOS binary's slices, lipo's order.
MAC_TARGETS="aarch64-apple-darwin x86_64-apple-darwin"
# The other platforms checked and built by the gate.
PLATFORMS="linux-arm64 linux-x86_64 windows-x86_64"
DIST=${DIST:-dist}
# The one sentence each installer shows; its one home is Cargo.toml's
# description.
DESC=$(sed -n 's/^description = "\(.*\)"$/\1/p' Cargo.toml)
# What each installer says once: what optokens needs beyond itself (it reaches
# 1Password with no other program, ADR 0015).
NOTE="optokens needs tailscale, on a tailnet, for \`put --fields\` and \`init\`: they serve their one-time link on the tailnet only."

usage() {
    echo "usage: release.sh build <vX.Y.Z> <outdir> | check | check-desc [<desc>] | dry | archive <vX.Y.Z> <platform> | scoop <vX.Y.Z>" >&2
    exit 2
}

# check_desc <desc>: 0 if the installers may show <desc>, else 1, saying why.
check_desc() {
    why=
    case "$1" in
    "") why="is empty" ;;
    "$NAME"* | Optokens*) why="starts with the tool's name" ;;
    *binary* | *[Pp]arses\ a\ command*) why="says \`binary\` or \`parses a command\`" ;;
    *.) why="ends with a period" ;;
    esac
    [ -n "$why" ] || [ "${#1}" -le 80 ] || why="is ${#1} characters, over 80"
    [ -z "$why" ] && return 0
    echo "release: the desc '$1' $why; change Cargo.toml's description" >&2
    return 1
}

# A tool made for agents, as the formula marks it: the repo holds its skill,
# whose description, on one line, is when an agent should reach for optokens,
# the skill its one home (`agent-cli help release`).
SKILL=skills/$NAME/SKILL.md
# when: the skill's frontmatter description, on its line, quoted or not, or
# folded (`>` or `|`) over the indented lines after it, joined by spaces.
when() {
    awk '
        NR == 1 && $0 == "---" { front = 1; next }
        front && $0 == "---" { exit }
        front && folded && /^[ \t]/ { sub(/^[ \t]+/, ""); text = text (text == "" ? "" : " ") $0; next }
        front && folded { exit }
        front && /^description:/ {
            v = $0; sub(/^description:[ \t]*/, "", v)
            if (v ~ /^[>|][-+]?$/) { folded = 1; next }
            if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2)
            text = v; exit
        }
        END { print text }
    ' "$SKILL"
}

# check_when: 0 unless the skill is there and its description does not begin
# `Use when`, else 1, saying why.
check_when() {
    [ -f "$SKILL" ] || return 0
    case "$(when)" in "Use when"*) return 0 ;; esac
    echo "release: $SKILL's description does not begin with \`Use when\`, saying when an agent should reach for $NAME: $(when)" >&2
    return 1
}

# The formula's first lines inside its class: an agent tool's mark, with when
# to reach for it; none without the skill.
audience() {
    [ ! -f "$SKILL" ] || printf '  # audience: agent\n  # agent-when: %s\n' "$(when)"
}

# The Rust target that builds for a platform. Linux links musl, so one binary
# runs on any distribution.
target() {
    case "$1" in
    linux-arm64) echo aarch64-unknown-linux-musl ;;
    linux-x86_64) echo x86_64-unknown-linux-musl ;;
    windows-x86_64) echo x86_64-pc-windows-msvc ;;
    esac
}

# The command that builds for a platform on a Mac: zig is Linux's linker and
# libc, and cargo-xwin links Windows against the MSVC CRT and the Windows SDK,
# which it downloads into its cache the first time.
builder() {
    case "$1" in
    linux-*) echo "cargo zigbuild" ;;
    windows-*) echo "xwin build" ;;
    esac
}

# xwin <subcommand> <argument>...: `cargo xwin <subcommand>`, whatever clang
# the caller's PATH finds first. cargo-xwin's clang-cl is, on a Mac, a link in
# its cache to the first clang on PATH but /usr/bin's (else xcrun's),
# rewritten by each run: in the cache every tree on the host shares, one run
# whose PATH finds a clang that fails as clang-cl (mise's shim of a clang it
# does not have) breaks every tree's Windows C until another repoints it. So
# the link is in this tree's own cache, to xcrun's clang, first on PATH; the
# MSVC CRT and SDK it downloads once stay the shared cache's, as in
# agent-cli's release.sh.
xwin() {
    case "$(uname -s)" in
    Darwin) shared=$HOME/Library/Caches/cargo-xwin ;;
    *) shared=${XDG_CACHE_HOME:-$HOME/.cache}/cargo-xwin ;;
    esac
    own=$PWD/target/cargo-xwin
    mkdir -p "$shared/xwin" "$own/bin"
    ln -sfn "$shared/xwin" "$own/xwin"
    clang=$(xcrun --find clang 2>/dev/null) || clang=
    [ -z "$clang" ] || ln -sfn "$clang" "$own/bin/clang"
    env XWIN_CACHE_DIR="$own" PATH="$own/bin:$PATH" cargo xwin "$@"
}

built() {
    case "$1" in
    windows-*) echo "target/$(target "$1")/release/$NAME.exe" ;;
    *) echo "target/$(target "$1")/release/$NAME" ;;
    esac
}

# archive <platform>: its archive's name at $version.
archive() {
    case "$1" in
    windows-*) echo "$NAME-$version-$1.zip" ;;
    *) echo "$NAME-$version-$1.tar.gz" ;;
    esac
}

# What `file` says of a binary built for a platform.
looks_like() {
    case "$1" in
    linux-arm64) echo "ELF 64-bit LSB .*ARM aarch64.*static(ally|-pie) linked" ;;
    linux-x86_64) echo "ELF 64-bit LSB .*x86-64.*static(ally|-pie) linked" ;;
    windows-x86_64) echo "PE32\+ executable.*x86-64" ;;
    esac
}

check_arch() {
    b=$(built "$1")
    said=$(file -b "$b")
    echo "$said" | grep -Eq "$(looks_like "$1")" || {
        echo "release: $b is not a $1 binary: $said" >&2
        exit 1
    }
    echo "release: $1: $said"
}

# release <release or empty>: build.rs takes a set OPTOKENS_RELEASE, even an
# empty one, as the version; an empty release builds the development form.
release() {
    if [ -n "$1" ]; then export OPTOKENS_RELEASE="$1"; else unset OPTOKENS_RELEASE; fi
}

# toolchain: the toolchain rust-toolchain.toml pins (the one the gate passed),
# with its targets, its own bin first on PATH: a `cargo` ahead of rustup's
# there (Homebrew's) has no other targets, and the cargo rustup's proxy starts
# still finds the `rustc` that is first on PATH. Installs it when it is
# missing (into ~/.rustup): the Mac that builds a release may have none.
toolchain() {
    command -v rustup >/dev/null || {
        echo "release: building needs rustup: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
        exit 1
    }
    if [ "${CARGO_NET_OFFLINE:-}" != true ]; then
        rustup toolchain install --no-self-update >/dev/null
    fi
    PATH="$(dirname "$(rustup which cargo)"):$PATH"
    export PATH
}

# doctor: what this Mac lacks to build every platform, each with the line
# that installs it, on stderr; it fails when anything is missing.
doctor() {
    if [ "$(uname -s)" != Darwin ]; then
        echo "release: a release is built on a Mac, and this is $(uname -s)" >&2
        exit 1
    fi
    lacks=
    lack() {
        printf 'release: %s:\n    %s\n' "$1" "$2" >&2
        lacks=yes
    }
    if ! command -v rustup >/dev/null; then
        lack "no rustup is installed" "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    else
        installed=$(rustup target list --installed 2>/dev/null) || installed=
        for t in $MAC_TARGETS $(for p in $PLATFORMS; do target "$p"; done); do
            echo "$installed" | grep -qx "$t" ||
                lack "the pinned toolchain has no target $t" "rustup toolchain install (rust-toolchain.toml names every target)"
        done
    fi
    command -v zig >/dev/null || lack "zig, which links Linux, is not installed (its prebuilt binary: Homebrew builds LLVM for it from source)" "mise use -g zig@0.17.1"
    command -v cargo-zigbuild >/dev/null || lack "cargo-zigbuild is not installed" "cargo install --locked cargo-zigbuild@0.24.1"
    command -v cargo-xwin >/dev/null || lack "cargo-xwin is not installed" "cargo install --locked cargo-xwin@0.24.1"
    for tool in file zip ruby lipo; do
        command -v "$tool" >/dev/null || lack "$tool is not installed" "brew install $tool"
    done
    [ -z "$lacks" ] || exit 1
}

# universal <release or empty> <outdir>: aarch64 and x86_64 macOS built and
# lipo'd into <outdir>/optokens, which must say <release>; answers (in
# $version) the version it says.
universal() {
    toolchain
    release "$1"
    slices=
    for t in $MAC_TARGETS; do
        cargo build --release --locked --quiet --target "$t"
        slices="$slices target/$t/release/$NAME"
    done
    mkdir -p "$2"
    # shellcheck disable=SC2086 # the slices are paths without spaces
    lipo -create -output "$2/$NAME" $slices
    archs=$(lipo -archs "$2/$NAME")
    [ "$archs" = "x86_64 arm64" ] || {
        echo "release: $2/$NAME holds '$archs', not 'x86_64 arm64'" >&2
        exit 1
    }
    version=$("$2/$NAME" --version | sed "s/^$NAME //")
    [ -z "$1" ] || [ "$version" = "$1" ] || {
        echo "release: $2/$NAME --version says '$NAME $version', not '$NAME $1'" >&2
        exit 1
    }
    echo "release: macos-universal: $(file -b "$2/$NAME" | head -n1), $NAME $version"
}

# others: Linux and Windows built at $version (OPTOKENS_RELEASE as set),
# each binary's arch checked (no Mac runs them), and archived in $DIST with
# the Scoop manifest.
others() {
    toolchain
    for p in $PLATFORMS; do
        # shellcheck disable=SC2046 # the builder is words
        $(builder "$p") --release --locked --quiet --target "$(target "$p")"
    done
    for p in $PLATFORMS; do check_arch "$p"; done
    for p in $PLATFORMS; do pack "$p"; done
    write_manifest
    ruby -rjson -e 'JSON.parse(File.read(ARGV[0]))' "$DIST/$NAME.json"
}

# The archive has just the command at its root. Windows runners have 7-Zip.
pack() {
    mkdir -p "$DIST"
    b=$(built "$1")
    out=$(cd "$DIST" && pwd)/$(archive "$1")
    case "$1" in
    windows-*)
        rm -f "$out"
        if command -v zip >/dev/null; then
            zip -jqX "$out" "$b"
        else
            (cd "$(dirname "$b")" && 7z a -bso0 -tzip "$out" "$NAME.exe")
        fi
        ;;
    *) COPYFILE_DISABLE=1 tar -czf "$out" --no-xattrs -C "$(dirname "$b")" "$NAME" ;;
    esac
}

# The tap downloads both Linux archives from this tag and checks SHA256SUMS
# before filling their hashes. sendoff checks this same template offline.
formula() {
    echo "class Optokens < Formula"
    audience
    cat <<FORMULA
  desc "$DESC"
  homepage "$REPO"
  version "$version"

  on_macos do
    url "@URL@"
    sha256 "@SHA256@"
  end
  on_linux do
    on_arm do
      url "$REPO/releases/download/v$version/$(archive linux-arm64)"
      sha256 "@LINUX_ARM64_SHA256@"
    end
    on_intel do
      url "$REPO/releases/download/v$version/$(archive linux-x86_64)"
      sha256 "@LINUX_X86_64_SHA256@"
    end
  end

  def install
    bin.install "$NAME"
  end

  def caveats
    <<~EOS
      $NOTE
    EOS
  end

  test do
    assert_equal "$NAME #{version}", shell_output("#{bin}/$NAME --version").strip
  end
end
FORMULA
}

write_manifest() {
    zip=$(archive windows-x86_64)
    sum=$(shasum -a 256 "$DIST/$zip")
    if [ $# -gt 0 ] && ! grep -Fxq "${sum%% *}  $zip" "$1"; then
        echo "release: $zip does not match SHA256SUMS" >&2
        exit 1
    fi
    cat >"$DIST/$NAME.json" <<MANIFEST
{
    "version": "$version",
    "description": "$DESC",
    "homepage": "$REPO",
    "license": "Proprietary",

    "architecture": {
        "64bit": {
            "url": "$REPO/releases/download/v$version/$zip",
            "hash": "${sum%% *}"
        }
    },
    "bin": "$NAME.exe",
    "notes": "$(echo "$NOTE" | sed 's/`//g')"
}
MANIFEST
}

# A resumed plan leaves a newer manifest alone. Other tools can update
# the same bucket between cloning and pushing.
push_scoop() {
    clone=$DIST/bucket
    path=bucket/$NAME.json
    gh repo clone "$BUCKET" "$clone" -- --quiet --depth 1
    if [ -f "$clone/$path" ]; then
        current=$(sed -n 's/^[[:space:]]*"version": "\([0-9.]*\)".*/\1/p' "$clone/$path")
        newest=$(printf '%s\n' "$current" "$version" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n1)
        if [ "$newest" != "$version" ]; then
            echo "release: $BUCKET has a newer $NAME $current"
            return
        fi
    fi
    mkdir -p "$clone/bucket"
    cp "$DIST/$NAME.json" "$clone/$path"
    git -C "$clone" add "$path"
    if git -C "$clone" diff --cached --quiet; then
        echo "release: $BUCKET has $NAME $version already"
    else
        git -C "$clone" commit --quiet -m "$NAME $version"
        branch=$(git -C "$clone" symbolic-ref --short HEAD)
        tries=1
        until err=$(git -C "$clone" push --quiet origin HEAD 2>&1); do
            [ "$tries" -lt 5 ] || {
                echo "$err" >&2
                echo "release: $BUCKET took no push of $path in $tries tries" >&2
                exit 1
            }
            echo "release: $BUCKET moved under the push of $path, rebasing (try $tries)" >&2
            sleep "$tries"
            git -C "$clone" pull --rebase --quiet origin "$branch"
            tries=$((tries + 1))
        done
        echo "release: $BUCKET now has $NAME $version"
    fi
}

# The tap validates tags too. None of these commands creates one.
case "${1:-}" in
build | archive | scoop)
    case "${2:-}" in
    v*[!0-9.]* | v*.*.*.*) usage ;;
    v[0-9]*.[0-9]*.[0-9]*) version=${2#v} ;;
    *) usage ;;
    esac
    ;;
esac
case "${1:-}" in
build | dry | scoop) check_desc "$DESC" && check_when || exit 1 ;;
esac

case "${1:-}" in
check-desc)
    [ $# -le 2 ] || usage
    check_desc "${2-$DESC}" || exit 1
    echo "release: desc ok"
    exit 0
    ;;
check)
    [ $# -eq 1 ] || usage
    toolchain
    for p in $PLATFORMS; do
        cargo check --locked --all-features --quiet --target "$(target "$p")"
    done
    echo "release: check ok ($PLATFORMS)"
    exit 0
    ;;
build)
    [ $# -eq 3 ] || usage
    universal "$version" "$3"
    formula >"$3/$NAME.rb"
    ruby -c "$3/$NAME.rb" >/dev/null
    echo "release: built $NAME $version, universal, and its formula in $3"
    exit 0
    ;;
dry)
    [ $# -eq 1 ] || usage
    doctor
    # $DIST holds this build alone.
    rm -rf "$DIST"
    universal "" "$DIST/macos"
    others
    formula >"$DIST/macos/$NAME.rb"
    ruby -c "$DIST/macos/$NAME.rb" >/dev/null
    # The mark is the class's first lines with the skill, nowhere without.
    if [ -f "$SKILL" ]; then marked=$(sed -n 2,3p "$DIST/macos/$NAME.rb"); else marked=$(grep '# audience:' "$DIST/macos/$NAME.rb" || true); fi
    [ "$marked" = "$(audience)" ] || {
        echo "release: the formula's first lines in its class are not '# audience: agent' and '# agent-when: <$SKILL's description>' exactly when $SKILL is there" >&2
        exit 1
    }
    case "$version" in
    *[!0-9a-z.+]* | *+*+*) dev=no ;;
    [0-9]*.[0-9]*.[0-9]*+[0-9]*.g[0-9a-f]*) dev=yes ;;
    *) dev=no ;;
    esac
    [ "$dev" = yes ] || {
        echo "release: $NAME --version says '$version', not X.Y.Z+<commits>.g<commit>[.dirty]" >&2
        exit 1
    }
    echo "release: dry ok ($NAME $version, five platforms, $DIST)"
    exit 0
    ;;
archive)
    [ $# -eq 3 ] || usage
    triple=$(target "$3")
    [ -n "$triple" ] || usage
    channel=$(sed -n 's/^channel = "\([^"]*\)".*/\1/p' rust-toolchain.toml)
    rustup toolchain install "$channel" --profile minimal --target "$triple" --no-self-update
    RUSTUP_TOOLCHAIN=$channel OPTOKENS_RELEASE=$version cargo build --release --locked --target "$triple"
    case "$3" in linux-*) check_arch "$3" ;; esac
    [ "$("$(built "$3")" --version | tr -d '\r')" = "$NAME $version" ] || {
        echo "release: $3 did not report $NAME $version" >&2
        exit 1
    }
    pack "$3"
    ;;
scoop)
    [ $# -eq 2 ] || usage
    DIST=$(mktemp -d)
    trap 'rm -rf "$DIST"' EXIT
    gh release download "$2" -R "${REPO#https://github.com/}" -D "$DIST" \
        -p "$(archive windows-x86_64)" -p SHA256SUMS
    write_manifest "$DIST/SHA256SUMS"
    push_scoop
    ;;
*) usage ;;
esac
