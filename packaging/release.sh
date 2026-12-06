#!/usr/bin/env bash
#
# Uploads the installers gathered in dist/ to a new GitHub release, as a draft, with release notes
# written by hand.
#
# Run it on the machine where the files from all three build machines have been copied into
# dist/. Write the notes first, into dist/notes-<version>.md unless --notes names another file,
# modeled on the previous release (gh release view v<previous version>). The script checks the set
# is complete and releasable, rewrites SHA256SUMS over all of it, checks the notes against it, and
# creates a draft release tagged v<version> on main with the notes, every artifact and the
# checksums attached. A draft is visible only to the repository's owners until Publish is pressed
# on GitHub, so there is a last look before anyone can download it.
#
# The notes are refused, with every problem listed, when they never mention the version, name a
# file of another version (asli-X.Y.Z-), still hold <version> or TODO, contain an en or em dash,
# or carry a checksum line that is not exactly as in the new SHA256SUMS.
#
# Needs the GitHub CLI, logged in: gh auth login
#
# Usage: packaging/release.sh [--notes FILE] [--dry-run] [--help]
#
#   --notes FILE   the release notes (default: dist/notes-<version>.md)
#   --dry-run      check everything, then print the gh command instead of running it

set -euo pipefail

DRY_RUN=0
NOTES=""
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly REPO_ROOT
readonly DIST="$REPO_ROOT/dist"

die() { printf 'error %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --notes)
            # Without this, a missing path would be taken from the next option.
            if [ $# -lt 2 ] || [ -z "$2" ] || [ "${2#-}" != "$2" ]; then
                die "--notes needs a file: --notes dist/notes-<version>.md"
            fi
            NOTES="$2"
            shift
            ;;
        --help|-h) sed -n '2,23p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
    shift
done

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1)"
[ -n "$VERSION" ] || die "could not read the version from Cargo.toml"
readonly TAG="v$VERSION"

# The newest release tag other than this one: the notes to model new ones on. Tags exist only for
# published releases.
previous_tag() {
    local tag
    while IFS= read -r tag; do
        if [ "$tag" != "$TAG" ]; then
            printf '%s\n' "$tag"
            return 0
        fi
    done < <(git -C "$REPO_ROOT" tag --list 'v[0-9]*' --sort=-v:refname 2>/dev/null || true)
    printf 'v<previous version>\n'
}

# The notes are written by hand, so they are looked for before any other work. gh runs from the
# repository root, so a relative path is made absolute first.
if [ -z "$NOTES" ]; then
    NOTES_SHOWN="dist/notes-$VERSION.md"
    NOTES="$DIST/notes-$VERSION.md"
    where="Write them there by hand first, or name another file with --notes FILE"
else
    NOTES_SHOWN="$NOTES"
    case "$NOTES" in
        /*|[A-Za-z]:[\\/]*) ;;
        *) NOTES="$PWD/$NOTES" ;;
    esac
    where="Write them there by hand first"
fi
readonly NOTES NOTES_SHOWN
if [ ! -f "$NOTES" ]; then
    die "no release notes at $NOTES_SHOWN. $where, modeled on the previous release: gh release view $(previous_tag)"
fi
[ -r "$NOTES" ] || die "the release notes at $NOTES_SHOWN cannot be read"
if ! grep -q '[^[:space:]]' "$NOTES"; then
    die "the release notes at $NOTES_SHOWN are empty. $where, modeled on the previous release: gh release view $(previous_tag)"
fi

if [ "$DRY_RUN" -eq 0 ]; then
    command -v gh >/dev/null 2>&1 || die "the GitHub CLI is missing. Install it (https://cli.github.com), run 'gh auth login', then run this again."
    gh auth status >/dev/null 2>&1 || die "the GitHub CLI is not logged in. Run 'gh auth login', then run this again."
fi

# The set a release promises. A missing one is a machine whose build was not copied in.
EXPECTED=(
    "asli-$VERSION-windows-x86_64.exe"
    "asli-$VERSION-macos-universal.dmg"
    "asli-$VERSION-linux-x86_64.AppImage"
    "asli-$VERSION-linux-x86_64.deb"
    "asli-$VERSION-linux-x86_64.rpm"
    "asli-$VERSION-linux-x86_64.tar.gz"
)
missing=0
for file in "${EXPECTED[@]}"; do
    if [ ! -f "$DIST/$file" ]; then
        printf 'missing: dist/%s\n' "$file" >&2
        missing=1
    fi
done
[ "$missing" -eq 0 ] || die "copy the missing files into dist/ from the machine that built them."

# An unsigned Mac image is for testing on the Mac that built it and must never be downloadable.
if compgen -G "$DIST/asli-$VERSION-*-unsigned.*" >/dev/null; then
    die "dist/ holds an unsigned image ($(cd "$DIST" && ls asli-"$VERSION"-*-unsigned.*)). Delete it; releases carry the signed one only."
fi

FILES=()
while IFS= read -r file; do
    FILES+=("$file")
done < <(cd "$DIST" && ls -1 "asli-$VERSION-"*)

# Rewritten here over the combined set, since each build machine wrote one over its own files.
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$DIST" && sha256sum -- "${FILES[@]}" > SHA256SUMS)
else
    (cd "$DIST" && shasum -a 256 -- "${FILES[@]}" > SHA256SUMS)
fi
printf 'SHA256SUMS:\n'
sed 's/^/  /' "$DIST/SHA256SUMS"

# The notes, checked against the SHA256SUMS just written. Every problem is listed before stopping,
# so one round of corrections is enough. grep reads files and here-strings, never a pipe it could
# close early under pipefail.
problems=0
problem() {
    [ "$problems" -gt 0 ] || printf '\nThe release notes in %s are refused:\n' "$NOTES_SHOWN" >&2
    problems=$((problems + 1))
    printf '  %s\n' "$*" >&2
}

# The numbers of the lines of the notes that hold the fixed string $1, compared byte for byte.
lines_with() { LC_ALL=C grep -nF -- "$1" "$NOTES" | cut -d: -f1 || true; }

# A checksum line as it is compared: without a carriage return, the indentation or trailing space
# that markdown adds, or the binary marker of "hash *name" (sha256sum in Git Bash on Windows),
# which reads as the two spaces of "hash  name".
normalize_sums() {
    tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^\([0-9a-fA-F]\{64\}\) \*/\1  /'
}

grep -qF -- "$VERSION" "$NOTES" || problem "they never mention $VERSION"

for found in $(grep -noE 'asli-[0-9]+\.[0-9]+\.[0-9]+-[A-Za-z0-9._-]*' "$NOTES" || true); do
    name="${found#*:}"
    name="${name%.}"
    case "$name" in "asli-$VERSION-"*) continue ;; esac
    problem "line ${found%%:*}: names $name, a file of another version"
done

for n in $(lines_with '<version>'); do problem "line $n: still holds the placeholder <version>"; done
for n in $(lines_with 'TODO'); do problem "line $n: still holds a TODO"; done
for n in $(lines_with "$(printf '\342\200\223')"); do problem "line $n: has an en dash; use a plain hyphen"; done
for n in $(lines_with "$(printf '\342\200\224')"); do problem "line $n: has an em dash; use a plain hyphen"; done

sums="$(normalize_sums < "$DIST/SHA256SUMS")"
checked=0
while IFS= read -r found; do
    [ -n "$found" ] || continue
    checked=$((checked + 1))
    n="${found%%:*}"
    line="$(normalize_sums <<< "${found#*:}")"
    if grep -qxF -- "$line" <<< "$sums"; then
        continue
    fi
    name="$(sed 's/^[0-9a-fA-F]\{64\} *\**//' <<< "$line")"
    given="$(cut -c1-64 <<< "$line" | tr '[:upper:]' '[:lower:]')"
    listed="$(awk -v name="$name" 'substr($0, 67) == name { print substr($0, 1, 64) }' <<< "$sums")"
    if [ -z "$listed" ]; then
        problem "line $n: has a checksum for $name, which is not in SHA256SUMS"
    elif [ "$given" != "$listed" ]; then
        problem "line $n: the checksum of $name is not the one in SHA256SUMS, which is $listed"
    else
        problem "line $n: the checksum of $name is right but not written as SHA256SUMS writes it; copy its line from there"
    fi
done <<< "$(tr -d '\r' < "$NOTES" | grep -nE '^[[:space:]]*[0-9a-fA-F]{64}[[:space:]]+\*?asli-' || true)"

if [ "$problems" -gt 0 ]; then
    count="$problems problems"
    [ "$problems" -ne 1 ] || count="1 problem"
    die "$count in the release notes, listed above. Fix the notes and run this again; nothing was uploaded."
fi
printf '\nRelease notes: %s, which mention %s and carry %d checksum lines, each as in SHA256SUMS.\n' \
    "$NOTES_SHOWN" "$VERSION" "$checked"

cmd=(gh release create "$TAG" --draft --target main --title "Asli $VERSION" --notes-file "$NOTES")
for file in "${FILES[@]}" SHA256SUMS; do
    cmd+=("$DIST/$file")
done

if [ "$DRY_RUN" -eq 1 ]; then
    printf '\nwould run: %s\n' "${cmd[*]}"
    exit 0
fi
(cd "$REPO_ROOT" && "${cmd[@]}")
printf '\nDraft release %s created. Review it on GitHub and press Publish.\n' "$TAG"
