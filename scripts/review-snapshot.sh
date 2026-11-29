#!/usr/bin/env bash
# Review snapshot helper for the blocking independent review gate.
#
#   scripts/review-snapshot.sh snapshot <task-id>   stage everything, write the read-only snapshot, print its SHA-256
#   scripts/review-snapshot.sh check <task-id>      prove the staged diff equals the reviewed snapshot
#
# Task ids are lowercase letters, digits and hyphens. The snapshot lives at
# reports/reviews/<task-id>.diff; the review record at reports/reviews/<task-id>.md.
set -euo pipefail

cmd="${1:-}"
id="${2:-}"
if [[ -z "$cmd" || -z "$id" || ! "$id" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
    echo "usage: $0 snapshot|check <task-id>   (task-id: [a-z0-9-]+)" >&2
    exit 2
fi

dir="reports/reviews"
snap="$dir/$id.diff"
rec="$dir/$id.md"
excludes=(":(exclude)$snap" ":(exclude)$rec")

# The diff under review: everything staged except this task's own snapshot and record.
review_diff() {
    git diff --cached --no-color --no-ext-diff -- . "${excludes[@]}"
}

case "$cmd" in
snapshot)
    mkdir -p "$dir"
    if [[ -e "$snap" ]]; then
        chmod u+w "$snap"
        rm -f "$snap"
    fi
    git add -A -- . "${excludes[@]}"
    tmp="$(mktemp)"
    trap 'rm -f "$tmp"' EXIT
    review_diff >"$tmp"
    if [[ ! -s "$tmp" ]]; then
        echo "nothing staged to review" >&2
        exit 1
    fi

    # Secret scan over added lines (from a file: no pipe, so pipefail/SIGPIPE cannot hide a match).
    if grep -aE '^\+' "$tmp" | grep -aE \
        'ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(token|secret|password|api[_-]?key)[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9+/_-]{20,}["'"'"']' >/dev/null; then
        echo "secret scan failed: a staged line looks like a credential" >&2
        exit 1
    fi

    {
        echo "# review snapshot: $id"
        echo "# base commit: $(git rev-parse HEAD 2>/dev/null || echo none)"
        echo "# branch: $(git rev-parse --abbrev-ref HEAD)"
        echo
        echo "## changed files (status)"
        git diff --cached --name-status -- . "${excludes[@]}"
        echo
        echo "## binaries and lockfiles (sha256 of the staged blob)"
        while IFS=$'\t' read -r added removed path; do
            case "$path" in
            *Cargo.lock | *package-lock.json | *pnpm-lock.yaml | *yarn.lock) kind=lockfile ;;
            *) if [[ "$added" == "-" && "$removed" == "-" ]]; then kind=binary; else continue; fi ;;
            esac
            printf '%s  %s  (%s)\n' "$(git show ":$path" | sha256sum | cut -d' ' -f1)" "$path" "$kind"
        done < <(git diff --cached --numstat -- . "${excludes[@]}")
        echo
        echo "## dependency changes (Cargo manifests and lockfiles, added/removed lines)"
        git diff --cached -U0 --no-color -- '*Cargo.toml' '*Cargo.lock' ":(exclude)$snap" |
            grep -aE '^[+-][^+-]' || echo "(none)"
        echo
        echo "## unsafe delta (added/removed lines mentioning unsafe)"
        grep -aE '^[+-]([^+-].*)?\bunsafe\b' "$tmp" || echo "(none)"
        echo
        echo "### BEGIN DIFF"
        cat "$tmp"
        echo "### END DIFF"
    } >"$snap"
    chmod a-w "$snap"
    git add -f -- "$snap"
    echo "snapshot: $snap"
    echo "sha256:   $(sha256sum "$snap" | cut -d' ' -f1)"
    ;;
check)
    [[ -e "$snap" ]] || {
        echo "missing snapshot $snap" >&2
        exit 1
    }
    # Compare the staged diff with the diff embedded in the snapshot.
    embedded="$(sed -n '/^### BEGIN DIFF$/,/^### END DIFF$/p' "$snap" | sed '1d;$d')"
    current="$(review_diff)"
    if [[ "$embedded" != "$current" ]]; then
        echo "FAIL: staged diff differs from the reviewed snapshot $snap" >&2
        exit 1
    fi
    echo "ok: staged diff equals $snap"
    echo "sha256: $(sha256sum "$snap" | cut -d' ' -f1)"
    [[ -e "$rec" ]] || echo "warning: review record $rec does not exist yet" >&2
    ;;
*)
    echo "unknown command $cmd" >&2
    exit 2
    ;;
esac
