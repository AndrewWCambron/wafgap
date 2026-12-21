#!/usr/bin/env bash
# Claude Code Stop hook: Claude can't finish a turn that changed code until scripts/check.sh passes.
# Exit 0 lets Claude stop; exit 2 sends stderr back to Claude and keeps it working.
# Skipped when nothing but Markdown changed, when this exact state already passed, and in cloud
# sessions. Gives up after 3 failed attempts in a row so a broken environment can't loop forever.
set -uo pipefail
input="$(cat)"
cd "${CLAUDE_PROJECT_DIR:-$(dirname "$0")/../..}" || exit 0

[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] && exit 0

git_dir="$(git rev-parse --absolute-git-dir 2>/dev/null)" || exit 0
session="$(printf '%s' "$input" | jq -r '.session_id // "none"' 2>/dev/null || echo none)"
tries_file="${TMPDIR:-/tmp}/wafgap-check-tries-$session"
pass_file="$git_dir/claude-check-passed"

# Files changed on this branch (vs origin/main) plus uncommitted and untracked ones.
base="$(git merge-base HEAD origin/main 2>/dev/null || git rev-parse HEAD)"
changed="$( { git diff --name-only "$base"; git ls-files --others --exclude-standard; } | sort -u)"
[ -z "$changed" ] && exit 0
if ! printf '%s\n' "$changed" | grep -qv '\.md$'; then exit 0; fi

# Skip if this exact state (commit + working tree) already passed.
stamp="$( { git rev-parse HEAD; git diff HEAD; git ls-files --others --exclude-standard -z | xargs -0 -r sha1sum; } | sha1sum | cut -d' ' -f1)"
[ -f "$pass_file" ] && [ "$(cat "$pass_file")" = "$stamp" ] && exit 0

tries="$(cat "$tries_file" 2>/dev/null || echo 0)"
if [ "$tries" -ge 3 ]; then
  echo "scripts/check.sh failed 3 times in a row; letting Claude stop. Tell the user the checks are failing." >&2
  rm -f "$tries_file"
  exit 0
fi

if output="$(./scripts/check.sh 2>&1)"; then
  echo "$stamp" >"$pass_file"
  rm -f "$tries_file"
  exit 0
fi

echo $((tries + 1)) >"$tries_file"
{
  echo "scripts/check.sh failed (attempt $((tries + 1)) of 3). Fix the failures, then finish:"
  printf '%s\n' "$output" | tail -n 80
  echo "Checks failed"
} >&2
exit 2
