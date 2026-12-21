#!/usr/bin/env bash
# The one check that must pass before a change is done: lint, typecheck, tests.
# Used by CI (.github/workflows/ci.yml) and the Claude Code Stop hook. Runs from a fresh clone
# after `pnpm install`; starts the local Supabase database itself if it isn't running (needs Docker).
# Exits nonzero on any failure and ends with a short list of what failed.
set -uo pipefail
cd "$(dirname "$0")/.."

failed=()
log_dir="$(mktemp -d)"

run() {
  local name="$1"; shift
  echo "==> $name"
  if "$@" >"$log_dir/$name.log" 2>&1; then
    echo "    ok"
  else
    echo "    FAILED (last 40 lines):"
    tail -n 40 "$log_dir/$name.log" | sed 's/^/    /'
    failed+=("$name")
  fi
}

# Backend tests need the local database on 127.0.0.1:54322. Only Postgres is needed.
if ! pnpm exec supabase status >/dev/null 2>&1; then
  run db-start pnpm exec supabase start \
    -x gotrue,realtime,storage-api,imgproxy,kong,mailpit,postgrest,postgres-meta,studio,edge-runtime,logflare,vector,supavisor
fi

run lint pnpm lint
run typecheck pnpm typecheck
run test pnpm test

echo
if ((${#failed[@]})); then
  echo "Checks failed: ${failed[*]} (full logs in $log_dir)"
  exit 1
fi
rm -rf "$log_dir"
echo "All checks passed"
