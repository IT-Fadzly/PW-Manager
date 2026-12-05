#!/usr/bin/env bash
# Portable setup for Claude Code cloud sessions.
# Lives in the repo, so it works on any Claude account: the cloud
# environment itself only needs secrets + the network access setting.
set -euo pipefail

# Only run in cloud (remote) sessions; skip on your local machine.
if [ "${CLAUDE_CODE_REMOTE:-}" != "true" ]; then
  exit 0
fi

cd "${CLAUDE_PROJECT_DIR:-.}"
echo "[session-start] preparing cloud environment..."

# --- Node.js ---------------------------------------------------------
if [ -f package.json ]; then
  if   [ -f pnpm-lock.yaml ]; then corepack enable >/dev/null 2>&1 || true; pnpm install --frozen-lockfile
  elif [ -f yarn.lock ];      then corepack enable >/dev/null 2>&1 || true; yarn install --frozen-lockfile
  elif [ -f package-lock.json ]; then npm ci
  else npm install
  fi
fi

# --- Python ----------------------------------------------------------
if [ -f uv.lock ]; then
  uv sync
elif [ -f poetry.lock ]; then
  poetry install --no-interaction
elif [ -f requirements.txt ]; then
  pip install -r requirements.txt
fi
if [ -f requirements-dev.txt ]; then
  pip install -r requirements-dev.txt
fi

# --- Other stacks (uncomment what you use) ---------------------------
# [ -f go.mod ]      && go mod download
# [ -f Cargo.toml ]  && cargo fetch
# [ -f Gemfile ]     && bundle install

# --- Non-secret env vars for the rest of the session -----------------
# Secrets (API keys, tokens) go in the cloud environment's settings,
# NOT here. Plain config can be persisted like this:
if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  echo 'export NODE_ENV=development' >> "$CLAUDE_ENV_FILE"
fi

echo "[session-start] done."
