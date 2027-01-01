#!/usr/bin/env bash
# Offline installer for a reviewed Git checkout. No fallback to the public npm package.
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
node -e 'if (![22,24,26].includes(Number(process.versions.node.split(".")[0]))) {console.error("Use Node.js 22, 24 or 26 LTS"); process.exit(1)}'
rev="$(git rev-parse --verify 'HEAD^{commit}')"
if [[ -n "${1:-}" && "$1" != "$rev" ]]; then
  echo "HEAD differs from the requested commit" >&2
  exit 1
fi
git diff --quiet HEAD -- backend cli shared playbooks package.json PROMPT.md PROMPTS_BY_ROLE.md install.sh || {
  echo "Commit or set aside local runtime edits before installing" >&2
  exit 1
}
base="$HOME/.local/share/disappear-local"
bin="$HOME/.local/bin"
mkdir -p "$bin" "$base"
target="$bin/disappear-local"
if [[ -e "$target" || -L "$target" ]]; then
  echo "A local launcher already exists at $target. Leaving it untouched." >&2
  exit 1
fi
stage="$(mktemp -d "$base/$rev.XXXXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
git archive "$rev" backend cli shared playbooks package.json PROMPT.md PROMPTS_BY_ROLE.md LICENSE | tar -x -C "$stage"
chmod 700 "$stage/cli/disappear.js"
node "$stage/cli/disappear.js" --version
ln -s "$stage/cli/disappear.js" "$target"
trap - EXIT
printf 'Installed %s at %s\n' "$rev" "$target"
