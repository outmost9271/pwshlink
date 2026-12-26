#!/usr/bin/env bash
# Install the local client + skill template. Never copy or replace credentials.
set -euo pipefail
cd "$(dirname -- "$0")/.."
if [[ $# != 1 || $1 != /* ]]; then
  echo '用法：./scripts/install-skill.sh /绝对路径/技能库' >&2
  exit 2
fi
umask 077
target=${1%/}/pwshlink
src=skills/pwshlink
[[ -x dist/pwsh ]] || { echo '请先执行 ./scripts/build.sh' >&2; exit 1; }
for path in "$target" "$target/cli" "$target/runtime" "$target/pwsh-client"; do
  [[ ! -L $path ]] || { echo "拒绝写入符号链接目录：$path" >&2; exit 1; }
  install -d -m 700 -- "$path"
done
install -m 700 dist/pwsh "$target/runtime/pwsh"
install -m 700 "$src/cli/pwsh" "$target/cli/pwsh"
for name in .pi-skill-path .gitignore SKILL.md; do
  install -m 600 "$src/$name" "$target/$name"
done
printf '已安装：%s\n' "$target"
