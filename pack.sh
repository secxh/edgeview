#!/usr/bin/env bash
# 打包 edgeview 源码，供人工上传后在服务器部署。
#
# 用法：
#   ./pack.sh [输出路径.tar.gz]
#   默认输出到 ../edgeview-src-<YYYYMMDD>.tar.gz（即项目上级目录）。
#
# 作用：
#   1) 清理 macOS AppleDouble(._*) 与 Finder(.DS_Store) 残留；
#   2) 排除 .git / .env / logs / state 等敏感或无关文件；
#   3) 打包后自校验，确认 tar 内没有 ._* / .DS_Store / .git / .env；
#   4) 打印人工上传和服务器部署命令。
set -euo pipefail

cd "$(dirname "$0")"
# Avoid AppleDouble headers that GNU tar on Linux warns about.
export COPYFILE_DISABLE=1

OUT="${1:-../edgeview-src-$(date +%Y%m%d).tar.gz}"

echo "==> 清理 macOS AppleDouble(._*) 与 Finder(.DS_Store) 残留"
find . -name '._*' -not -path './.git/*' -delete 2>/dev/null || true
find . -name '.DS_Store' -not -path './.git/*' -delete 2>/dev/null || true

echo "==> 打包 -> $OUT"
tar czf "$OUT" \
  --exclude='./.git' \
  --exclude='./.git/*' \
  --exclude='./logs' \
  --exclude='./state' \
  --exclude='./.env' \
  --exclude='./.env.llm' \
  --exclude='./.env.db' \
  --exclude='./.DS_Store' \
  --exclude='._*' \
  --exclude='*._*' \
  --exclude='*.tar.gz' \
  .

echo "==> 完成：$OUT"
echo "==> 自校验（应无 ._* / .DS_Store / .git / .env）："
if tar tzf "$OUT" | grep -E '(^|/)\.(_|DS_Store$|git($|/)|env(\.llm|\.db)?$)'; then
  echo "发现残留，请检查。"
  exit 1
fi
echo "   干净"

ABS_OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
cat <<EOF

下一步，把压缩包拷到服务器的 /opt/edgeview 后解压并构建：

  scp "$ABS_OUT" root@<服务器IP>:/opt/edgeview/

  ssh root@<服务器IP>
  cd /opt/edgeview
  tar xzf $(basename "$OUT")
  docker compose build
  ./deploy.sh --no-build
EOF
