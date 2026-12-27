#!/usr/bin/env bash
# 在部署目录里解压已上传的源码包，重新构建并启动。
#
# 先把 edgeview-src-YYYYMMDD.tar.gz 放到 /opt/edgeview，然后：
#   cd /opt/edgeview
#   ./upgrade.sh
#
# 也可以指定目录：
#   ./upgrade.sh /opt/edgeview
#
# 压缩包不含 .env、.env.llm、.env.db、logs、state，解压后这些文件仍留在原处。
# 解压前会先备份 certs/，避免包里的默认证书盖掉线上证书。
set -euo pipefail

DIR="${1:-/opt/edgeview}"
cd "$DIR"

PKG="$(ls -1t edgeview-src-*.tar.gz 2>/dev/null | head -n 1 || true)"
if [ -z "$PKG" ]; then
  echo "当前目录没有 edgeview-src-*.tar.gz。请先把压缩包放到 $DIR" >&2
  exit 1
fi

echo "==> 解压 $PKG"
CERT_BACKUP=""
if [ -d certs ]; then
  CERT_BACKUP="$(mktemp -d)"
  cp -a certs/. "$CERT_BACKUP/"
fi

tar xzf "$PKG"

if [ -n "$CERT_BACKUP" ]; then
  mkdir -p certs
  cp -a "$CERT_BACKUP/." certs/
  rm -rf "$CERT_BACKUP"
  echo "==> 已保留原有证书"
fi

chmod +x deploy.sh upgrade.sh pack.sh 2>/dev/null || chmod +x deploy.sh

echo "==> 重新构建镜像"
docker compose build

echo "==> 启动数据库和蜜罐"
./deploy.sh --no-build
