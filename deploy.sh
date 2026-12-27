#!/usr/bin/env bash
# 一键部署。数据库和蜜罐分开拉起，PostgreSQL 不发布端口。
#
# 用法：
#   ./deploy.sh                   # 先拉起数据库，再构建并启动蜜罐
#   ./deploy.sh db                # 只拉起 PostgreSQL
#   ./deploy.sh --no-build        # 不重新构建蜜罐镜像
#   ./deploy.sh import <路径...>  # 导入指定历史日志文件或目录到数据库
#   ./deploy.sh down              # 停止蜜罐和数据库（数据卷保留）
#   ./deploy.sh db-down           # 只停止数据库
#
# 做的事：
#   1) 创建 logs/ state/ 目录；
#   2) 首次运行时生成 .env.db（随机强密码，权限 600），之后不会覆盖；
#   3) 启动内部网络上的 PostgreSQL，确认没有对外端口；
#   4) 启动蜜罐。启动时会把 logs/ 里尚未入库的历史日志导入 PostgreSQL。
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
  echo "未找到 docker，请先安装 Docker / Docker Compose。" >&2
  exit 1
fi

db_compose() {
  # Keep the database on its own project name. An inherited COMPOSE_PROJECT_NAME
  # would otherwise try to recreate edgeview-postgres under a different project
  # and fail because that container name is already in use.
  docker compose -p edgeview-db -f docker-compose.db.yml --env-file .env.db "$@"
}

ensure_env_db() {
  # Older runs sometimes left "logs" as a file. The container mount needs a
  # directory, and historical events have to stay importable.
  if [ -f logs ]; then
    mv logs logs.pending-import
    mkdir -p logs
    mv logs.pending-import logs/edgeview.log
    echo "==> 已把旧的 logs 文件移到 logs/edgeview.log，启动后会导入数据库"
  fi
  mkdir -p logs state certs
  if [ ! -f .env.db ]; then
    echo "==> 首次部署：生成 .env.db（随机数据库密码）"
    if command -v openssl >/dev/null 2>&1; then
      PW="$(openssl rand -hex 24)"
    else
      PW="$(LC_ALL=C tr -dc 'a-f0-9' </dev/urandom | head -c 48)"
    fi
    umask 077
    cat > .env.db <<ENVDB
POSTGRES_USER=edgeview
POSTGRES_DB=edgeview
POSTGRES_PASSWORD=${PW}
EDGEVIEW_DATABASE_ENABLED=true
EDGEVIEW_DATABASE_DSN=postgres://edgeview:${PW}@postgres:5432/edgeview?sslmode=disable
EDGEVIEW_DATABASE_RETENTION_DAYS=${EDGEVIEW_DATABASE_RETENTION_DAYS:-180}
ENVDB
    unset PW
  fi
  chmod 600 .env.db
  [ -f .env ] && chmod 600 .env || true
  [ -f .env.llm ] && chmod 600 .env.llm || true
}

# Older Docker DNS can fail to resolve the name "postgres" and report
# "server misbehaving". After PostgreSQL starts, point the honeypot at the
# address Docker actually assigned on the internal network.
sync_db_endpoint() {
  local ip="$1" tmp
  [ -n "$ip" ] || return 1
  tmp="$(mktemp)"
  sed -E "s/@[^@\/]+:5432/@${ip}:5432/" .env.db > "$tmp"
  mv "$tmp" .env.db
  chmod 600 .env.db
  if [ -f .env ]; then
    tmp="$(mktemp)"
    if grep -q '^EDGEVIEW_DB_IP=' .env; then
      sed "s/^EDGEVIEW_DB_IP=.*/EDGEVIEW_DB_IP=${ip}/" .env > "$tmp"
    else
      cat .env > "$tmp"
      printf '\nEDGEVIEW_DB_IP=%s\n' "$ip" >> "$tmp"
    fi
    mv "$tmp" .env
    chmod 600 .env
  fi
  export EDGEVIEW_DB_IP="$ip"
  echo "==> 数据库连接已改为内部地址 ${ip}，不再依赖主机名解析"
}

wait_db() {
  echo "==> 等待数据库健康"
  local status=starting
  for _ in $(seq 1 60); do
    status="$(docker inspect -f '{{.State.Health.Status}}' edgeview-postgres 2>/dev/null || echo starting)"
    [ "$status" = "healthy" ] && break
    sleep 2
  done
  echo "    postgres: ${status}"
  if [ "$status" != "healthy" ]; then
    echo "数据库未就绪。最近日志：" >&2
    docker logs --tail=80 edgeview-postgres >&2 || true
    exit 1
  fi
  # Fail closed if a published port ever appears on the database container.
  if docker port edgeview-postgres 2>/dev/null | grep -q .; then
    echo "数据库暴露了宿主机端口，已停止。PostgreSQL 只能走内部网络。" >&2
    docker port edgeview-postgres >&2 || true
    exit 1
  fi
  echo "    端口：未发布"
  local ip
  ip="$(docker inspect -f '{{(index .NetworkSettings.Networks "edgeview-db").IPAddress}}' edgeview-postgres 2>/dev/null || true)"
  if [ -z "$ip" ]; then
    echo "读不到数据库在 edgeview-db 上的内部地址" >&2
    exit 1
  fi
  sync_db_endpoint "$ip"
}

start_db() {
  ensure_env_db
  echo "==> 启动 PostgreSQL（内部网络，不发布端口）"
  db_compose up -d
  wait_db
}

case "${1:-}" in
  down)
    docker compose down
    if [ -f .env.db ]; then
      db_compose down
    fi
    exit 0
    ;;
  db-down)
    if [ -f .env.db ]; then
      db_compose down
    fi
    exit 0
    ;;
  db)
    start_db
    db_compose ps
    echo
    echo "数据库已启动，未发布端口。蜜罐：./deploy.sh"
    exit 0
    ;;
esac

count_file_events() {
  local f="$1"
  case "$f" in
    *.gz) gzip -dc "$f" 2>/dev/null | grep -c 'New Event' || true ;;
    *)    grep -c 'New Event' "$f" 2>/dev/null || true ;;
  esac
}

is_log_file() {
  local base
  base="$(basename "$1")"
  case "$base" in
    .*|edgeview-ips.json) return 1 ;;
    *.log|*.log.*|*.jsonl|*.jsonl.*|logs|logs.pending-import) return 0 ;;
    *) return 1 ;;
  esac
}

count_log_events() {
  local dir="$1" n=0 f c
  [ -d "$dir" ] || { echo 0; return; }
  while IFS= read -r -d '' f; do
    is_log_file "$f" || continue
    c="$(count_file_events "$f")"
    n=$((n + c))
  done < <(find "$dir" -type f -print0 2>/dev/null)
  echo "$n"
}

copy_history_file() {
  local src="$1" dst="$2"
  mkdir -p "$(dirname "$dst")"
  if [ -f "$dst" ] && [ "$(wc -c < "$src")" -eq "$(wc -c < "$dst")" ]; then
    return 0
  fi
  cp -a "$src" "$dst"
}

collect_history_from() {
  local src="$1" label="$2" force="${3:-0}" f rel dst basef copied=0
  if [ -f "$src" ]; then
    basef="$(basename "$src")"
    if [ "$basef" = "edgeview-ips.json" ]; then
      copy_history_file "$src" "logs/history/${label}/${basef}"
      if [ ! -f logs/edgeview-ips.json ] || [ "$(wc -c < "$src")" -gt "$(wc -c < logs/edgeview-ips.json)" ]; then
        cp -a "$src" logs/edgeview-ips.json
      fi
      copied=1
    elif is_log_file "$src"; then
      copy_history_file "$src" "logs/history/${label}/${basef}"
      copied=1
    elif [ "$force" = "1" ]; then
      copy_history_file "$src" "logs/history/${label}/${basef}.log"
      copied=1
    fi
  elif [ -d "$src" ]; then
    while IFS= read -r -d '' f; do
      if [ "$(basename "$f")" = "edgeview-ips.json" ]; then
        rel="${f#"$src"/}"
        copy_history_file "$f" "logs/history/${label}/${rel}"
        if [ ! -f logs/edgeview-ips.json ] || [ "$(wc -c < "$f")" -gt "$(wc -c < logs/edgeview-ips.json)" ]; then
          cp -a "$f" logs/edgeview-ips.json
        fi
        copied=$((copied + 1))
        continue
      fi
      is_log_file "$f" || continue
      rel="${f#"$src"/}"
      dst="logs/history/${label}/${rel}"
      copy_history_file "$f" "$dst"
      copied=$((copied + 1))
    done < <(find "$src" -type f -print0 2>/dev/null)
  fi
  if [ "$copied" -gt 0 ]; then
    echo "==> 已归档历史日志（${copied} 个文件）：${src} -> logs/history/${label}/"
  fi
}

# Failed upgrades or previous installs can leave historical JSON logs in sibling
# directories or in the deploy root. Copy all of them into logs/history/<name>/
# without overwriting the active logs/edgeview.log; startup Backfill scans every
# file under logs/ recursively and deduplicates in PostgreSQL.
recover_logs() {
  mkdir -p logs
  local parent base sib name f
  parent="$(cd .. && pwd)"
  base="$(basename "$PWD")"

  for f in ./edgeview.log ./edgeview.log.* ./logs.pending-import; do
    [ -f "$f" ] || continue
    collect_history_from "$f" "root"
  done

  for sib in "$parent/$base.prev" "$parent/$base".failed-* "$parent/$base".bak* "$parent/$base".old*; do
    [ -d "$sib" ] || continue
    name="$(basename "$sib")"
    if [ -e "$sib/logs" ]; then
      collect_history_from "$sib/logs" "$name"
    fi
    for f in "$sib"/edgeview.log "$sib"/edgeview.log.* "$sib"/logs.pending-import; do
      [ -f "$f" ] || continue
      collect_history_from "$f" "${name}-root"
    done
  done

  echo "==> logs/ 中的历史事件（含子目录）：$(count_log_events logs) 条"
}

import_paths() {
  shift # drop "import"
  if [ "$#" -eq 0 ]; then
    echo "用法：./deploy.sh import <日志文件或目录...>" >&2
    exit 1
  fi
  mkdir -p logs
  local tag p
  tag="manual-$(date +%Y%m%d-%H%M%S)"
  for p in "$@"; do
    if [ ! -e "$p" ]; then
      echo "路径不存在：$p" >&2
      exit 1
    fi
    collect_history_from "$p" "$tag" 1
  done
  echo "==> logs/ 中的历史事件（含子目录）：$(count_log_events logs) 条"
  start_db
  if docker ps -a --format '{{.Names}}' | grep -qx edgeview; then
    echo "==> 重启蜜罐以触发全量历史日志导入"
    docker restart edgeview >/dev/null
  else
    echo "==> 启动蜜罐以触发全量历史日志导入"
    docker compose up -d
  fi
  echo "==> 等待历史日志导入完成"
  local done_line=""
  for _ in $(seq 1 60); do
    done_line="$(docker logs --since 120s edgeview 2>&1 | grep -E 'Backfilled |Backfill found' | tail -n 1 || true)"
    [ -n "$done_line" ] && break
    sleep 2
  done
  [ -n "$done_line" ] && echo "    ${done_line}"
  sleep 2
  echo "==> 当前数据库记录数："
  docker exec edgeview-postgres psql -U edgeview -d edgeview -c \
    "SELECT (SELECT count(*) FROM events) AS events, (SELECT count(*) FROM exchanges) AS exchanges, (SELECT count(*) FROM sources) AS sources;"
  exit 0
}

if [ "${1:-}" = "import" ]; then
  import_paths "$@"
fi

recover_logs
start_db

echo "==> 启动蜜罐"
BUILD="--build"
[ "${1:-}" = "--no-build" ] && BUILD=""
# shellcheck disable=SC2086
docker compose up -d $BUILD

if ! docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' edgeview | grep -qx edgeview-db; then
  echo "==> 蜜罐未加入 edgeview-db，正在接入内部网络"
  docker network connect edgeview-db edgeview
fi

echo "==> 等待事件库就绪"
ready=0
for _ in $(seq 1 30); do
  if docker logs edgeview 2>&1 | grep -q "PostgreSQL event store ready"; then
    ready=1
    break
  fi
  sleep 2
done
if [ "$ready" -ne 1 ]; then
  echo "事件库没有就绪。最近的数据库日志：" >&2
  docker logs --tail=20 edgeview 2>&1 | grep -E 'PostgreSQL|database|postgres' >&2 || true
  docker compose -p edgeview-db -f docker-compose.db.yml --env-file .env.db ps >&2 || true
  exit 1
fi
echo "    事件库：已连接"

docker compose ps
echo
echo "完成。面板：http://<服务器IP>:\${DASHBOARD_PORT:-9443}（需在 .env 中启用 dashboard 并放行白名单 IP）"
echo "历史日志会在蜜罐启动后导入 PostgreSQL，面板读取数据库。"
echo "查看日志：docker compose logs -f edgeview"
