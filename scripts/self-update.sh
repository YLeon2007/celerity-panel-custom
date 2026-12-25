#!/usr/bin/env bash
set -Eeuo pipefail

REPO_PATH="${SELF_UPDATE_REPO_PATH:-/opt/hysteria-panel-host}"
REMOTE="${SELF_UPDATE_REMOTE:-origin}"
BRANCH="${SELF_UPDATE_BRANCH:-}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_ROOT="$REPO_PATH/backups/self-update"
BACKUP_DIR="$BACKUP_ROOT/$TIMESTAMP"
ROLLBACK_PATH="$BACKUP_DIR/ROLLBACK.sh"
MIN_FREE_KB="${SELF_UPDATE_MIN_FREE_KB:-1048576}"

log() { printf '[self-update] %s\n' "$*"; }
fail() { printf '[self-update] ERROR: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "Required command not found: $1"; }

need git
need docker
need tar
need df
need awk
need cp
need mkdir

[ -d "$REPO_PATH/.git" ] || fail "Git checkout not found at $REPO_PATH"
export GIT_CONFIG_COUNT="${GIT_CONFIG_COUNT:-1}"
export GIT_CONFIG_KEY_0="${GIT_CONFIG_KEY_0:-safe.directory}"
export GIT_CONFIG_VALUE_0="${GIT_CONFIG_VALUE_0:-$REPO_PATH}"
cd "$REPO_PATH"

FREE_KB="$(df -Pk "$REPO_PATH" | awk 'NR==2 {print $4}')"
[ -n "$FREE_KB" ] || fail "Cannot determine free disk space for $REPO_PATH"
if [ "$FREE_KB" -lt "$MIN_FREE_KB" ]; then
  fail "Not enough free disk space: ${FREE_KB}KB available, need at least ${MIN_FREE_KB}KB"
fi
log "Free disk space OK: ${FREE_KB}KB"

mkdir -p "$BACKUP_DIR"
log "BACKUP_DIR=$BACKUP_DIR"
log "ROLLBACK_PATH=$ROLLBACK_PATH"

CURRENT_SHA="$(git rev-parse HEAD)"
CURRENT_BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [ -z "$BRANCH" ]; then
  BRANCH="$CURRENT_BRANCH"
fi
log "Current ref: $CURRENT_BRANCH $CURRENT_SHA"
log "Update target: $REMOTE/$BRANCH"

if [ -f .env ]; then
  cp -a .env "$BACKUP_DIR/.env"
  log "Backed up .env"
fi

# Backup selected mutable/project files without copying huge runtime directories.
tar --exclude='./.git' \
    --exclude='./node_modules' \
    --exclude='./backups' \
    --exclude='./logs' \
    --exclude='./.env' \
    -czf "$BACKUP_DIR/files.tar.gz" .
log "Backed up project files"

detect_compose_project() {
  if [ -n "${SELF_UPDATE_COMPOSE_PROJECT_NAME:-}" ]; then
    printf '%s' "$SELF_UPDATE_COMPOSE_PROJECT_NAME"
    return 0
  fi

  local name project
  for name in hysteria-backend hysteria-mongo hysteria-redis hysteria-caddy; do
    project="$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' "$name" 2>/dev/null || true)"
    if [ -n "$project" ] && [ "$project" != "<no value>" ]; then
      printf '%s' "$project"
      return 0
    fi
  done

  # Fallback for a fresh install. Keep this stable even when the script is
  # executed from the backend container's /opt/hysteria-panel-host bind mount;
  # otherwise Compose derives a different project name and fixed container_name
  # entries (hysteria-mongo, hysteria-redis, etc.) conflict with prod containers.
  printf 'hysteria-panel'
}

detect_docker_repo_path() {
  if [ -n "${SELF_UPDATE_DOCKER_REPO_PATH:-}" ]; then
    printf '%s' "$SELF_UPDATE_DOCKER_REPO_PATH"
    return 0
  fi

  local name source
  for name in hysteria-backend backend; do
    source="$(docker inspect -f '{{ range .Mounts }}{{ printf "%s\t%s\n" .Destination .Source }}{{ end }}' "$name" 2>/dev/null | awk -v dest="$REPO_PATH" '$1 == dest { print $2; exit }' || true)"
    if [ -n "$source" ] && [ "$source" != "<no value>" ]; then
      printf '%s' "$source"
      return 0
    fi
  done

  # When called from the backend container, REPO_PATH is commonly the container
  # bind destination (/opt/hysteria-panel-host). Docker needs the host-side
  # source path. If inspect is temporarily unavailable, use the source-compose
  # convention rather than letting Docker create /opt/hysteria-panel-host as a
  # host directory; that breaks file mounts such as ./Caddyfile:/etc/caddy/Caddyfile.
  case "$REPO_PATH" in
    */hysteria-panel-host)
      printf '%s' "${REPO_PATH%-host}"
      return 0
      ;;
  esac

  # Host-side/manual execution usually already uses the real host path.
  printf '%s' "$REPO_PATH"
}

COMPOSE_PROJECT="$(detect_compose_project)"
DOCKER_REPO_PATH="$(detect_docker_repo_path)"
log "Docker Compose project: $COMPOSE_PROJECT"
log "Docker host repo path: $DOCKER_REPO_PATH"

if docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose -p "$COMPOSE_PROJECT" -f docker-compose.yml)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE=(docker-compose -p "$COMPOSE_PROJECT" -f docker-compose.yml)
else
  fail "docker compose/docker-compose not found"
fi

read_env_value() {
  local key="$1"
  local file="${2:-.env}"
  [ -f "$file" ] || return 0
  awk -F= -v key="$key" '$1 == key { sub(/^[^=]*=/, ""); gsub(/^"|"$/, ""); gsub(/^'"'"'|'"'"'$/, ""); print; exit }' "$file"
}

MONGO_CID="$("${COMPOSE[@]}" ps -q mongo 2>/dev/null || true)"
if [ -n "$MONGO_CID" ]; then
  MONGO_USER="${MONGO_USER:-$(read_env_value MONGO_USER)}"
  MONGO_USER="${MONGO_USER:-hysteria}"
  MONGO_PASSWORD="${MONGO_PASSWORD:-$(read_env_value MONGO_PASSWORD)}"
  if [ -n "$MONGO_PASSWORD" ]; then
    log "Creating MongoDB dump"
    docker exec "$MONGO_CID" mongodump \
      --username "$MONGO_USER" \
      --password "$MONGO_PASSWORD" \
      --authenticationDatabase admin \
      --db hysteria \
      --excludeCollection c3maindrift \
      --archive=/tmp/self-update-mongo.archive.gz \
      --gzip
    docker cp "$MONGO_CID:/tmp/self-update-mongo.archive.gz" "$BACKUP_DIR/mongo.archive.gz"
    docker exec "$MONGO_CID" rm -f /tmp/self-update-mongo.archive.gz >/dev/null 2>&1 || true
    log "Backed up MongoDB"
  else
    log "Skipping MongoDB dump: MONGO_PASSWORD is empty"
  fi
else
  log "Skipping MongoDB dump: mongo container is not running"
fi

cat > "$ROLLBACK_PATH" <<EOF_ROLLBACK
#!/usr/bin/env bash
set -Eeuo pipefail
cd "$REPO_PATH"
echo "[rollback] Restoring git ref $CURRENT_SHA"
git reset --hard "$CURRENT_SHA"
if [ -f "$BACKUP_DIR/.env" ]; then
  cp -a "$BACKUP_DIR/.env" "$REPO_PATH/.env"
fi
if [ -f "$BACKUP_DIR/files.tar.gz" ]; then
  tar -xzf "$BACKUP_DIR/files.tar.gz" -C "$REPO_PATH"
fi
COMPOSE_PROJECT="${SELF_UPDATE_COMPOSE_PROJECT_NAME:-}"
if [ -z "$COMPOSE_PROJECT" ]; then
  for name in hysteria-backend hysteria-mongo hysteria-redis hysteria-caddy; do
    COMPOSE_PROJECT="$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' "$name" 2>/dev/null || true)"
    if [ -n "$COMPOSE_PROJECT" ] && [ "$COMPOSE_PROJECT" != "<no value>" ]; then
      break
    fi
  done
fi
COMPOSE_PROJECT="${COMPOSE_PROJECT:-hysteria-panel}"
if docker compose version >/dev/null 2>&1; then
  docker compose -p "$COMPOSE_PROJECT" -f docker-compose.yml up -d --build
elif command -v docker-compose >/dev/null 2>&1; then
  docker-compose -p "$COMPOSE_PROJECT" -f docker-compose.yml up -d --build
else
  echo "[rollback] docker compose not found" >&2
  exit 1
fi
echo "[rollback] Done. MongoDB dump (if needed) is at: $BACKUP_DIR/mongo.archive.gz"
EOF_ROLLBACK
chmod +x "$ROLLBACK_PATH"
log "Created rollback script"

git fetch --prune "$REMOTE" "$BRANCH"
log "Fast-forwarding from $CURRENT_SHA to $REMOTE/$BRANCH"
git pull --ff-only "$REMOTE" "$BRANCH"

log "Rebuilding containers"
if [ "${SELF_UPDATE_DETACHED_HELPER:-1}" = "1" ]; then
  HELPER_NAME="celerity-self-update-${TIMESTAMP}"
  HELPER_IMAGE="${SELF_UPDATE_HELPER_IMAGE:-alpine:3.20}"
  HELPER_LOG="$BACKUP_DIR/helper.log"
  : > "$HELPER_LOG"
  log "Starting detached compose helper: $HELPER_NAME"
  docker run -d --rm \
    --name "$HELPER_NAME" \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$DOCKER_REPO_PATH:$REPO_PATH" \
    -w "$REPO_PATH" \
    -e COMPOSE_PROJECT="$COMPOSE_PROJECT" \
    -e REPO_PATH="$REPO_PATH" \
    "$HELPER_IMAGE" \
    sh -lc 'set -Eeuo pipefail; apk add --no-cache docker-cli docker-cli-compose >>"$REPO_PATH/backups/self-update/'"$TIMESTAMP"'/helper.log" 2>&1; cd "$REPO_PATH"; docker compose -p "$COMPOSE_PROJECT" -f docker-compose.yml up -d --build >>"$REPO_PATH/backups/self-update/'"$TIMESTAMP"'/helper.log" 2>&1'
  log "Detached helper launched; backend container may restart now"
  log "HELPER_NAME=$HELPER_NAME"
  log "HELPER_LOG=$HELPER_LOG"
else
  "${COMPOSE[@]}" up -d --build
fi

log "Self-update handoff completed"
log "BACKUP_DIR=$BACKUP_DIR"
log "ROLLBACK_PATH=$ROLLBACK_PATH"
