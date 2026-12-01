#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
CSV_DIR="${ROOT_DIR}/module3_cpr_split_compress"
RESULT_DIR="${ROOT_DIR}/result"
DB_NAME="provmeshdb-module3"
BASE_NODE_LABEL="${BASE_NODE_LABEL:-CadetsNode}"
NEO4J_HOME="${NEO4J_HOME:-}"
NEO4J_ADMIN="${NEO4J_ADMIN:-neo4j-admin}"
NEO4J_BIN="${NEO4J_BIN:-neo4j}"
CYPHER_SHELL="${CYPHER_SHELL:-cypher-shell}"
NEO4J_MAJOR="${NEO4J_MAJOR:-auto}"
OVERWRITE=0
SKIP_IMPORT=0
SKIP_INDEXES=0
STOP_AFTER_INDEXES=1
BOLT_PORT="${BOLT_PORT:-7687}"
HTTP_PORT="${HTTP_PORT:-7474}"
HEAP_INITIAL="${HEAP_INITIAL:-8G}"
HEAP_MAX="${HEAP_MAX:-16G}"
PAGECACHE="${PAGECACHE:-16G}"
AWAIT_INDEX_SECONDS="${AWAIT_INDEX_SECONDS:-86400}"

NODE_FILES=(
  "cadets_e3_neo4j_file_nodes_full.hm.csv"
  "cadets_e3_neo4j_netflow_nodes_full.hm.csv"
  "cadets_e3_neo4j_subject_nodes_full.hm.csv"
)

usage() {
  cat <<EOF
Usage: $0 [options]

Bulk-import module 3 CPR CSVs into a new Neo4j database, then create indexes.

Options:
  --csv-dir DIR          CSV directory. Default: ${CSV_DIR}
  --result-dir DIR       Neo4j data/log/conf output root. Default: ${RESULT_DIR}
  --db-name NAME         Neo4j database name. Default: ${DB_NAME}
  --base-node-label NAME Base entity node label for indexes. Default: ${BASE_NODE_LABEL}
  --neo4j-home DIR       Neo4j installation home. Also accepted via NEO4J_HOME.
  --neo4j-major 4|5      Neo4j major version. Default: auto
  --bolt-port PORT       Bolt port for index creation. Default: ${BOLT_PORT}
  --http-port PORT       HTTP port. Default: ${HTTP_PORT}
  --overwrite            Remove and recreate result dir if it already exists.
  --skip-import          Reuse an existing result database; only create indexes.
  --skip-indexes         Only import; do not start Neo4j or create indexes.
  --leave-running        Leave Neo4j running after indexes are created.
  -h, --help             Show this help.

Environment overrides:
  NEO4J_HOME, NEO4J_ADMIN, NEO4J_BIN, CYPHER_SHELL, HEAP_INITIAL, HEAP_MAX,
  PAGECACHE, AWAIT_INDEX_SECONDS, BOLT_PORT, HTTP_PORT.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --csv-dir)
      CSV_DIR="$2"
      shift 2
      ;;
    --result-dir)
      RESULT_DIR="$2"
      shift 2
      ;;
    --db-name)
      DB_NAME="$2"
      shift 2
      ;;
    --base-node-label)
      BASE_NODE_LABEL="$2"
      shift 2
      ;;
    --neo4j-home)
      NEO4J_HOME="$2"
      shift 2
      ;;
    --neo4j-major)
      NEO4J_MAJOR="$2"
      shift 2
      ;;
    --bolt-port)
      BOLT_PORT="$2"
      shift 2
      ;;
    --http-port)
      HTTP_PORT="$2"
      shift 2
      ;;
    --overwrite)
      OVERWRITE=1
      shift
      ;;
    --skip-import)
      SKIP_IMPORT=1
      shift
      ;;
    --skip-indexes)
      SKIP_INDEXES=1
      shift
      ;;
    --leave-running)
      STOP_AFTER_INDEXES=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

abs_path() {
  readlink -f "$1"
}

need_file() {
  if [[ ! -f "$1" ]]; then
    echo "Missing required file: $1" >&2
    exit 1
  fi
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing command: $1" >&2
    exit 1
  fi
}

if [[ -n "$NEO4J_HOME" ]]; then
  NEO4J_ADMIN="${NEO4J_HOME}/bin/neo4j-admin"
  NEO4J_BIN="${NEO4J_HOME}/bin/neo4j"
  CYPHER_SHELL="${NEO4J_HOME}/bin/cypher-shell"
fi

need_cmd "$NEO4J_ADMIN"
if [[ "$SKIP_INDEXES" -eq 0 ]]; then
  need_cmd "$NEO4J_BIN"
  need_cmd "$CYPHER_SHELL"
fi

CSV_DIR="$(abs_path "$CSV_DIR")"
RESULT_DIR="$(abs_path "$RESULT_DIR")"
CONF_DIR="${RESULT_DIR}/conf"
DATA_DIR="${RESULT_DIR}/data"
LOG_DIR="${RESULT_DIR}/logs"
RUN_DIR="${RESULT_DIR}/run"
PLUGINS_DIR="${RESULT_DIR}/plugins"
INDEX_CYPHER="${RESULT_DIR}/create_module3_indexes.cypher"
IMPORT_LOG="${RESULT_DIR}/neo4j_admin_import.log"
INDEX_LOG="${RESULT_DIR}/create_indexes.log"

if [[ ! -d "$CSV_DIR" ]]; then
  echo "CSV directory does not exist: $CSV_DIR" >&2
  exit 1
fi
for file_name in "${NODE_FILES[@]}"; do
  need_file "${CSV_DIR}/${file_name}"
done
need_file "${CSV_DIR}/module3_cpr_report.json"

if [[ -e "$RESULT_DIR" ]]; then
  if [[ "$SKIP_IMPORT" -eq 0 && "$OVERWRITE" -ne 1 ]]; then
    echo "Result directory already exists: $RESULT_DIR" >&2
    echo "Pass --overwrite to remove and rebuild it." >&2
    exit 1
  fi
  if [[ "$SKIP_IMPORT" -eq 0 ]]; then
    rm -rf "$RESULT_DIR"
  fi
fi

mkdir -p "$CONF_DIR" "$DATA_DIR" "$LOG_DIR" "$RUN_DIR" "$PLUGINS_DIR"

detect_major() {
  local version_text
  if version_text="$("$NEO4J_BIN" --version 2>/dev/null)"; then
    if [[ "$version_text" =~ ([0-9]+)\. ]]; then
      echo "${BASH_REMATCH[1]}"
      return
    fi
  fi
  if version_text="$("$NEO4J_ADMIN" --version 2>/dev/null)"; then
    if [[ "$version_text" =~ ([0-9]+)\. ]]; then
      echo "${BASH_REMATCH[1]}"
      return
    fi
  fi
  echo "5"
}

if [[ "$NEO4J_MAJOR" == "auto" ]]; then
  NEO4J_MAJOR="$(detect_major)"
fi
if [[ "$NEO4J_MAJOR" != "4" && "$NEO4J_MAJOR" != "5" ]]; then
  echo "--neo4j-major must be 4 or 5, got: $NEO4J_MAJOR" >&2
  exit 1
fi

write_config() {
  if [[ "$NEO4J_MAJOR" == "5" ]]; then
    cat > "${CONF_DIR}/neo4j.conf" <<EOF
server.directories.data=${DATA_DIR}
server.directories.logs=${LOG_DIR}
server.directories.run=${RUN_DIR}
server.directories.plugins=${PLUGINS_DIR}
server.directories.import=${CSV_DIR}
initial.dbms.default_database=${DB_NAME}
dbms.security.auth_enabled=false
server.bolt.listen_address=127.0.0.1:${BOLT_PORT}
server.http.listen_address=127.0.0.1:${HTTP_PORT}
server.memory.heap.initial_size=${HEAP_INITIAL}
server.memory.heap.max_size=${HEAP_MAX}
server.memory.pagecache.size=${PAGECACHE}
EOF
  else
    cat > "${CONF_DIR}/neo4j.conf" <<EOF
dbms.directories.data=${DATA_DIR}
dbms.directories.logs=${LOG_DIR}
dbms.directories.run=${RUN_DIR}
dbms.directories.plugins=${PLUGINS_DIR}
dbms.directories.import=${CSV_DIR}
dbms.default_database=${DB_NAME}
dbms.security.auth_enabled=false
dbms.connector.bolt.listen_address=127.0.0.1:${BOLT_PORT}
dbms.connector.http.listen_address=127.0.0.1:${HTTP_PORT}
dbms.memory.heap.initial_size=${HEAP_INITIAL}
dbms.memory.heap.max_size=${HEAP_MAX}
dbms.memory.pagecache.size=${PAGECACHE}
EOF
  fi
}

write_indexes() {
  cat > "$INDEX_CYPHER" <<EOF
CREATE INDEX base_node_uuid IF NOT EXISTS FOR (n:${BASE_NODE_LABEL}) ON (n.node_uuid);
CREATE INDEX base_node_hash_id IF NOT EXISTS FOR (n:${BASE_NODE_LABEL}) ON (n.hash_id);
CREATE INDEX base_node_index_id IF NOT EXISTS FOR (n:${BASE_NODE_LABEL}) ON (n.index_id);
CREATE INDEX base_node_type IF NOT EXISTS FOR (n:${BASE_NODE_LABEL}) ON (n.node_type);
CREATE INDEX base_node_risk_bucket IF NOT EXISTS FOR (n:${BASE_NODE_LABEL}) ON (n.riskBucket);
CREATE INDEX risk_heatmap_node_index_id IF NOT EXISTS FOR (n:RiskHeatmapNode) ON (n.index_id);
CREATE INDEX risk_heatmap_node_risk_bucket IF NOT EXISTS FOR (n:RiskHeatmapNode) ON (n.riskBucket);
CREATE INDEX cadets_file_path IF NOT EXISTS FOR (n:File) ON (n.path);
CREATE INDEX cadets_subject_path IF NOT EXISTS FOR (n:Subject) ON (n.path);
EOF

  while IFS= read -r rel_file; do
    local rel_type
    local rel_index
    rel_type="$(basename "$rel_file" .csv)"
    rel_index="$(echo "$rel_type" | tr '[:upper:]' '[:lower:]')"
    cat >> "$INDEX_CYPHER" <<EOF
CREATE INDEX rel_${rel_index}_timestamp IF NOT EXISTS FOR ()-[r:${rel_type}]-() ON (r.timestamp_rec);
CREATE INDEX rel_${rel_index}_id IF NOT EXISTS FOR ()-[r:${rel_type}]-() ON (r._id);
CREATE INDEX rel_${rel_index}_event_uuid IF NOT EXISTS FOR ()-[r:${rel_type}]-() ON (r.event_uuid);
EOF
    if [[ "$rel_type" == *_CPR ]]; then
      cat >> "$INDEX_CYPHER" <<EOF
CREATE INDEX rel_${rel_index}_mints IF NOT EXISTS FOR ()-[r:${rel_type}]-() ON (r.mints);
CREATE INDEX rel_${rel_index}_maxts IF NOT EXISTS FOR ()-[r:${rel_type}]-() ON (r.maxts);
EOF
    fi
  done < <(
    find "$CSV_DIR" -maxdepth 1 -type f -name '*.csv' \
      -size +0c \
      ! -name "${NODE_FILES[0]}" \
      ! -name "${NODE_FILES[1]}" \
      ! -name "${NODE_FILES[2]}" \
      | sort
  )

  cat >> "$INDEX_CYPHER" <<EOF
CALL db.awaitIndexes(${AWAIT_INDEX_SECONDS});
EOF
}

build_import_args() {
  IMPORT_ARGS=()
  for file_name in "${NODE_FILES[@]}"; do
    IMPORT_ARGS+=("--nodes=${CSV_DIR}/${file_name}")
  done

  while IFS= read -r rel_file; do
    IMPORT_ARGS+=("--relationships=${rel_file}")
  done < <(
    find "$CSV_DIR" -maxdepth 1 -type f -name '*.csv' \
      -size +0c \
      ! -name "${NODE_FILES[0]}" \
      ! -name "${NODE_FILES[1]}" \
      ! -name "${NODE_FILES[2]}" \
      | sort
  )
}

run_import() {
  echo "CSV dir:     $CSV_DIR"
  echo "Result dir:  $RESULT_DIR"
  echo "Database:    $DB_NAME"
  echo "Node label:  $BASE_NODE_LABEL"
  echo "Neo4j major: $NEO4J_MAJOR"
  echo "Import log:  $IMPORT_LOG"

  if [[ "$NEO4J_MAJOR" == "5" ]]; then
    NEO4J_CONF="$CONF_DIR" "$NEO4J_ADMIN" database import full \
      "$DB_NAME" \
      --additional-config="$CONF_DIR/neo4j.conf" \
      --overwrite-destination=true \
      --delimiter=',' \
      --array-delimiter=';' \
      --report-file="$IMPORT_LOG.report" \
      "${IMPORT_ARGS[@]}" 2>&1 | tee "$IMPORT_LOG"
  else
    NEO4J_CONF="$CONF_DIR" "$NEO4J_ADMIN" import \
      --additional-config="$CONF_DIR/neo4j.conf" \
      --force=true \
      --database="$DB_NAME" \
      --delimiter=',' \
      --array-delimiter=';' \
      --report-file="$IMPORT_LOG.report" \
      "${IMPORT_ARGS[@]}" 2>&1 | tee "$IMPORT_LOG"
  fi
}

wait_for_bolt() {
  local attempts=240
  local attempt=1
  while (( attempt <= attempts )); do
    if "$CYPHER_SHELL" -a "bolt://127.0.0.1:${BOLT_PORT}" -d "$DB_NAME" "RETURN 1;" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
    attempt=$((attempt + 1))
  done
  echo "Timed out waiting for Bolt on port ${BOLT_PORT}" >&2
  return 1
}

stop_neo4j() {
  if [[ "$SKIP_INDEXES" -eq 0 && "$STOP_AFTER_INDEXES" -eq 1 ]]; then
    NEO4J_CONF="$CONF_DIR" "$NEO4J_BIN" stop >/dev/null 2>&1 || true
  fi
}

create_indexes() {
  write_indexes
  echo "Starting Neo4j to create indexes..."
  NEO4J_CONF="$CONF_DIR" "$NEO4J_BIN" start
  trap stop_neo4j EXIT
  wait_for_bolt
  echo "Creating indexes from: $INDEX_CYPHER"
  "$CYPHER_SHELL" -a "bolt://127.0.0.1:${BOLT_PORT}" -d "$DB_NAME" -f "$INDEX_CYPHER" \
    2>&1 | tee "$INDEX_LOG"
  if [[ "$STOP_AFTER_INDEXES" -eq 1 ]]; then
    echo "Stopping Neo4j..."
    stop_neo4j
    trap - EXIT
  else
    echo "Neo4j left running on bolt://127.0.0.1:${BOLT_PORT}"
  fi
}

write_config
build_import_args

echo "Node files: ${#NODE_FILES[@]}"
echo "Relationship files: $(( ${#IMPORT_ARGS[@]} - ${#NODE_FILES[@]} ))"
if [[ "$SKIP_IMPORT" -eq 0 ]]; then
  run_import
else
  need_file "${DATA_DIR}/databases/${DB_NAME}/neostore"
  echo "Skipping import (--skip-import)."
  echo "Reusing database directory: ${DATA_DIR}/databases/${DB_NAME}"
fi

if [[ "$SKIP_INDEXES" -eq 0 ]]; then
  create_indexes
else
  echo "Skipping index creation (--skip-indexes)."
fi

echo "Done."
echo "Neo4j data directory: ${DATA_DIR}"
echo "Database directory:   ${DATA_DIR}/databases/${DB_NAME}"
echo "Config file:          ${CONF_DIR}/neo4j.conf"
