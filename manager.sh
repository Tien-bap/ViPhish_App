#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
APP_SOURCE="$ROOT/backend/viphish_app/main.py"
APP_MODULE="backend.viphish_app.main"
STATE_DIR="$ROOT/.manager"
RUN_DIR="$STATE_DIR/run"
LOG_DIR="$STATE_DIR/logs"
PID_FILE="$RUN_DIR/manager.pid"
LAST_LOG_FILE="$RUN_DIR/last-log"
LAST_PORT_FILE="$RUN_DIR/last-port"
LOCK_FILE="$RUN_DIR/manager.lock"
DEFAULT_PORT=8000
HEALTH_TIMEOUT=8
STOP_TIMEOUT=105
PYTHON_BIN=""

usage() {
  cat <<'EOF'
ViPhish App — công cụ quản lý localhost

Cách dùng:
  ./manager.sh start [--port PORT|-p PORT]
  ./manager.sh stop
  ./manager.sh restart [--port PORT|-p PORT]
  ./manager.sh status
  ./manager.sh logs [-f]
  ./manager.sh help

Cổng mặc định: 8000 (127.0.0.1)
Giao diện và API cùng chạy trong một tiến trình Python.
EOF
}

error() { printf 'Lỗi: %s\n' "$*" >&2; }
timestamp() { date '+%Y-%m-%d %H:%M:%S%z'; }

ensure_state_dirs() {
  if ! mkdir -p -- "$RUN_DIR" "$LOG_DIR"; then
    error "Không tạo được thư mục quản lý .manager/. Kiểm tra quyền ghi tại: $ROOT"
    return 1
  fi
  chmod 700 "$STATE_DIR" "$RUN_DIR" "$LOG_DIR" 2>/dev/null || true
}

resolve_python() {
  local candidate
  local -a candidates=()

  if [[ -n "${VIPHISH_PYTHON:-}" ]]; then
    candidates+=("$VIPHISH_PYTHON")
  fi
  if [[ -n "${VIRTUAL_ENV:-}" ]]; then
    candidates+=("$VIRTUAL_ENV/bin/python")
  fi
  candidates+=(
    "$ROOT/.venv/bin/python"
    "$ROOT/venv/bin/python"
    "$(dirname -- "$ROOT")/.venv/bin/python"
    "$(dirname -- "$ROOT")/venv/bin/python"
  )
  if command -v python3 >/dev/null 2>&1; then
    candidates+=("$(command -v python3)")
  fi

  for candidate in "${candidates[@]}"; do
    [[ -x "$candidate" ]] || continue
    if (cd "$ROOT" && "$candidate" -B -c 'import sqlite3; import backend.core.database.research_core' >/dev/null 2>&1); then
      PYTHON_BIN="$candidate"
      return 0
    fi
  done

  error "Không tìm thấy Python có thể import dependency của ViPhish."
  error "Kiểm tra môi trường Python hoặc đặt VIPHISH_PYTHON. Không có dependency nào được cài tự động."
  return 1
}

validate_port() {
  local raw="$1"
  if [[ ! "$raw" =~ ^[0-9]{1,5}$ ]]; then
    error "Cổng phải là số nguyên từ 1 đến 65535."
    return 1
  fi
  # Base 10 avoids Bash treating values such as 08080 as octal.
  PORT_VALUE=$((10#$raw))
  if (( PORT_VALUE < 1 || PORT_VALUE > 65535 )); then
    error "Cổng phải nằm trong khoảng 1–65535."
    return 1
  fi
}

parse_port_option() {
  PORT_OVERRIDE=""
  while (($#)); do
    case "$1" in
      --port|-p)
        if (($# < 2)); then
          error "Thiếu số cổng sau $1."
          return 1
        fi
        validate_port "$2" || return 1
        PORT_OVERRIDE="$PORT_VALUE"
        shift 2
        ;;
      *)
        error "Tham số không được hỗ trợ: $1"
        usage >&2
        return 1
        ;;
    esac
  done
}

read_state() {
  STATE_PID=""; STATE_PORT=""; STATE_TOKEN=""; STATE_LOG=""
  [[ -f "$PID_FILE" ]] || return 1
  local -a lines=()
  mapfile -t lines < "$PID_FILE" || return 2
  ((${#lines[@]} == 4)) || return 2
  STATE_PID="${lines[0]}"
  STATE_PORT="${lines[1]}"
  STATE_TOKEN="${lines[2]}"
  STATE_LOG="${lines[3]}"
  [[ "$STATE_PID" =~ ^[0-9]+$ ]] || return 2
  validate_port "$STATE_PORT" >/dev/null 2>&1 || return 2
  [[ "$STATE_TOKEN" =~ ^[a-f0-9]{32}$ ]] || return 2
  [[ "$STATE_LOG" =~ ^viphish-[A-Za-z0-9._-]+\.log$ ]] || return 2
  return 0
}

pid_alive() {
  local pid="$1" state
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  [[ -r "/proc/$pid/stat" ]] || return 1
  state="$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null || true)"
  [[ -n "$state" && "$state" != Z ]]
}

pid_owned() {
  local pid="$1" port="$2" token="$3" pgid cmdline environment
  pid_alive "$pid" || return 1
  [[ -r "/proc/$pid/cmdline" && -r "/proc/$pid/environ" ]] || return 1
  cmdline="$(tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null || true)"
  environment="$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null || true)"
  grep -Fqx -- "-m" <<< "$cmdline" || return 1
  grep -Fqx -- "$APP_MODULE" <<< "$cmdline" || return 1
  grep -Fqx -- "--port" <<< "$cmdline" || return 1
  grep -Fqx -- "$port" <<< "$cmdline" || return 1
  grep -Fqx -- "VIPHISH_APP_MANAGER_TOKEN=$token" <<< "$environment" || return 1
  pgid="$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d '[:space:]')"
  [[ "$pgid" == "$pid" ]]
}

pid_is_viphish_app() {
  local pid="$1" port="$2"
  "$PYTHON_BIN" -B - "$pid" "$port" "$APP_MODULE" "$ROOT" <<'PY' >/dev/null 2>&1
import os
import sys
from pathlib import Path

pid, port = int(sys.argv[1]), int(sys.argv[2])
module, root = sys.argv[3], Path(sys.argv[4]).resolve()
try:
    argv = [x.decode(errors="replace") for x in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0") if x]
    cwd = Path(f"/proc/{pid}/cwd").resolve()
except OSError:
    raise SystemExit(1)
found_entry = '-m' in argv and module in argv and cwd == root
if not found_entry:
    raise SystemExit(1)
if "--port" in argv:
    try:
        actual_port = int(argv[argv.index("--port") + 1])
    except (ValueError, IndexError):
        raise SystemExit(1)
else:
    actual_port = 8000
raise SystemExit(0 if actual_port == port else 1)
PY
}

unmanaged_viphish_pid() {
  local port="$1" pid count=0 found=""
  local candidates=""
  candidates="$(ss -ltnpH "sport = :$port" 2>/dev/null | awk -v target="127.0.0.1:$port" '$4 == target && match($0, /pid=[0-9]+/) { print substr($0, RSTART + 4, RLENGTH - 4) }' | sort -u)"
  [[ -n "$candidates" ]] || return 1
  while IFS= read -r pid; do
    [[ "$pid" =~ ^[0-9]+$ ]] || continue
    if pid_is_viphish_app "$pid" "$port"; then
      found="$pid"
      count=$((count + 1))
    fi
  done <<< "$candidates"
  ((count == 1)) || return 1
  printf '%s' "$found"
}

stop_unmanaged_viphish() {
  local port="$1" pid i
  if ! health_check "$port"; then return 2; fi
  if ! pid="$(unmanaged_viphish_pid "$port")"; then
    error "Cổng $port có phản hồi giống ViPhish nhưng không xác minh được PID; không gửi tín hiệu."
    return 1
  fi
  printf 'Đã xác minh ViPhish App PID %s đang giữ cổng %s; gửi SIGTERM.\n' "$pid" "$port"
  if ! kill -TERM "$pid" 2>/dev/null; then
    error "Không gửi được SIGTERM tới ViPhish App PID $pid."
    return 1
  fi
  for ((i=0; i<STOP_TIMEOUT*4; i++)); do
    if ! pid_alive "$pid"; then
      printf 'ViPhish App đã dừng an toàn.\n'
      return 0
    fi
    sleep 0.25
  done
  error "ViPhish App PID $pid chưa dừng sau SIGTERM; không gửi SIGKILL tới tiến trình ngoài manager."
  return 1
}

health_check() {
  local port="$1"
  "$PYTHON_BIN" -B - "$port" "$HEALTH_TIMEOUT" <<'PY' >/dev/null 2>&1
import json
import sys
import urllib.request

port, timeout = int(sys.argv[1]), float(sys.argv[2])
base = f"http://127.0.0.1:{port}"
with urllib.request.urlopen(base + "/", timeout=timeout) as response:
    if response.status != 200 or b"<title>ViPhish App</title>" not in response.read(64 * 1024):
        raise SystemExit(1)
with urllib.request.urlopen(base + "/api/status", timeout=timeout) as response:
    data = json.load(response)
    if response.status != 200 or data.get("ready") is not True or data.get("schema") != "viphish_research_v1":
        raise SystemExit(1)
with urllib.request.urlopen(base + "/api/stats", timeout=timeout) as response:
    data = json.load(response)
    if response.status != 200 or not {"collection_types", "collections", "samples", "sample_errors"}.issubset(data):
        raise SystemExit(1)
PY
}

port_is_free() {
  local port="$1"
  "$PYTHON_BIN" -B - "$port" <<'PY' >/dev/null 2>&1
import socket
import sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    # Permit rebinding after the manager has just stopped a server whose
    # accepted HTTP connections are still in TIME_WAIT; active listeners still
    # make bind fail.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", int(sys.argv[1])))
finally:
    s.close()
PY
}

read_last_port() {
  local value=""
  if [[ -f "$LAST_PORT_FILE" ]]; then
    IFS= read -r value < "$LAST_PORT_FILE" || true
    if validate_port "$value" >/dev/null 2>&1; then
      printf '%s' "$PORT_VALUE"
      return 0
    fi
  fi
  printf '%s' "$DEFAULT_PORT"
}

remember_run() {
  local pid="$1" port="$2" token="$3" logfile="$4" temp
  temp="$PID_FILE.tmp.$$"
  printf '%s\n%s\n%s\n%s\n' "$pid" "$port" "$token" "$(basename -- "$logfile")" > "$temp"
  chmod 600 "$temp"
  mv -f -- "$temp" "$PID_FILE"
  printf '%s\n' "$port" > "$LAST_PORT_FILE.tmp.$$"
  chmod 600 "$LAST_PORT_FILE.tmp.$$"
  mv -f -- "$LAST_PORT_FILE.tmp.$$" "$LAST_PORT_FILE"
  printf '%s\n' "$(basename -- "$logfile")" > "$LAST_LOG_FILE.tmp.$$"
  chmod 600 "$LAST_LOG_FILE.tmp.$$"
  mv -f -- "$LAST_LOG_FILE.tmp.$$" "$LAST_LOG_FILE"
}

get_last_log() {
  local name=""
  if [[ -f "$LAST_LOG_FILE" ]]; then
    IFS= read -r name < "$LAST_LOG_FILE" || true
    if [[ "$name" =~ ^viphish-[A-Za-z0-9._-]+\.log$ && -f "$LOG_DIR/$name" ]]; then
      printf '%s' "$LOG_DIR/$name"
      return 0
    fi
  fi
  local latest=""
  latest="$(find "$LOG_DIR" -maxdepth 1 -type f -name 'viphish-*.log' -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n 1 | cut -d' ' -f2-)"
  [[ -n "$latest" ]] || return 1
  printf '%s' "$latest"
}

unmanaged_status() {
  local port="$1"
  if health_check "$port"; then
    printf 'Trạng thái: Đang phản hồi (khởi chạy ngoài manager)\n'
    printf 'PID: Không thuộc phiên do manager quản lý\n'
    printf 'Địa chỉ: http://127.0.0.1:%s\n' "$port"
    printf 'Cổng: %s\nBackend: Hoạt động\nFrontend: Hoạt động (phục vụ cùng backend)\n' "$port"
    return 0
  fi
  return 1
}

start_instance() {
  local port="$1" existing_status token logfile log_id pid ready=0 i
  ensure_state_dirs || return 1
  if [[ ! -f "$APP_SOURCE" ]]; then
    error "Không tìm thấy App module: $APP_SOURCE. Kiểm tra lại mã nguồn ViPhish App."
    return 1
  fi
  resolve_python || return 1

  if read_state; then
    if pid_owned "$STATE_PID" "$STATE_PORT" "$STATE_TOKEN"; then
      if [[ "$port" != "$STATE_PORT" ]]; then
        error "ViPhish App đã chạy trên cổng $STATE_PORT. Dùng './manager.sh restart --port $port' để đổi cổng."
        return 1
      fi
      if health_check "$STATE_PORT"; then
        printf 'ViPhish App đã chạy.\nCổng: %s\nĐịa chỉ: http://127.0.0.1:%s\n' "$STATE_PORT" "$STATE_PORT"
        return 0
      fi
      error "Tiến trình manager còn tồn tại nhưng API không phản hồi. Xem log bằng './manager.sh logs'."
      return 1
    fi
    printf 'Cảnh báo: PID file cũ hoặc không khớp; không dừng tiến trình khác.\n' >&2
    rm -f -- "$PID_FILE"
  elif [[ -e "$PID_FILE" ]]; then
    error "PID file không hợp lệ: $PID_FILE. Không dừng tiến trình nào; kiểm tra hoặc đổi tên file này rồi thử lại."
    return 1
  fi

  if unmanaged_status "$port"; then
    printf 'Tiến trình này không do manager sở hữu; giữ nguyên và không tạo bản chạy trùng.\n'
    return 0
  fi
  if ! port_is_free "$port"; then
    error "Cổng $port đang được tiến trình khác sử dụng. Manager không tự dừng tiến trình đó."
    return 1
  fi

  token="$("$PYTHON_BIN" -B -c 'import secrets; print(secrets.token_hex(16))')" || {
    error "Không tạo được mã nhận diện phiên chạy."
    return 1
  }
  log_id="$(date '+%Y%m%dT%H%M%S')-$$-$RANDOM"
  logfile="$LOG_DIR/viphish-$log_id.log"
  if ! (umask 077; : > "$logfile"); then
    error "Không tạo được log. Kiểm tra quyền ghi tại $LOG_DIR."
    return 1
  fi
  printf '[%s] Khởi động ViPhish App trên 127.0.0.1:%s bằng %s\n' "$(timestamp)" "$port" "$PYTHON_BIN" >> "$logfile"

  (
    cd "$ROOT"
    VIPHISH_APP_MANAGER_TOKEN="$token" setsid "$PYTHON_BIN" -B -u -m "$APP_MODULE" --port "$port" >> "$logfile" 2>&1 < /dev/null 9>&- &
    printf '%s' "$!"
  ) > "$RUN_DIR/launch.pid"
  pid="$(cat "$RUN_DIR/launch.pid")"
  rm -f -- "$RUN_DIR/launch.pid"
  if [[ ! "$pid" =~ ^[0-9]+$ ]]; then
    error "Không nhận được PID của ViPhish App. Xem log: $logfile"
    return 1
  fi
  remember_run "$pid" "$port" "$token" "$logfile"

  for ((i=0; i<60; i++)); do
    if pid_owned "$pid" "$port" "$token" && health_check "$port"; then
      ready=1
      break
    fi
    if ! pid_alive "$pid"; then break; fi
    sleep 0.25
  done

  if ((ready)); then
    printf '[%s] Health check thành công.\n' "$(timestamp)" >> "$logfile"
    printf 'ViPhish App đã khởi động.\nPID: %s\nCổng: %s\nĐịa chỉ: http://127.0.0.1:%s\nLog: %s\n' "$pid" "$port" "$port" "$logfile"
    return 0
  fi

  printf '[%s] Khởi động thất bại hoặc health check hết thời gian.\n' "$(timestamp)" >> "$logfile"
  if pid_owned "$pid" "$port" "$token"; then
    kill -TERM -- "-$pid" 2>/dev/null || true
  fi
  rm -f -- "$PID_FILE"
  error "ViPhish App không sẵn sàng trên cổng $port. Xem log: $logfile"
  tail -n 25 "$logfile" >&2 || true
  return 1
}

stop_instance() {
  local pid port token logname logfile i candidate_port
  if ! read_state; then
    if [[ -e "$PID_FILE" ]]; then
      error "PID file không hợp lệ: $PID_FILE. Không dừng tiến trình nào."
      return 1
    fi
    port="$(read_last_port)"
    resolve_python >/dev/null 2>&1 || true
    local -a candidates=("$port")
    [[ "$port" == "$DEFAULT_PORT" ]] || candidates+=("$DEFAULT_PORT")
    for candidate_port in "${candidates[@]}"; do
      if health_check "$candidate_port"; then
        stop_unmanaged_viphish "$candidate_port"
        return $?
      fi
    done
    printf 'ViPhish App chưa chạy dưới quyền manager.\n'
    return 0
  fi

  pid="$STATE_PID"; port="$STATE_PORT"; token="$STATE_TOKEN"; logname="$STATE_LOG"; logfile="$LOG_DIR/$STATE_LOG"
  if ! pid_owned "$pid" "$port" "$token"; then
    printf 'PID file cũ hoặc PID không còn thuộc phiên manager; không gửi tín hiệu tới tiến trình khác.\n'
    rm -f -- "$PID_FILE"
    return 0
  fi

  printf '[%s] Gửi SIGTERM cho phiên manager PID %s.\n' "$(timestamp)" "$pid" >> "$logfile" 2>/dev/null || true
  if ! kill -TERM -- "-$pid" 2>/dev/null; then
    error "Không gửi được SIGTERM tới process group do manager quản lý (PID $pid)."
    return 1
  fi
  for ((i=0; i<STOP_TIMEOUT*4; i++)); do
    if ! pid_owned "$pid" "$port" "$token"; then
      rm -f -- "$PID_FILE"
      printf '[%s] ViPhish App đã dừng an toàn.\n' "$(timestamp)" >> "$logfile" 2>/dev/null || true
      printf 'ViPhish App đã dừng.\n'
      return 0
    fi
    sleep 0.25
  done

  if pid_owned "$pid" "$port" "$token"; then
    printf '[%s] SIGTERM chưa dừng được; gửi SIGKILL cho đúng process group của phiên manager.\n' "$(timestamp)" >> "$logfile" 2>/dev/null || true
    kill -KILL -- "-$pid" 2>/dev/null || true
    for ((i=0; i<8; i++)); do
      pid_owned "$pid" "$port" "$token" || break
      sleep 0.25
    done
  fi
  if pid_owned "$pid" "$port" "$token"; then
    error "Tiến trình manager chưa dừng; giữ PID file để có thể kiểm tra lại."
    return 1
  fi
  rm -f -- "$PID_FILE"
  printf 'ViPhish App đã dừng.\n'
}

status_instance() {
  local pid port token logname logfile
  resolve_python || return 1
  if read_state; then
    pid="$STATE_PID"; port="$STATE_PORT"; token="$STATE_TOKEN"; logname="$STATE_LOG"; logfile="$LOG_DIR/$STATE_LOG"
    if pid_owned "$pid" "$port" "$token"; then
      printf 'ViPhish App\n────────────────────────────────\n'
      printf 'Trạng thái: %s\nPID: %s\nĐịa chỉ: http://127.0.0.1:%s\nCổng: %s\n' \
        "$(health_check "$port" && printf 'Đang chạy' || printf 'Tiến trình chạy, API không phản hồi')" "$pid" "$port" "$port"
      if health_check "$port"; then
        printf 'Backend: Hoạt động\nFrontend: Hoạt động (phục vụ cùng backend)\n'
      else
        printf 'Backend: Không phản hồi\nFrontend: Không xác minh được\n'
      fi
      printf 'Log: %s\n────────────────────────────────\n' "$logfile"
      return 0
    fi
    if ! pid_alive "$pid"; then
      rm -f -- "$PID_FILE"
      printf 'ViPhish App\n────────────────────────────────\nTrạng thái: Đã dừng\n────────────────────────────────\n'
      return 0
    fi
    printf 'ViPhish App\n────────────────────────────────\nTrạng thái: PID file cũ hoặc không khớp\nPID: %s\nKhông có tín hiệu nào được gửi tới PID này.\n────────────────────────────────\n' "$pid"
    return 1
  fi

  if [[ -e "$PID_FILE" ]]; then
    printf 'ViPhish App\n────────────────────────────────\nTrạng thái: PID file không hợp lệ\nĐường dẫn: %s\nKhông dừng tiến trình nào.\n────────────────────────────────\n' "$PID_FILE"
    return 1
  fi
  port="$(read_last_port)"
  if resolve_python >/dev/null 2>&1; then
    if unmanaged_status "$port" || { [[ "$port" != "$DEFAULT_PORT" ]] && unmanaged_status "$DEFAULT_PORT"; }; then
      printf 'Log gần nhất: %s\n────────────────────────────────\n' "$(get_last_log 2>/dev/null || printf 'Chưa có log từ manager')"
      return 0
    fi
  fi
  printf 'ViPhish App\n────────────────────────────────\nTrạng thái: Đã dừng\n────────────────────────────────\n'
}

logs_command() {
  local follow="$1" logfile
  logfile="$(get_last_log 2>/dev/null || true)"
  if [[ -z "$logfile" ]]; then
    error "Chưa có log. Khởi động ViPhish App bằng './manager.sh start'."
    return 1
  fi
  if [[ "$follow" == yes ]]; then
    tail -n 200 -f -- "$logfile"
  else
    tail -n 200 -- "$logfile"
  fi
}

parse_port_option() {
  PORT_OVERRIDE=""
  while (($#)); do
    case "$1" in
      --port|-p)
        if (($# < 2)); then error "Thiếu số cổng sau $1."; return 1; fi
        validate_port "$2" || return 1
        PORT_OVERRIDE="$PORT_VALUE"
        shift 2
        ;;
      *) error "Tham số không được hỗ trợ: $1"; usage >&2; return 1 ;;
    esac
  done
}

acquire_lock() {
  ensure_state_dirs || return 1
  exec 9> "$LOCK_FILE"
  if ! flock -n 9; then
    error "Một thao tác manager khác đang chạy. Thử lại sau ít giây."
    return 1
  fi
}

main() {
  local command="${1:-help}" port
  if (($#)); then shift; fi
  case "$command" in
    help|-h|--help)
      (($# == 0)) || { error 'help không nhận thêm tham số.'; return 1; }
      usage
      ;;
    start)
      parse_port_option "$@" || return 1
      acquire_lock || return 1
      if [[ -n "$PORT_OVERRIDE" ]]; then port="$PORT_OVERRIDE"
      elif read_state; then port="$STATE_PORT"
      else port="$DEFAULT_PORT"
      fi
      start_instance "$port"
      ;;
    stop)
      (($# == 0)) || { error 'stop không nhận thêm tham số.'; return 1; }
      acquire_lock || return 1
      stop_instance
      ;;
    restart)
      parse_port_option "$@" || return 1
      acquire_lock || return 1
      if [[ -n "$PORT_OVERRIDE" ]]; then port="$PORT_OVERRIDE"
      elif read_state; then port="$STATE_PORT"
      else port="$(read_last_port)"
      fi
      if read_state && pid_owned "$STATE_PID" "$STATE_PORT" "$STATE_TOKEN"; then
        stop_instance || return 1
      elif [[ -e "$PID_FILE" ]]; then
        if read_state; then
          printf 'Cảnh báo: PID file cũ; không dừng PID không khớp.\n' >&2
          rm -f -- "$PID_FILE"
        else
          error 'PID file không hợp lệ; không thể restart an toàn. Kiểm tra hoặc đổi tên file trong .manager/run.'
          return 1
        fi
      else
        if resolve_python >/dev/null 2>&1; then
          if unmanaged_status "$port" || { [[ "$port" != "$DEFAULT_PORT" ]] && unmanaged_status "$DEFAULT_PORT"; }; then
            error "ViPhish App đang chạy ngoài manager; không thể restart an toàn."
            return 1
          fi
        fi
        printf 'Không có phiên manager đang chạy; khởi động phiên mới.\n'
      fi
      start_instance "$port"
      ;;
    status)
      (($# == 0)) || { error 'status không nhận thêm tham số.'; return 1; }
      status_instance
      ;;
    logs)
      local follow=no
      if (($#)); then
        [[ $# == 1 && "$1" == -f ]] || { error 'logs chỉ hỗ trợ tùy chọn -f.'; return 1; }
        follow=yes
      fi
      logs_command "$follow"
      ;;
    *)
      error "Lệnh không hợp lệ: $command"
      usage >&2
      return 1
      ;;
  esac
}

main "$@"
