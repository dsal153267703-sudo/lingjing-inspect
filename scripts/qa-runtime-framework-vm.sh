#!/usr/bin/env bash
# Harmless Linux/Kylin VM fixture. Never run this on a production host.
set -euo pipefail
umask 077

[[ "$(uname -s)" == Linux && -r /proc/self/stat ]] || {
  echo "this fixture requires an isolated Linux/Kylin VM with /proc" >&2
  exit 2
}

action="${1:-}"
qa_dir="${SENTINEL_QA_RUNTIME_DIR:-$HOME/sentinel-qa-runtime}"
case "$qa_dir" in
  "$HOME/sentinel-qa-runtime") ;;
  *) echo "QA directory is restricted to the current VM user home" >&2; exit 2 ;;
esac
if [[ -L "$qa_dir" || -L "$qa_dir/app.jar" ]]; then
  echo "QA directory and archive must not be symlinks" >&2
  exit 2
fi
pid_file="$qa_dir/fixture.pid"
identity_file="$qa_dir/fixture.starttime"
jar_path="$qa_dir/app.jar"

process_starttime() {
  local pid="$1" stat rest
  [[ "$pid" =~ ^[0-9]+$ && -r "/proc/$pid/stat" ]] || return 1
  stat="$(cat "/proc/$pid/stat")"
  rest="${stat##*) }"
  [[ "$rest" != "$stat" ]] || return 1
  local -a fields
  read -r -a fields <<< "$rest"
  [[ "${fields[19]:-}" =~ ^[0-9]+$ ]] || return 1
  printf '%s' "${fields[19]}"
}

make_archive() {
  local boot_version="$1" log4j_version="$2" output="$3"
  local work="$qa_dir/build-$boot_version"
  mkdir -p "$work/classes" "$work/inner/META-INF/maven/org.apache.logging.log4j/log4j-core" "$work/outer/BOOT-INF/lib"
  cat > "$work/Hold.java" <<'JAVA'
public final class Hold {
    public static void main(String[] args) throws Exception {
        while (true) Thread.sleep(1000);
    }
}
JAVA
  javac -d "$work/classes" "$work/Hold.java"
  printf 'groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=%s\n' "$log4j_version" > "$work/inner/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties"
  jar cf "$work/outer/BOOT-INF/lib/log4j-core-$log4j_version.jar" -C "$work/inner" META-INF
  printf 'Manifest-Version: 1.0\nMain-Class: Hold\nSpring-Boot-Version: %s\n\n' "$boot_version" > "$work/MANIFEST.MF"
  jar cfm "$output" "$work/MANIFEST.MF" -C "$work/classes" . -C "$work/outer" BOOT-INF
}

require_fixture_pid() {
  [[ -f "$pid_file" && -f "$identity_file" ]] || { echo "fixture identity missing" >&2; exit 2; }
  local pid saved_start current_start
  pid="$(cat "$pid_file")"
  [[ "$pid" =~ ^[0-9]+$ ]] || { echo "invalid fixture PID" >&2; exit 2; }
  kill -0 "$pid" 2>/dev/null || { echo "fixture process is not running" >&2; exit 2; }
  saved_start="$(cat "$identity_file")"
  current_start="$(process_starttime "$pid")"
  [[ "$saved_start" =~ ^[0-9]+$ && "$current_start" == "$saved_start" ]] || {
    echo "fixture PID was reused; refusing to touch the process" >&2
    exit 2
  }
  local argv
  argv="$(ps -p "$pid" -o args=)"
  [[ "$argv" == *"java -jar $jar_path"* ]] || { echo "PID does not belong to this fixture" >&2; exit 2; }
  printf '%s' "$pid"
}

case "$action" in
  setup)
    for binary in java javac jar ps sha256sum; do
      command -v "$binary" >/dev/null || { echo "$binary is required in the isolated VM" >&2; exit 2; }
    done
    mkdir -p "$qa_dir"
    if [[ ! -f "$qa_dir/.sentinel-runtime-qa-fixture" ]]; then
      [[ -z "$(ls -A "$qa_dir")" ]] || { echo "QA directory is nonempty and not marked as this fixture" >&2; exit 2; }
      printf 'sentinel-runtime-qa-v1\n' > "$qa_dir/.sentinel-runtime-qa-fixture"
    fi
    if [[ -f "$pid_file" ]] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
      echo "fixture already running; inspect status instead" >&2
      exit 2
    fi
    make_archive "2.7.10" "2.17.1" "$qa_dir/app-v1.jar"
    mv "$qa_dir/app-v1.jar" "$jar_path"
    nohup java -jar "$jar_path" >/dev/null 2>&1 &
    printf '%s\n' "$!" > "$pid_file"
    sleep 0.2
    process_starttime "$!" > "$identity_file"
    require_fixture_pid >/dev/null
    echo "fixture started: PID=$(cat "$pid_file") archive=$jar_path"
    ;;
  replace)
    pid="$(require_fixture_pid)"
    make_archive "2.7.20" "2.17.2" "$qa_dir/app-v2.jar"
    mv "$qa_dir/app-v2.jar" "$jar_path"
    require_fixture_pid >/dev/null
    echo "archive replaced without stopping fixture PID=$pid; current disk SHA-256:"
    sha256sum "$jar_path"
    ;;
  status)
    pid="$(require_fixture_pid)"
    ps -p "$pid" -o pid=,args=
    sha256sum "$jar_path"
    ;;
  cleanup)
    pid="$(require_fixture_pid)"
    kill "$pid"
    rm -f -- "$pid_file" "$identity_file"
    echo "stopped only QA fixture PID=$pid; evidence files retained at $qa_dir"
    ;;
  *)
    echo "usage: $0 setup|replace|status|cleanup" >&2
    exit 2
    ;;
esac
