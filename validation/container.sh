#!/usr/bin/env bash
set -euo pipefail

image=$1
port=$2
mode=$3
name="goaccess-$mode-validation"
work=$(mktemp -d)
chmod 0755 "$work"
volume="$name-data"
base="http://127.0.0.1:$port"
trap 'docker logs "$name" 2>&1 | tail -45 || true; docker rm -f "$name" >/dev/null 2>&1 || true; docker volume rm "$volume" >/dev/null 2>&1 || true' EXIT
node validation/fixtures.mjs "$work" 84 bad
docker volume create "$volume" >/dev/null
run_flags=()
basic_auth=True
if [[ "$mode" == legacy-open ]]; then basic_auth=False; fi
if [[ "$mode" != baseline ]]; then run_flags+=(--cap-drop=ALL); fi
if [[ -n "${PLATFORM:-}" ]]; then run_flags+=(--platform "$PLATFORM"); fi
docker run -d "${run_flags[@]}" --name "$name" --cpus .5 --memory 512m --memory-swap 512m --pids-limit 64 \
  -p "127.0.0.1:$port:7880" -v "$work:/opt/log:ro" -v "$volume:/opt/data" \
  -e BASIC_AUTH="$basic_auth" -e BASIC_AUTH_USERNAME=fixture -e BASIC_AUTH_PASSWORD=synthetic \
  -e SKIP_ARCHIVED_LOGS=True -e PROCESSING_THREADS=1 -e KEEP_LAST=30 \
  -e PERSIST=True -e RESTORE=True -e DB_PATH=/opt/data/goaccess \
  --security-opt no-new-privileges:true "$image" >/dev/null
auth=(-u fixture:synthetic -fsS)
waitfor() {
  for attempt in {1..45}; do
    if curl "${auth[@]}" "$base$1" 2>/dev/null | grep -F "$2" >/dev/null; then return 0; fi
    sleep 1
  done
  echo "Timed out waiting for $1" >&2
  return 1
}
report=/
[[ "$mode" == baseline ]] || report=/analytics/
waitfor "$report" 'GoAccess</a>'
if [[ "$mode" == legacy-open ]]; then
  [[ $(curl -s -o /dev/null -w '%{http_code}' "$base/") == 302 ]]
  [[ $(curl -s -o /dev/null -w '%{http_code}' "$base$report") == 200 ]]
  [[ $(curl -s -o /dev/null -w '%{http_code}' "$base/api/v1/requests") == 401 ]]
  [[ $(curl -s -o /dev/null -w '%{http_code}' "$base/investigate/") == 401 ]]
  exit 0
fi
[[ $(curl -s -o /dev/null -w '%{http_code}' "$base$report") == 401 ]]
[[ "$mode" == enhanced ]] || exit 0
waitfor /api/v1/health '"Indexed":84'
for path in / /investigate/live /investigate/app.js /api/v1/requests /api/v1/stream /api/v1/export; do
  [[ $(curl -s -o /dev/null -w '%{http_code}' "$base$path") == 401 ]]
done
docker inspect "$name" --format '{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.PidsLimit}}'
if [[ "$mode" == smoke ]]; then
  docker stop -t 15 "$name" >/dev/null
  [[ $(docker inspect "$name" --format '{{.State.ExitCode}}') == 0 ]]
  exit 0
fi
E2E_URL="$base" E2E_LOGS="$work" E2E_WITH_REPORT=1 node validation/browser.mjs
docker restart -t 15 "$name" >/dev/null
waitfor /api/v1/health '"Indexed":0'
node validation/fixtures.mjs "$work" 1 tail
waitfor /api/v1/health '"Indexed":1'
node validation/benchmark.mjs "$base" "$name" "$work" | tee validation-results/benchmark.json
docker stop -t 15 "$name" >/dev/null
[[ $(docker inspect "$name" --format '{{.State.ExitCode}}') == 0 ]]
