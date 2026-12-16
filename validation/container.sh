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
docker run -d --name "$name" --cpus .5 --memory 512m --memory-swap 512m --pids-limit 64 \
  -p "127.0.0.1:$port:7880" -v "$work:/opt/log:ro" -v "$volume:/opt/data" \
  -e BASIC_AUTH=True -e BASIC_AUTH_USERNAME=fixture -e BASIC_AUTH_PASSWORD=synthetic \
  -e SKIP_ARCHIVED_LOGS=True -e PROCESSING_THREADS=1 -e KEEP_LAST=30 \
  -e PERSIST=True -e RESTORE=True -e DB_PATH=/opt/data/goaccess \
  --security-opt no-new-privileges:true \
  $(if [[ "$mode" == enhanced ]]; then printf '%s' '--cap-drop=ALL'; fi) "$image" >/dev/null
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
[[ "$mode" != enhanced ]] || report=/analytics/
waitfor "$report" 'GoAccess</a>'
[[ $(curl -s -o /dev/null -w '%{http_code}' "$base$report") == 401 ]]
[[ "$mode" == enhanced ]] || exit 0
waitfor /api/v1/health '"Indexed":84'
for path in / /investigate/live /investigate/app.js /api/v1/requests /api/v1/stream /api/v1/export; do
  [[ $(curl -s -o /dev/null -w '%{http_code}' "$base$path") == 401 ]]
done
docker inspect "$name" --format '{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.PidsLimit}}'
E2E_URL="$base" E2E_LOGS="$work" E2E_WITH_REPORT=1 node validation/browser.mjs
docker restart -t 15 "$name" >/dev/null
waitfor /api/v1/health '"Indexed":0'
node validation/fixtures.mjs "$work" 1 tail
waitfor /api/v1/health '"Indexed":1'
node validation/benchmark.mjs "$base" "$name" "$work" | tee validation-results/benchmark.json
docker stop -t 15 "$name" >/dev/null
[[ $(docker inspect "$name" --format '{{.State.ExitCode}}') == 0 ]]
