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
hook_network="$name-webhooks"
hook_receiver="$name-receiver"
trap 'docker rm -f "$hook_receiver" >/dev/null 2>&1 || true; docker logs "$name" 2>&1 | tail -45 || true; docker rm -f "$name" >/dev/null 2>&1 || true; docker network rm "$hook_network" >/dev/null 2>&1 || true; docker volume rm "$volume" >/dev/null 2>&1 || true' EXIT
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
# A host-port-free receiver on a real external Docker network validates service DNS.
docker network create --internal "$hook_network" >/dev/null
docker network connect "$hook_network" "$name"
docker run -d --network "$hook_network" --network-alias n8n --name "$hook_receiver" node:22-alpine node -e '
const http = require("node:http"), crypto = require("node:crypto");
http.createServer((req,res) => {
  const chunks = [];
  req.on("data", chunk => chunks.push(chunk));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    const signature = "sha256=" + crypto.createHmac("sha256","fixture-signing").update(body).digest("hex");
    const event = JSON.parse(body);
    const accepted = req.url === "/webhook/goaccess-security" && req.method === "POST"
      && req.headers.authorization === "Bearer docker-fixture" && req.headers["x-goaccess-signature"] === signature
      && req.headers["x-goaccess-event-id"] === event.event_id && event.type === "test";
    res.writeHead(accepted ? 204 : 400).end();
  });
}).listen(5678,"0.0.0.0");
' >/dev/null
webhook_id=$(curl "${auth[@]}" -H 'X-Investigation-Action: 1' -H 'Content-Type: application/json' \
  --data '{"Name":"Docker n8n fixture","URL":"http://n8n:5678/webhook/goaccess-security","ApprovedHost":"n8n","AllowHTTP":true,"Enabled":true,"Events":["security"],"Severity":3,"Attempts":2,"BackoffSeconds":2,"Headers":{"Authorization":"Bearer docker-fixture"},"Signing":"fixture-signing"}' \
  "$base/api/v1/webhooks/destinations" | node -pe 'JSON.parse(require("fs").readFileSync(0,"utf8")).id')
waitfor "/api/v1/webhooks/health" 'Docker n8n fixture'
for attempt in {1..15}; do
  if docker exec "$hook_receiver" node -e 'const s=require("net").connect(5678,"127.0.0.1");s.on("connect",()=>s.destroy());s.on("error",()=>process.exit(1));'; then break; fi
  sleep 1
done
curl "${auth[@]}" -X POST -H 'X-Investigation-Action: 1' "$base/api/v1/webhooks/test?id=$webhook_id" >/dev/null
waitfor "/api/v1/webhooks/deliveries?destination=$webhook_id" '"State":"delivered"'
curl "${auth[@]}" -X DELETE -H 'X-Investigation-Action: 1' "$base/api/v1/webhooks/destinations?id=$webhook_id" >/dev/null


E2E_URL="$base" E2E_LOGS="$work" E2E_WITH_REPORT=1 node validation/browser.mjs
docker restart -t 15 "$name" >/dev/null
waitfor /api/v1/health '"Indexed":0'
node validation/fixtures.mjs "$work" 1 tail
waitfor /api/v1/health '"Indexed":1'
node validation/benchmark.mjs "$base" "$name" "$work" | tee validation-results/benchmark.json
node validation/analytics-volume.mjs "$base" "$work" | tee validation-results/analytics-volume.json
docker stop -t 15 "$name" >/dev/null
[[ $(docker inspect "$name" --format '{{.State.ExitCode}}') == 0 ]]
