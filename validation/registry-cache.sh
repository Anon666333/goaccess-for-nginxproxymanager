#!/usr/bin/env bash
set -euo pipefail

# GitHub-hosted runners share Docker Hub egress quotas. Keep the original image
# names and let the daemon fall back to Docker Hub when its cache misses.
config=$(mktemp)
trap 'rm -f "$config"' EXIT
mirror=https://mirror.gcr.io
daemon=/etc/docker/daemon.json
if sudo test -f "$daemon"; then
  sudo cat "$daemon" | jq --arg mirror "$mirror" '.["registry-mirrors"] |= ((. // []) + [$mirror] | unique)' > "$config"
else
  jq -n --arg mirror "$mirror" '{"registry-mirrors":[$mirror]}' > "$config"
fi
sudo install -D -m 0644 "$config" "$daemon"
sudo systemctl restart docker
docker info --format '{{json .RegistryConfig.Mirrors}}'
