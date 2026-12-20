#!/usr/bin/env bash
# Attempt every step even if Tilt or an earlier deletion fails. A Task
# defer would discard a failed cleanup's exit status.
set -eu

if [[ $# != 3 && ! ( $# == 4 && ${4:-} == --tilt ) ]]; then
  echo "usage: $0 CLUSTER REGISTRY KUBECONFIG [--tilt]" >&2
  exit 2
fi
cluster=${1:?missing cluster}
registry=${2:?missing registry}
export KUBECONFIG=${3:?missing kubeconfig path}
status=0

if [[ ${4:-} == --tilt ]]; then
  tilt down || status=1
fi

# The registry must detach before k3d can remove the cluster network.
# Listing distinguishes a missing registry from a failed lookup.
if registries=$(k3d registry list --no-headers); then
  while read -r name _; do
    if [[ $name == "k3d-$registry" ]]; then
      k3d registry delete "$name" || status=1
    fi
  done <<< "$registries"
else
  status=1
fi
# k3d treats deletion of an absent cluster as a success.
k3d cluster delete -- "$cluster" || status=1

# Clean up a leftover k3d network, including one from a previous run.
# Match the exact name and k3d's own label, then use the immutable ID.
# Docker refuses to remove a network with active endpoints.
if networks=$(docker network ls --filter label=app=k3d --no-trunc --format '{{.Name}} {{.ID}}'); then
  while read -r name id; do
    if [[ $name == "k3d-$cluster" ]]; then
      docker network rm "$id" || status=1
    fi
  done <<< "$networks"
else
  status=1
fi

rm -f -- "$KUBECONFIG" || status=1
if [[ $status == 0 ]]; then
  echo "[cluster] torn down"
fi
exit "$status"
