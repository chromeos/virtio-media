#!/usr/bin/env bash

set -e -x

readonly IMAGE="virtio-media-e2etest:latest"
readonly CONTAINER="tester"

podman rm -f "${CONTAINER}" || true
podman run --name "${CONTAINER}" -d \
  --device=/dev/kvm:/dev/kvm:rwm \
  "${IMAGE}"
trap 'podman rm -f -t 0 "${CONTAINER}"' EXIT

# Check that /dev/kvm is a character device and can be opened read/write.
podman exec "${CONTAINER}" bash -c 'test -c /dev/kvm && exec 3<>/dev/kvm'

# Check that the crosvm binary runs.
podman exec "${CONTAINER}" crosvm version
