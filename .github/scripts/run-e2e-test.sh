#!/usr/bin/env bash

# Runs every e2etests/*_test.sh script, each one in a fresh container created
# from the e2e test image with KVM access, and reports the results.
# Must be run from the root of the repository.

set -e

readonly IMAGE="virtio-media-e2etest:latest"
readonly CONTAINER="tester"

trap 'podman rm -f -t 0 "${CONTAINER}" >/dev/null 2>&1 || true' EXIT

passed=()
failed=()
for test in e2etests/*_test.sh; do
  name="$(basename "${test}")"
  echo "::group::${name}"
  podman rm -f -t 0 "${CONTAINER}" >/dev/null 2>&1 || true
  podman run --name "${CONTAINER}" -d \
    --device=/dev/kvm:/dev/kvm:rwm \
    -v ./e2etests:/e2etests:ro \
    "${IMAGE}" >/dev/null
  if podman exec "${CONTAINER}" bash "/e2etests/${name}"; then
    passed+=("${name}")
  else
    failed+=("${name}")
  fi
  echo "::endgroup::"
done

echo ""
echo "RESULTS"
for t in "${passed[@]}"; do echo "PASS: ${t}"; done
for t in "${failed[@]}"; do echo "FAIL: ${t}"; done
echo "${#passed[@]} passed, ${#failed[@]} failed"

[[ ${#failed[@]} -eq 0 ]]
