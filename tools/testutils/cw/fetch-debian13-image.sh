#!/usr/bin/env bash

# Fetches the official Debian 13 cloud image, used as the guest root filesystem,
# and writes it as `rootfs.qcow2`. The official image is a qcow2 with
# compressed clusters, which crosvm does not support, so it is converted to an
# uncompressed qcow2.
#
# Usage: fetch-debian13-image.sh VERSION OUTPUT_DIR
#
#   VERSION     Debian cloud image version, e.g. 20261209-2687. See
#               https://cloud.debian.org/images/cloud/trixie/
#   OUTPUT_DIR  Directory where `rootfs.qcow2` is written.

set -e -x

readonly VERSION="$1"
readonly OUTPUT_DIR="$2"

if [[ -z "${VERSION}" || -z "${OUTPUT_DIR}" ]]; then
  echo "Usage: $0 VERSION OUTPUT_DIR" >&2
  exit 1
fi

readonly IMAGE="debian-13-nocloud-amd64-${VERSION}.qcow2"
readonly URL="https://cloud.debian.org/images/cloud/trixie/${VERSION}/${IMAGE}"

readonly TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p "${OUTPUT_DIR}"

curl -fsSL -o "${TMP_DIR}/${IMAGE}" "${URL}"
qemu-img convert -O qcow2 "${TMP_DIR}/${IMAGE}" "${OUTPUT_DIR}/rootfs.qcow2"
