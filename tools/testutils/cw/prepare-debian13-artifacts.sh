#!/usr/bin/env bash

# Prepares the artifacts needed to boot a Debian 13 guest with crosvm from the
# official Debian cloud image:
#
#   rootfs.qcow2  The disk image. The official image is a qcow2 with compressed
#                 clusters, which crosvm does not support, so it is converted
#                 to an uncompressed qcow2.
#   vmlinuz       The kernel, extracted from /boot in the root partition.
#   initrd.img    The initial ramdisk, extracted from /boot in the root
#                 partition.
#   kernel-version
#                 The guest kernel version (e.g. 6.12.121+deb13-amd64), as
#                 found in /boot. Used to build kernel modules for the guest.
#
# crosvm boots the kernel directly (there is no bootloader), hence the need to
# extract the kernel and initrd out of the disk image. This is done without
# mounting the image (no root privileges needed).
#
# Usage: prepare-debian13-artifacts.sh VERSION OUTPUT_DIR
#
#   VERSION     Debian cloud image version, e.g. 20261209-2687. See
#               https://cloud.debian.org/images/cloud/trixie/
#   OUTPUT_DIR  Directory where the artifacts are written.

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

# Convert to an uncompressed qcow2 for crosvm.
qemu-img convert -O qcow2 "${TMP_DIR}/${IMAGE}" "${OUTPUT_DIR}/rootfs.qcow2"

# Split the disk image into its partitions. The root partition (ext4) is the
# first one, extracted as 0.img.
7z x -y "${TMP_DIR}/${IMAGE}" 0.img -o"${TMP_DIR}"
readonly ROOT_PARTITION="${TMP_DIR}/0.img"

# Find the kernel and initrd file names in /boot. The /vmlinuz and /initrd.img
# symlinks cannot be used because debugfs dumps the symlink itself, not its
# target. `ls -p` prints one entry per line as /inode/mode/uid/gid/name/size/.
function list_boot() {
  debugfs -R 'ls -p /boot' "${ROOT_PARTITION}" 2>/dev/null | cut -d/ -f6
}
readonly KERNEL="$(list_boot | grep '^vmlinuz-')"
readonly INITRD="$(list_boot | grep '^initrd.img-')"

debugfs -R "dump /boot/${KERNEL} ${OUTPUT_DIR}/vmlinuz" "${ROOT_PARTITION}"
debugfs -R "dump /boot/${INITRD} ${OUTPUT_DIR}/initrd.img" "${ROOT_PARTITION}"
echo "${KERNEL#vmlinuz-}" > "${OUTPUT_DIR}/kernel-version"
