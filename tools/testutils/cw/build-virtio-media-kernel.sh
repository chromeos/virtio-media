#!/usr/bin/env bash

# Builds a Linux kernel for the guest with the virtio-media driver built-in.
#
# The kernel sources are downloaded from kernel.org and the driver from this
# repository is added to the tree as an in-tree driver (drivers/media/virtio),
# the same way it would be integrated upstream.
#
# Usage: build-virtio-media-kernel.sh VERSION DRIVER_DIR OUTPUT_DIR
#
#   VERSION     Kernel version to download from kernel.org, e.g. 6.18.68.
#   DRIVER_DIR  Directory with the virtio-media driver sources (`driver` in this
#               repository).
#   OUTPUT_DIR  Directory where `bzImage` (and the `config` used to build it)
#               are written.

set -e -x

readonly VERSION="$1"
readonly DRIVER_DIR="$2"
readonly OUTPUT_DIR="$3"

if [[ -z "${VERSION}" || -z "${DRIVER_DIR}" || -z "${OUTPUT_DIR}" ]]; then
  echo "Usage: $0 VERSION DRIVER_DIR OUTPUT_DIR" >&2
  exit 1
fi

readonly URL="https://cdn.kernel.org/pub/linux/kernel/v${VERSION%%.*}.x/linux-${VERSION}.tar.xz"

readonly TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p "${OUTPUT_DIR}"

curl -fsSL "${URL}" | tar -xJ -C "${TMP_DIR}"
readonly SRC_DIR="${TMP_DIR}/linux-${VERSION}"

# Add the driver sources to the tree.
mkdir "${SRC_DIR}/drivers/media/virtio"
cp "${DRIVER_DIR}"/*.c "${DRIVER_DIR}"/*.h "${SRC_DIR}/drivers/media/virtio/"
cat > "${SRC_DIR}/drivers/media/virtio/Makefile" <<'EOF'
# SPDX-License-Identifier: GPL-2.0
virtio-media-objs := scatterlist_builder.o virtio_media_ioctls.o virtio_media_driver.o
obj-$(CONFIG_MEDIA_VIRTIO) += virtio-media.o
EOF

# Register the driver in the media subsystem's Kconfig and Makefile.
cat >> "${SRC_DIR}/drivers/media/Kconfig" <<'EOF'

config MEDIA_VIRTIO
	tristate "Virtio-media Driver"
	depends on VIRTIO && VIDEO_DEV && 64BIT && (X86 || (ARM && CPU_LITTLE_ENDIAN))
	select VIDEOBUF2_CORE
	select VIDEOBUF2_MEMOPS
	help
	  Enables the virtio-media driver.

	  This driver is used to virtualize media devices such as cameras or
	  decoders from a host into a guest using the V4L2 protocol.
EOF
echo 'obj-$(CONFIG_MEDIA_VIRTIO) += virtio/' >> "${SRC_DIR}/drivers/media/Makefile"

# Configure the kernel, the fragment below enables the V4L2 core and the
# virtio-media driver.
cat > "${SRC_DIR}/kernel/configs/virtio_media.config" <<'EOF'
CONFIG_MEDIA_SUPPORT=y
CONFIG_MEDIA_CAMERA_SUPPORT=y
CONFIG_VIDEO_DEV=y
CONFIG_MEDIA_VIRTIO=y
EOF

# Generate .config, the kernel build configuration.
make -C "${SRC_DIR}" defconfig kvm_guest.config virtio_media.config
# Make sure the driver made it into the configuration, kbuild silently drops
# options with unmet dependencies.
grep -q '^CONFIG_MEDIA_VIRTIO=y$' "${SRC_DIR}/.config"

# Build the kernel.
make -C "${SRC_DIR}" -j"$(nproc)" bzImage

cp "${SRC_DIR}/arch/x86/boot/bzImage" "${OUTPUT_DIR}/bzImage"
cp "${SRC_DIR}/.config" "${OUTPUT_DIR}/config"
