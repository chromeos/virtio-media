#!/usr/bin/env bash

# Boot a Debian 13 guest with crosvm and power it off from the guest.

set -e -x

# Run as the guest's init process instead of systemd: power off the guest via
# sysrq (see https://www.kernel.org/doc/html/latest/admin-guide/sysrq.html),
# then stay alive (as PID 1) until the power off completes.
readonly INIT='init=/bin/sh -- -c "echo o > /proc/sysrq-trigger; sleep infinity"'

crosvm run --disable-sandbox \
  --block /images/debian13/rootfs.qcow2,ro=true \
  --initrd /images/debian13/initrd.img \
  --serial type=stdout,console=true \
  -p "root=/dev/vda1 console=ttyS0 ${INIT}" \
  /images/debian13/vmlinuz
