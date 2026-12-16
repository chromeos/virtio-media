#!/usr/bin/env bash

# Check that /dev/kvm is a character device and can be opened read/write.

set -e -x

test -c /dev/kvm
exec 3<>/dev/kvm
