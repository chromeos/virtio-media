// Copyright 2024 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

std::compile_error!("Big-endian hosts are not supported yet");

/// Trait for types that can be sent as part of the virtio-media protocol.
///
/// # Safety
///
/// Implementors must uphold the safety invariants of [`zerocopy::FromBytes`],
/// [`zerocopy::IntoBytes`], and [`zerocopy::Immutable`] for both `Self` and its little-endian
/// [`LeWrapper<Self>`] representation:
/// - Any bit pattern of `size_of::<Self>()` bytes must be a valid initialized value of `Self`.
/// - Values of `Self` (and `LeWrapper<Self>`) must contain no uninitialized padding bytes.
/// - `Self` must contain no interior mutability (`UnsafeCell`).
pub unsafe trait VmediaType: Sized {
    fn to_le(self) -> LeWrapper<Self>;

    fn from_le(le: LeWrapper<Self>) -> Self {
        // Assume endianness conversion is symmetrical, which is should be.
        self.0.to_le().0
    }
}
