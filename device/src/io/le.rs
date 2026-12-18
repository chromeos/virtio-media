// Copyright 2024 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Since the wire format of virtio-media uses little-endian, a host using the same ordering does
//! not need to perform any swapping - hence the definitions here are no-ops.

use v4l2r::bindings;

use crate::io::LeWrapper;
use crate::CloseCmd;
use crate::CmdHeader;
use crate::DequeueBufferEvent;
use crate::ErrorEvent;
use crate::IoctlCmd;
use crate::MmapCmd;
use crate::MmapResp;
use crate::MunmapCmd;
use crate::MunmapResp;
use crate::OpenCmd;
use crate::OpenResp;
use crate::RespHeader;
use crate::SessionEvent;
use crate::SgEntry;

/// Trait for types that can be sent as part of the virtio-media protocol.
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
    fn to_le(self) -> LeWrapper<Self> {
        LeWrapper(self)
    }
    fn from_le(le: LeWrapper<Self>) -> Self {
        le.0
    }
}

// SAFETY: All protocol and primitive types below are `FromBytes`, `IntoBytes`,
// and `Immutable` (no interior mutability, no padding, valid for any bit pattern).
unsafe impl VmediaType for () {}
unsafe impl VmediaType for u32 {}
unsafe impl VmediaType for i32 {}

unsafe impl VmediaType for CmdHeader {}
unsafe impl VmediaType for RespHeader {}
unsafe impl VmediaType for OpenCmd {}
unsafe impl VmediaType for OpenResp {}
unsafe impl VmediaType for CloseCmd {}
unsafe impl VmediaType for IoctlCmd {}
unsafe impl VmediaType for SgEntry {}
unsafe impl VmediaType for MmapCmd {}
unsafe impl VmediaType for MmapResp {}
unsafe impl VmediaType for MunmapCmd {}
unsafe impl VmediaType for MunmapResp {}
unsafe impl VmediaType for DequeueBufferEvent {}
unsafe impl VmediaType for SessionEvent {}
unsafe impl VmediaType for ErrorEvent {}

// SAFETY: All V4L2 C ABI types below are POD structs/unions with no interior
// mutability and are valid for all bit patterns.
unsafe impl VmediaType for bindings::v4l2_buffer {}
unsafe impl VmediaType for bindings::v4l2_standard {}
unsafe impl VmediaType for bindings::v4l2_input {}
unsafe impl VmediaType for bindings::v4l2_control {}
unsafe impl VmediaType for bindings::v4l2_std_id {}
unsafe impl VmediaType for bindings::v4l2_tuner {}
unsafe impl VmediaType for bindings::v4l2_audio {}
unsafe impl VmediaType for bindings::v4l2_plane {}
unsafe impl VmediaType for bindings::v4l2_format {}
unsafe impl VmediaType for bindings::v4l2_enc_idx {}
unsafe impl VmediaType for bindings::v4l2_output {}
unsafe impl VmediaType for bindings::v4l2_audioout {}
unsafe impl VmediaType for bindings::v4l2_modulator {}
unsafe impl VmediaType for bindings::v4l2_frequency {}
unsafe impl VmediaType for bindings::v4l2_frmsizeenum {}
unsafe impl VmediaType for bindings::v4l2_frmivalenum {}
unsafe impl VmediaType for bindings::v4l2_encoder_cmd {}
unsafe impl VmediaType for bindings::v4l2_decoder_cmd {}
unsafe impl VmediaType for bindings::v4l2_dv_timings {}
unsafe impl VmediaType for bindings::v4l2_event_subscription {}
unsafe impl VmediaType for bindings::v4l2_create_buffers {}
unsafe impl VmediaType for bindings::v4l2_selection {}
unsafe impl VmediaType for bindings::v4l2_enum_dv_timings {}
unsafe impl VmediaType for bindings::v4l2_dv_timings_cap {}
unsafe impl VmediaType for bindings::v4l2_frequency_band {}
unsafe impl VmediaType for bindings::v4l2_query_ext_ctrl {}
unsafe impl VmediaType for bindings::v4l2_queryctrl {}
unsafe impl VmediaType for bindings::v4l2_querymenu {}
unsafe impl VmediaType for bindings::v4l2_ext_control {}
unsafe impl VmediaType for bindings::v4l2_ext_controls {}
unsafe impl VmediaType for bindings::v4l2_fmtdesc {}
unsafe impl VmediaType for bindings::v4l2_requestbuffers {}
unsafe impl VmediaType for bindings::v4l2_streamparm {}
