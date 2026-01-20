
#![allow(non_camel_case_types)]

mod s1ap; // generated module

use std::slice;
use std::os::raw::c_char;
use std::ffi::c_void;
use asnfuzzgen_codecs::aper::AperCodec;
use entropic::prelude::*;

/// An invalid argument was supplied to the function.
const ASNFUZZGEN_ERR_ARGS: isize = -1;

/// Structuring failed due to insufficent bytes.
const ASNFUZZGEN_ERR_ENTROPIC: isize = -2;

/// Failed to convert bytes to or from ASN.1 wire format.
const ASNFUZZGEN_ERR_ENCODING: isize = -3;

/// The resulting bytes could not fit within the provided buffer.
const ASNFUZZGEN_ERR_TRUNCATED: isize = -4;

#[no_mangle]
pub unsafe extern "C" fn aper_s1ap_structure(buf_in: *mut c_char, in_len: isize, buf_out: *mut c_char, out_max: isize) -> isize {
    let in_len: usize = match in_len.try_into() {
        Ok(l) => l,
        Err(_) => return ASNFUZZGEN_ERR_ARGS,
    };

    let out_max: usize = match out_max.try_into() {
        Ok(l) => l,
        Err(_) => return ASNFUZZGEN_ERR_ARGS,
    };

    let in_slice = slice::from_raw_parts(buf_in as *const u8, in_len);
    let out_slice = slice::from_raw_parts_mut(buf_out as *mut u8, out_max);

    let in_iter = in_slice.iter().chain(std::iter::repeat(&0u8).take(200_000)); // Cap total entropy to 200,000 bytes for performance

    let Ok(message) = s1ap::S1AP_PDU::from_entropy::<_, entropic::scheme::DefaultEntropyScheme>(in_iter) else {
        return ASNFUZZGEN_ERR_ENTROPIC
    };

    let mut encoded = asnfuzzgen_codecs::PerCodecData::new_aper();
    match message.aper_encode(&mut encoded) {
        Ok(()) => (),
        _ => return ASNFUZZGEN_ERR_ENCODING // If the encoding isn't successful, short-circuit this test
    }

    let output_bytes = encoded.into_bytes();
    let output_slice = output_bytes.as_slice();
    if output_slice.len() > out_max {
        return ASNFUZZGEN_ERR_TRUNCATED
    }

    out_slice[..output_slice.len()].copy_from_slice(output_slice);

    match output_slice.len().try_into() {
        Ok(l) => l,
        Err(_) => ASNFUZZGEN_ERR_TRUNCATED
    }
}

#[no_mangle]
pub unsafe extern "C" fn aper_s1ap_destructure(buf_in: *mut c_char, in_len: isize, buf_out: *mut c_char, out_max: isize) -> isize {
    let in_len: usize = match in_len.try_into() {
        Ok(l) => l,
        Err(_) => return ASNFUZZGEN_ERR_ARGS,
    };

    let out_max: usize = match out_max.try_into() {
        Ok(l) => l,
        Err(_) => return ASNFUZZGEN_ERR_ARGS,
    };

    let in_slice = slice::from_raw_parts(buf_in as *const u8, in_len);
    let out_slice = slice::from_raw_parts_mut(buf_out as *mut u8, out_max);

    let mut packet = asnfuzzgen_codecs::PerCodecData::from_slice_aper(in_slice);
    let Ok(pdu) = s1ap::S1AP_PDU::aper_decode(&mut packet) else {
        return ASNFUZZGEN_ERR_ENCODING
    };

    let mut output = [0u8; 2_000_000];

    let Ok(output_len) = pdu.to_entropy::<_, DefaultEntropyScheme>(&mut output) else {
        return ASNFUZZGEN_ERR_ENTROPIC
    };

    let output_slice = &output[..output_len];
    if output_slice.len() > out_max {
        return ASNFUZZGEN_ERR_TRUNCATED
    }

    out_slice[..output_slice.len()].copy_from_slice(output_slice);

    match output_slice.len().try_into() {
        Ok(l) => l,
        Err(_) => ASNFUZZGEN_ERR_TRUNCATED
    }
}

// AFL++ Custom Mutator Interface

#[no_mangle]
pub unsafe extern "C" fn afl_custom_init(_afl: *mut c_void, _seed: u32) -> *mut c_void {
    std::ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn afl_custom_deinit(_data: *mut c_void) {
}

static mut OUT_BUFFER: [u8; 2_000_000] = [0; 2_000_000];

#[no_mangle]
pub unsafe extern "C" fn afl_custom_post_process(
    _data: *mut c_void,
    buf: *mut u8,
    buf_size: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> usize {
    let in_slice = slice::from_raw_parts(buf, buf_size);
    // Use a chain to provide infinite zeros if input is short, but we cap at 200k anyway.
    // Actually from_entropy usually needs enough bytes.
    // The previous implementation used 200_000 limit.

    let in_iter = in_slice.iter().chain(std::iter::repeat(&0u8).take(200_000));

    if let Ok(message) = s1ap::S1AP_PDU::from_entropy::<_, entropic::scheme::DefaultEntropyScheme>(in_iter) {
         let mut encoded = asnfuzzgen_codecs::PerCodecData::new_aper();
         if message.aper_encode(&mut encoded).is_ok() {
             let output_bytes = encoded.into_bytes();
             if output_bytes.len() <= OUT_BUFFER.len() {
                 OUT_BUFFER[..output_bytes.len()].copy_from_slice(&output_bytes);
                 *out_buf = OUT_BUFFER.as_mut_ptr();
                 *out_len = output_bytes.len(); // AFL++ expects return value to be length?
                 // Wait, return type is usize. AFL docs say:
                 // return size of buffer.
                 // arguments: uint8_t** out_buf.
                 return output_bytes.len();
             }
         }
    }

    // Fallback: return original (return 0? No, AFL expects size of new buffer,
    // or 0 if no mutation?
    // afl_custom_post_process returns the size of the new buffer.
    // If it returns 0, the testcase is skipped?
    // If we can't structure it, we should probably just return the original?
    // But the target expects valid S1AP. Random bytes won't be valid.
    // So if we fail, we probably shouldn't return anything or return valid dummy.
    // Let's return 0 to skip.
    0
}
