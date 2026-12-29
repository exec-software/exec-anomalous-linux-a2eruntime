// Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
// SPDX-License-Identifier: MIT
//! Independent, offline cross-check. Never execute the supplied ELF or its NIL.
use anomalous_elf_adapter::{anel_v1, load_plan, parse};
use anomalous_native_runtime::{
    maximum_arena_bytes, maximum_edition_bytes, program_descriptor, program_startup_size, service,
};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

#[link(name = "crypto")]
unsafe extern "C" {
    fn SHA256(input: *const u8, len: usize, digest: *mut u8) -> *mut u8;
}

// Use the runtime SONAME so no LZ4 development package is required.
#[link(name = "liblz4.so.1", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn LZ4_decompress_safe(src: *const u8, dst: *mut u8, len: i32, capacity: i32) -> i32;
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    // SAFETY: the source is readable for len bytes and the digest has its own 32 bytes.
    let result = unsafe { SHA256(bytes.as_ptr(), bytes.len(), out.as_mut_ptr()) };
    assert_eq!(result, out.as_mut_ptr(), "SHA256 failed");
    out
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let read = || -> std::io::Result<Vec<u8>> {
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(std::io::Error::other("expected a regular file"));
        }
        let mut data = Vec::new();
        File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
        if data.len() as u64 > limit {
            return Err(std::io::Error::other("input exceeds profile limit"));
        }
        Ok(data)
    };
    read().map_err(|e| format!("{}: {e}", path.display()))
}

fn check_edition(dir: &Path, role: &str, record: &[u8]) -> Result<(), String> {
    let packed_size = u64::from_le_bytes(record[0..8].try_into().unwrap());
    let size = u64::from_le_bytes(record[8..16].try_into().unwrap());
    if !(1..=maximum_edition_bytes).contains(&packed_size)
        || !(1..=maximum_arena_bytes - packed_size).contains(&size)
    {
        return Err(format!("{role}: edition does not fit the launch profile"));
    }
    let packed = read_bounded(&dir.join(format!("{role}.nil.lz4")), packed_size)?;
    if packed.len() as u64 != packed_size || digest(&packed) != record[16..48] {
        return Err(format!("{role}: packed length or digest mismatch"));
    }
    let mut raw = vec![0; size as usize];
    // SAFETY: both buffers are live and disjoint, lengths are checked above
    // against the 16/64 MiB profile, and the decoder respects both bounds.
    let written = unsafe {
        LZ4_decompress_safe(
            packed.as_ptr(),
            raw.as_mut_ptr(),
            packed_size as i32,
            size as i32,
        )
    };
    if written != size as i32 || digest(&raw) != record[48..80] {
        return Err(format!("{role}: decoded length or digest mismatch"));
    }

    let wire = read_bounded(
        &dir.join(format!("{role}.anpg")),
        program_startup_size as u64,
    )?;
    let desc = program_descriptor::decode(&wire)
        .map_err(|e| format!("{role}: ANPG decode failed: {e:?}"))?;
    let expected = program_descriptor::try_new(
        0x804000,
        64 << 20,
        0x41,
        packed_size,
        0,
        service::file_read,
        role.as_bytes(),
    )
    .map_err(|e| format!("{role}: invalid reference launch: {e:?}"))?;
    if desc != expected || expected.encode().as_slice() != wire {
        return Err(format!(
            "{role}: ANPG launch disagrees with expected read-only grant"
        ));
    }
    // Mutations stay in memory. Exercise reserved bytes, page alignment,
    // unknown services and truncation against the original reference decoder.
    for (offset, bit) in [(56, 1), (8, 1), (48, 128)] {
        let mut bad = wire.clone();
        bad[offset] ^= bit;
        assert!(
            program_descriptor::decode(&bad).is_err(),
            "ANPG accepted mutation at {offset}"
        );
    }
    assert!(program_descriptor::decode(&wire[..wire.len() - 1]).is_err());
    println!(
        "{role}: ANPG v1 verified, {packed_size} packed bytes, {size} decoded bytes, both SHA-256 digests match"
    );
    Ok(())
}

fn main() -> Result<(), String> {
    let arg = std::env::args_os()
        .nth(1)
        .ok_or("expected a bundle directory")?;
    let bundle = Path::new(&arg);
    let image = read_bounded(&bundle.join("antimatter-next.an"), anel_v1.image_limit)?;
    let plan = parse(&image).map_err(|e| format!("Anomalous ELF admission failed: {e:?}"))?;
    if plan.entry() != 0x400000
        || plan.rx().file_offset() != 4096
        || plan.rw().virtual_address() != 0x800000
        || plan.rw().file_size() != 160
        || plan.rw().memory_size() != 8192
    {
        return Err("unexpected A2E deployment geometry".into());
    }
    let encoded = plan.encode();
    assert_eq!(load_plan::decode(&encoded), Ok(plan));
    let mut bad_plan = encoded;
    bad_plan[88] = 1;
    assert!(
        load_plan::decode(&bad_plan).is_err(),
        "ANEL accepted reserved byte"
    );
    // Changed entry, RX made writable, nonzero padding, truncated data.
    for (offset, bit) in [(24, 1), (68, 2), (176, 1)] {
        let mut bad = image.clone();
        bad[offset] ^= bit;
        assert!(parse(&bad).is_err(), "ELF accepted mutation at {offset}");
    }
    assert!(parse(&image[..image.len() - 1]).is_err());

    let dir = bundle.join("share/antimatter");
    let rw = &image[plan.rw().file_offset() as usize..];
    for (role, record) in ["server", "desktop"].into_iter().zip(rw.chunks_exact(80)) {
        check_edition(&dir, role, record)?;
    }
    println!("ANEL v1 plan round-trip and ELF, ANEL and ANPG rejection checks passed");
    Ok(())
}
