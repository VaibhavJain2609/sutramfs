use std::ffi::CStr;

use sutram_capi::ffi::{sutram_abi_version, sutram_version};

fn header_version(name: &str) -> u32 {
    include_str!("../include/sutram.h")
        .lines()
        .find_map(|line| {
            let mut tokens = line.split_whitespace();
            if tokens.next() == Some("#define") && tokens.next() == Some(name) {
                tokens.next()
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("missing {name} in sutram.h"))
        .parse()
        .unwrap_or_else(|err| panic!("invalid numeric value for {name} in sutram.h: {err}"))
}

#[test]
fn abi_version_matches_header() {
    let abi_version: extern "C" fn() -> u32 = sutram_abi_version;
    assert_eq!(abi_version(), header_version("SUTRAM_ABI_VERSION"));
}

#[test]
fn package_version_matches_cargo() {
    for (name, cargo_version) in [
        ("SUTRAM_VERSION_MAJOR", env!("CARGO_PKG_VERSION_MAJOR")),
        ("SUTRAM_VERSION_MINOR", env!("CARGO_PKG_VERSION_MINOR")),
        ("SUTRAM_VERSION_PATCH", env!("CARGO_PKG_VERSION_PATCH")),
    ] {
        assert_eq!(
            header_version(name),
            cargo_version.parse::<u32>().unwrap(),
            "{name}"
        );
    }

    // SAFETY: sutram_version takes no arguments and needs no setup.
    let version = unsafe { sutram_version() };
    assert!(!version.is_null());
    // SAFETY: The non-NULL result is a borrowed, NUL-terminated static string.
    let version = unsafe { CStr::from_ptr(version) };
    assert_eq!(version.to_bytes(), env!("CARGO_PKG_VERSION").as_bytes());
}
