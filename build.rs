use std::{env, fs, path::PathBuf};

const REQUIREMENT: &str = "fileDRust requires libssh2 >= 1.11.1 exporting libssh2_sftp_posix_rename_ex. Use bundled libssh2-sys 0.3.1: unset LIBSSH2_SYS_USE_PKG_CONFIG and disable external vcpkg discovery with VCPKGRS_DISABLE=1.";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=DEP_SSH2_INCLUDE");
    let includes = env::var_os("DEP_SSH2_INCLUDE").unwrap_or_else(|| panic!("{REQUIREMENT} Missing libssh2 include metadata."));
    let directory: PathBuf = env::split_paths(&includes)
        .find(|path| path.join("libssh2.h").is_file())
        .unwrap_or_else(|| panic!("{REQUIREMENT} Cannot locate libssh2.h."));
    let header_path = directory.join("libssh2.h");
    let sftp_path = directory.join("libssh2_sftp.h");
    println!("cargo:rerun-if-changed={}", header_path.display());
    println!("cargo:rerun-if-changed={}", sftp_path.display());
    let header = fs::read_to_string(header_path).unwrap_or_else(|err| panic!("{REQUIREMENT} {err}"));
    let version = header.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next() != Some("#define") || words.next() != Some("LIBSSH2_VERSION_NUM") {
            return None;
        }
        u32::from_str_radix(words.next()?.trim_start_matches("0x"), 16).ok()
    }).unwrap_or_else(|| panic!("{REQUIREMENT} Cannot read LIBSSH2_VERSION_NUM."));
    let sftp = fs::read_to_string(sftp_path).unwrap_or_else(|err| panic!("{REQUIREMENT} {err}"));
    assert!(version >= 0x010b01 && sftp.contains("libssh2_sftp_posix_rename_ex("), "{REQUIREMENT}");
    // ssh::posix_rename directly references the symbol, so final linking also checks the library.
}
