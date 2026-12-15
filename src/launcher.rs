use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use crate::PortableLayout;

pub const EXPECTED_FIREFOX_RELEASE_PREFIX: &str = "Mozilla Firefox 153.";
pub const DESKTOP_PROFILE_NAME: &str = "desktop-default";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchConfig {
    pub runtime_exe: PathBuf,
    pub profile_dir: PathBuf,
    pub expected_version_prefix: String,
    pub expected_archive_sha256: Option<String>,
    pub extra_args: Vec<String>,
}

pub fn resolve_runtime_binary(layout: &PortableLayout) -> Result<PathBuf, String> {
    let runtime_dir = layout.managed_dir("runtime")?;
    let canon_runtime = fs::canonicalize(runtime_dir)
        .map_err(|e| format!("failed to canonicalize runtime directory: {e}"))?;

    if !canon_runtime.starts_with(&layout.root) {
        return Err(format!(
            "runtime directory '{}' escapes portable root '{}'",
            canon_runtime.display(),
            layout.root.display()
        ));
    }

    let meta = fs::symlink_metadata(&canon_runtime)
        .map_err(|e| format!("runtime directory not accessible: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "runtime path '{}' must be a real directory inside portable root",
            canon_runtime.display()
        ));
    }

    let candidates = [
        canon_runtime.join("firefox").join("firefox"),
        canon_runtime.join("firefox"),
    ];

    let mut found = Vec::new();
    for cand in candidates {
        let checked = crate::validate_within_root(&layout.root, &cand)?;
        if let Ok(m) = fs::symlink_metadata(&checked) {
            if m.file_type().is_symlink() {
                return Err(format!(
                    "runtime binary '{}' must not be a symlink",
                    checked.display()
                ));
            }
            if m.is_file() {
                found.push(checked);
            }
        }
    }

    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(format!(
            "Firefox runtime binary not found in '{}'; place official Firefox runtime under runtime/firefox/firefox or runtime/firefox (system Firefox is never used)",
            canon_runtime.display()
        )),
        _ => Err(format!(
            "ambiguous Firefox runtime binaries found inside '{}'",
            canon_runtime.display()
        )),
    }
}

pub fn prepare_desktop_profile(layout: &PortableLayout) -> Result<PathBuf, String> {
    let profiles_dir = layout.managed_dir("profiles")?;
    crate::create_dir_safely(&layout.root, profiles_dir)?;

    let profile_path = profiles_dir.join(DESKTOP_PROFILE_NAME);
    let validated = crate::validate_within_root(&layout.root, &profile_path)?;
    crate::create_dir_safely(&layout.root, &validated)?;
    Ok(validated)
}

pub fn verify_runtime_version(runtime_exe: &Path, expected_prefix: &str) -> Result<String, String> {
    let output = Command::new(runtime_exe)
        .arg("--version")
        .output()
        .map_err(|e| {
            format!(
                "failed executing runtime '{}' for version check: {e}",
                runtime_exe.display()
            )
        })?;

    if !output.status.success() {
        return Err(format!(
            "runtime version check failed with status {}",
            output.status
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stdout.starts_with(expected_prefix) {
        return Err(format!(
            "runtime version mismatch: got '{stdout}', expected prefix '{expected_prefix}'"
        ));
    }
    Ok(stdout)
}

pub fn verify_file_sha256(file_path: &Path, expected_hex: &str) -> Result<(), String> {
    let normalized_expected = expected_hex.trim().to_ascii_lowercase();
    if normalized_expected.len() != 64
        || !normalized_expected.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(String::from(
            "expected SHA-256 must be a 64-character hex string",
        ));
    }

    let mut file = File::open(file_path).map_err(|e| {
        format!(
            "failed opening file '{}' for SHA-256 check: {e}",
            file_path.display()
        )
    })?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|e| {
        format!(
            "failed reading file '{}' for SHA-256 check: {e}",
            file_path.display()
        )
    })?;

    let digest_hex = sha256_hex(&buf);
    if digest_hex != normalized_expected {
        return Err(format!(
            "SHA-256 mismatch for '{}': got {digest_hex}, expected {normalized_expected}",
            file_path.display()
        ));
    }
    Ok(())
}

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word_bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h0] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h0
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h0 = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(h0);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn build_launch_config(
    layout: &PortableLayout,
    archive_sha256: Option<String>,
    skip_version_check: bool,
    extra_args: Vec<String>,
) -> Result<LaunchConfig, String> {
    let runtime_exe = resolve_runtime_binary(layout)?;
    let profile_dir = prepare_desktop_profile(layout)?;

    if !skip_version_check {
        let _ = verify_runtime_version(&runtime_exe, EXPECTED_FIREFOX_RELEASE_PREFIX)?;
    }

    Ok(LaunchConfig {
        runtime_exe,
        profile_dir,
        expected_version_prefix: String::from(EXPECTED_FIREFOX_RELEASE_PREFIX),
        expected_archive_sha256: archive_sha256,
        extra_args,
    })
}

pub fn launch_desktop_browser(
    layout: &PortableLayout,
    cfg: &LaunchConfig,
) -> Result<ExitStatus, String> {
    let validated_runtime = crate::validate_within_root(&layout.root, &cfg.runtime_exe)?;
    let validated_profile = crate::validate_within_root(&layout.root, &cfg.profile_dir)?;

    let mut cmd = Command::new(&validated_runtime);
    cmd.arg("--profile")
        .arg(&validated_profile)
        .arg("--no-remote");

    if !cfg.extra_args.is_empty() {
        cmd.args(&cfg.extra_args);
    }

    crate::apply_isolated_env(&mut cmd, layout)?;

    cmd.status().map_err(|e| {
        format!(
            "failed launching Firefox runtime '{}' with profile '{}': {e}",
            validated_runtime.display(),
            validated_profile.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_test_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("bastion_p2_{label}_{}_{}", process::id(), nanos));
        fs::create_dir_all(&dir).unwrap();
        fs::canonicalize(&dir).unwrap()
    }

    #[test]
    fn rejects_missing_runtime_without_system_fallback() {
        let root = unique_test_root("missing_rt");
        let exe = root.join("bastion");
        fs::write(&exe, b"").unwrap();

        let layout = PortableLayout::discover_from_exe(&exe).unwrap();
        layout.ensure_initialized().unwrap();

        let err = resolve_runtime_binary(&layout).unwrap_err();
        assert!(err.contains("Firefox runtime binary not found"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_runtime_and_prepares_desktop_profile_inside_root() {
        let root = unique_test_root("valid_rt");
        let exe = root.join("bastion");
        fs::write(&exe, b"").unwrap();

        let layout = PortableLayout::discover_from_exe(&exe).unwrap();
        layout.ensure_initialized().unwrap();

        let rt_bin = root.join("runtime").join("firefox").join("firefox");
        fs::create_dir_all(rt_bin.parent().unwrap()).unwrap();
        fs::write(&rt_bin, b"#!/bin/sh\nexit 0\n").unwrap();

        let resolved_rt = resolve_runtime_binary(&layout).unwrap();
        let canon_rt_bin = fs::canonicalize(&rt_bin).unwrap();
        assert_eq!(resolved_rt, canon_rt_bin);

        let profile_dir = prepare_desktop_profile(&layout).unwrap();
        let canon_profile = fs::canonicalize(&profile_dir).unwrap();
        assert_eq!(
            canon_profile,
            root.join("profiles").join(DESKTOP_PROFILE_NAME)
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_symlinked_runtime_binary() {
        let root = unique_test_root("symlink_rt");
        let outside = unique_test_root("outside_rt");
        let exe = root.join("bastion");
        fs::write(&exe, b"").unwrap();

        let layout = PortableLayout::discover_from_exe(&exe).unwrap();
        layout.ensure_initialized().unwrap();

        let target = outside.join("fake_firefox");
        fs::write(&target, b"#!/bin/sh\nexit 0\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = root.join("runtime").join("firefox");
            symlink(&target, &link).unwrap();
            assert!(resolve_runtime_binary(&layout).is_err());
        }

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn sha256_digest_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
