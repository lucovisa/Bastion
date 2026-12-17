use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::BastionConfig;
use crate::{create_dir_safely, validate_within_root, write_file_safely, PortableLayout};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPlatform {
    LinuxDesktop,
    Android,
}

impl TargetPlatform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LinuxDesktop => "linux-desktop",
            Self::Android => "android",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineAvailability {
    Ready,
    MissingEngine,
    Unsupported,
}

impl EngineAvailability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::MissingEngine => "missing-engine",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineCapabilities {
    pub platform: TargetPlatform,
    pub rendering_supported: bool,
    pub requires_engine_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineStatus {
    pub engine_name: &'static str,
    pub availability: EngineAvailability,
    pub capabilities: EngineCapabilities,
    pub engine_path: Option<PathBuf>,
    pub summary: String,
}

pub trait BrowserEngine {
    fn platform(&self) -> TargetPlatform;
    fn probe(&self, layout: &PortableLayout) -> EngineStatus;
}

#[derive(Debug, Clone, Copy)]
pub struct BastionChromiumEngine {
    pub platform: TargetPlatform,
}

impl BastionChromiumEngine {
    pub fn for_platform(platform: TargetPlatform) -> Self {
        Self { platform }
    }
}

// Ищем бинарник движка Chromium / CEF только внутри папки engine/ рядом с bastion.
pub fn find_chromium_engine(layout: &PortableLayout) -> Result<Option<PathBuf>, String> {
    let candidates = [
        "engine/cef-runner",
        "engine/chrome",
        "engine/chromium",
        "engine/bastion-cef",
    ];

    let mut found = Vec::new();
    for rel in candidates {
        let checked = validate_within_root(&layout.root, Path::new(rel))?;
        if let Ok(meta) = fs::symlink_metadata(&checked) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "engine entry '{}' must not be a symlink",
                    checked.display()
                ));
            }
            if meta.is_file() {
                found.push(checked);
            }
        }
    }

    match found.len() {
        0 => Ok(None),
        1 => Ok(found.pop()),
        _ => Err(String::from(
            "multiple engine binaries found inside engine/",
        )),
    }
}

impl BrowserEngine for BastionChromiumEngine {
    fn platform(&self) -> TargetPlatform {
        self.platform
    }

    fn probe(&self, layout: &PortableLayout) -> EngineStatus {
        match self.platform {
            TargetPlatform::LinuxDesktop => match find_chromium_engine(layout) {
                Ok(Some(bin)) => EngineStatus {
                    engine_name: "chromium-cef",
                    availability: EngineAvailability::Ready,
                    capabilities: EngineCapabilities {
                        platform: self.platform,
                        rendering_supported: true,
                        requires_engine_dir: true,
                    },
                    engine_path: Some(bin),
                    summary: String::from("Chromium/CEF engine ready in engine/"),
                },
                Ok(None) => EngineStatus {
                    engine_name: "chromium-cef",
                    availability: EngineAvailability::MissingEngine,
                    capabilities: EngineCapabilities {
                        platform: self.platform,
                        rendering_supported: false,
                        requires_engine_dir: true,
                    },
                    engine_path: None,
                    summary: String::from(
                        "Chromium/CEF binary not found in engine/; download or place it in engine/",
                    ),
                },
                Err(err) => EngineStatus {
                    engine_name: "chromium-cef",
                    availability: EngineAvailability::Unsupported,
                    capabilities: EngineCapabilities {
                        platform: self.platform,
                        rendering_supported: false,
                        requires_engine_dir: true,
                    },
                    engine_path: None,
                    summary: err,
                },
            },
            TargetPlatform::Android => EngineStatus {
                engine_name: "android-webview-chromium",
                availability: EngineAvailability::Unsupported,
                capabilities: EngineCapabilities {
                    platform: self.platform,
                    rendering_supported: false,
                    requires_engine_dir: false,
                },
                engine_path: None,
                summary: String::from(
                    "Android uses system Android WebView (Chromium) in a separate Android module",
                ),
            },
        }
    }
}

// Качаем бинарник CEF/Chromium по HTTPS/HTTP URL, проверяем SHA-256 (если задан) и кладём в engine/cef-runner.
pub fn download_or_update_engine(
    layout: &PortableLayout,
    cfg: &BastionConfig,
    override_url: Option<&str>,
) -> Result<PathBuf, String> {
    let url = override_url.unwrap_or(cfg.engine.update_url.trim()).trim();
    if url.is_empty() {
        return Err(String::from(
            "engine update URL is empty; set engine.update_url or pass a URL",
        ));
    }
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(format!("unsupported engine update URL '{url}'"));
    }

    let temp_dir = layout.managed_dir("temp")?;
    create_dir_safely(&layout.root, temp_dir)?;
    let downloaded_tmp =
        validate_within_root(&layout.root, &temp_dir.join("cef-runner.download"))?;

    let out = Command::new("curl")
        .args(["-fsSL", "--proto", "=http,https", "--max-time", "180", "-o"])
        .arg(&downloaded_tmp)
        .arg(url)
        .output()
        .map_err(|e| format!("failed running curl to download engine: {e}"))?;

    if !out.status.success() {
        let _ = fs::remove_file(&downloaded_tmp);
        return Err(format!(
            "engine download failed with status {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let bytes = fs::read(&downloaded_tmp)
        .map_err(|e| format!("failed reading downloaded engine binary: {e}"))?;
    let _ = fs::remove_file(&downloaded_tmp);

    if bytes.is_empty() {
        return Err(String::from("downloaded engine binary is empty"));
    }

    let expected_sha = cfg.engine.expected_sha256.trim().to_ascii_lowercase();
    if !expected_sha.is_empty() {
        let actual_sha = crate::sync::sha256_bytes(&bytes);
        if actual_sha != expected_sha {
            return Err(format!(
                "engine SHA-256 mismatch: got {actual_sha}, expected {expected_sha}"
            ));
        }
    }

    let engine_dir = validate_within_root(&layout.root, Path::new("engine"))?;
    create_dir_safely(&layout.root, &engine_dir)?;
    let target_bin = validate_within_root(&layout.root, &engine_dir.join("cef-runner"))?;
    write_file_safely(&layout.root, &target_bin, &bytes, false)?;
    fs::set_permissions(&target_bin, Permissions::from_mode(0o755))
        .map_err(|e| format!("failed setting executable bit on engine binary: {e}"))?;

    Ok(target_bin)
}

pub fn run_auto_update_if_enabled(
    layout: &PortableLayout,
    cfg: &BastionConfig,
) -> Result<Option<PathBuf>, String> {
    if !cfg.engine.auto_update || cfg.engine.update_url.trim().is_empty() {
        return Ok(None);
    }
    let updated = download_or_update_engine(layout, cfg, None)?;
    Ok(Some(updated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = env::temp_dir().join(format!("bastion_eng_{label}_{}_{}", process::id(), nanos));
        fs::create_dir_all(&p).unwrap();
        fs::canonicalize(&p).unwrap()
    }

    #[test]
    fn probes_missing_and_present_chromium_engine() {
        let root = temp_root("probe");
        let exe = root.join("bastion");
        fs::write(&exe, b"").unwrap();
        let layout = PortableLayout::discover_from_exe(&exe).unwrap();

        let eng = BastionChromiumEngine::for_platform(TargetPlatform::LinuxDesktop);
        assert_eq!(eng.platform(), TargetPlatform::LinuxDesktop);
        let st_missing = eng.probe(&layout);
        assert_eq!(st_missing.availability, EngineAvailability::MissingEngine);

        let engine_dir = root.join("engine");
        fs::create_dir_all(&engine_dir).unwrap();
        let runner = engine_dir.join("cef-runner");
        fs::write(&runner, b"#!/bin/sh\nexit 0\n").unwrap();

        let st_ready = eng.probe(&layout);
        assert_eq!(st_ready.availability, EngineAvailability::Ready);
        assert!(st_ready.capabilities.rendering_supported);
        assert_eq!(st_ready.engine_path, Some(runner));

        let _ = fs::remove_dir_all(&root);
    }
}
