use std::fs;
use std::path::{Path, PathBuf};

use crate::{validate_within_root, PortableLayout};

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

pub trait GeckoEngine {
    fn platform(&self) -> TargetPlatform;
    fn probe(&self, layout: &PortableLayout) -> EngineStatus;
}

#[derive(Debug, Clone, Copy)]
pub struct BastionGeckoEngine {
    pub platform: TargetPlatform,
}

impl BastionGeckoEngine {
    pub fn for_platform(platform: TargetPlatform) -> Self {
        Self { platform }
    }
}

/// Ищет бинарник или рантайм Gecko только в каталоге `engine/` внутри portable-корня.
pub fn find_gecko_engine(layout: &PortableLayout) -> Result<Option<PathBuf>, String> {
    let candidates = [
        "engine/gecko-runner",
        "engine/gecko",
        "engine/libxul.so",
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

impl GeckoEngine for BastionGeckoEngine {
    fn platform(&self) -> TargetPlatform {
        self.platform
    }

    fn probe(&self, layout: &PortableLayout) -> EngineStatus {
        match self.platform {
            TargetPlatform::LinuxDesktop => match find_gecko_engine(layout) {
                Ok(Some(bin)) => EngineStatus {
                    engine_name: "gecko-linux",
                    availability: EngineAvailability::Ready,
                    capabilities: EngineCapabilities {
                        platform: self.platform,
                        rendering_supported: true,
                        requires_engine_dir: true,
                    },
                    engine_path: Some(bin),
                    summary: String::from("Gecko engine components found in engine/"),
                },
                Ok(None) => EngineStatus {
                    engine_name: "gecko-linux",
                    availability: EngineAvailability::MissingEngine,
                    capabilities: EngineCapabilities {
                        platform: self.platform,
                        rendering_supported: false,
                        requires_engine_dir: true,
                    },
                    engine_path: None,
                    summary: String::from("No Gecko files in engine/; GUI window can still open"),
                },
                Err(err) => EngineStatus {
                    engine_name: "gecko-linux",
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
                engine_name: "geckoview-android",
                availability: EngineAvailability::Unsupported,
                capabilities: EngineCapabilities {
                    platform: self.platform,
                    rendering_supported: false,
                    requires_engine_dir: false,
                },
                engine_path: None,
                summary: String::from("Android uses GeckoView in a separate Android project"),
            },
        }
    }
}
