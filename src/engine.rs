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
    /// No supported embedded Gecko runtime is linked or present in this build.
    Unavailable,
}

impl EngineAvailability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineCapabilities {
    pub platform: TargetPlatform,
    pub rendering_supported: bool,
    pub requires_external_runtime: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineStatus {
    pub engine_name: &'static str,
    pub availability: EngineAvailability,
    pub capabilities: EngineCapabilities,
    pub summary: &'static str,
}

/// Abstraction boundary for Bastion's future embedded Gecko engine.
/// Does not invoke system Firefox, does not fabricate a runtime, and does not claim
/// browser rendering until a real supported Gecko runtime is integrated.
pub trait GeckoEngine {
    fn platform(&self) -> TargetPlatform;
    fn status(&self) -> EngineStatus;
}

#[derive(Debug, Clone, Copy)]
pub struct UnintegratedGeckoEngine {
    pub platform: TargetPlatform,
}

impl UnintegratedGeckoEngine {
    pub fn for_platform(platform: TargetPlatform) -> Self {
        Self { platform }
    }
}

impl GeckoEngine for UnintegratedGeckoEngine {
    fn platform(&self) -> TargetPlatform {
        self.platform
    }

    fn status(&self) -> EngineStatus {
        let (rendering_supported, requires_external_runtime, summary) = match self.platform {
            TargetPlatform::LinuxDesktop => (
                false,
                true,
                "Embedded Gecko runtime for Linux desktop is not yet integrated; browser rendering is unavailable",
            ),
            TargetPlatform::Android => (
                false,
                true,
                "Embedded Gecko runtime for Android is not yet integrated; browser rendering is unavailable",
            ),
        };

        EngineStatus {
            engine_name: "gecko-boundary",
            availability: EngineAvailability::Unavailable,
            capabilities: EngineCapabilities {
                platform: self.platform,
                rendering_supported,
                requires_external_runtime,
            },
            summary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_honest_unintegrated_status_for_linux_and_android() {
        let linux_engine = UnintegratedGeckoEngine::for_platform(TargetPlatform::LinuxDesktop);
        assert_eq!(linux_engine.platform(), TargetPlatform::LinuxDesktop);
        let linux_status = linux_engine.status();
        assert_eq!(linux_status.availability, EngineAvailability::Unavailable);
        assert!(!linux_status.capabilities.rendering_supported);

        let android_engine = UnintegratedGeckoEngine::for_platform(TargetPlatform::Android);
        assert_eq!(android_engine.platform(), TargetPlatform::Android);
        let android_status = android_engine.status();
        assert_eq!(android_status.availability, EngineAvailability::Unavailable);
        assert!(!android_status.capabilities.rendering_supported);
    }
}
