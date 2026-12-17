use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::{create_dir_safely, validate_within_root, write_file_safely, PortableLayout};

pub const CONFIG_SCHEMA_VERSION: u64 = 1;
pub const CONFIG_FILE_NAME: &str = "bastion.toml";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Theme {
    System,
    Light,
    Dark,
}

impl Theme {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "system" => Ok(Self::System),
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            _ => Err(format!(
                "invalid appearance.theme '{raw}'; expected one of: system, light, dark"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyMode {
    None,
    System,
    Manual,
}

impl ProxyMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "none" => Ok(Self::None),
            "system" => Ok(Self::System),
            "manual" => Ok(Self::Manual),
            _ => Err(format!(
                "invalid network.proxy_mode '{raw}'; expected one of: none, system, manual"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::System => "system",
            Self::Manual => "manual",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSection {
    pub active: String,
    pub default_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreferencesSection {
    pub homepage: String,
    pub restore_session: bool,
    pub search_engine: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacySection {
    pub block_third_party_cookies: bool,
    pub do_not_track: bool,
    pub global_privacy_control: bool,
    pub https_only: bool,
    pub clear_cache_on_exit: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AppearanceSection {
    pub theme: Theme,
    pub compact_ui: bool,
    pub ui_scale: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSection {
    pub proxy_mode: ProxyMode,
    pub proxy_url: String,
    pub dns_over_https: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineSection {
    pub auto_update: bool,
    pub update_url: String,
    pub expected_sha256: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BastionConfig {
    pub schema_version: u64,
    pub profile: ProfileSection,
    pub preferences: PreferencesSection,
    pub privacy: PrivacySection,
    pub appearance: AppearanceSection,
    pub network: NetworkSection,
    pub engine: EngineSection,
}

impl Default for BastionConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            profile: ProfileSection {
                active: String::from("default"),
                default_name: String::from("default"),
            },
            preferences: PreferencesSection {
                homepage: String::from("about:blank"),
                restore_session: false,
                search_engine: String::from("duckduckgo"),
            },
            privacy: PrivacySection {
                block_third_party_cookies: true,
                do_not_track: false,
                global_privacy_control: true,
                https_only: true,
                clear_cache_on_exit: false,
            },
            appearance: AppearanceSection {
                theme: Theme::System,
                compact_ui: false,
                ui_scale: 1.0,
            },
            network: NetworkSection {
                proxy_mode: ProxyMode::None,
                proxy_url: String::new(),
                dns_over_https: true,
            },
            engine: EngineSection {
                auto_update: false,
                update_url: String::new(),
                expected_sha256: String::new(),
            },
        }
    }
}

#[derive(Debug, Clone)]
enum TomlValue {
    Str(String),
    Bool(bool),
    Int(i64),
    Float(f64),
}

pub fn validate_profile_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(String::from(
            "profile name must be between 1 and 64 characters",
        ));
    }
    if name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        return Err(format!(
            "invalid profile name '{name}': path separators or dot segments are forbidden"
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "invalid profile name '{name}': only ASCII alphanumeric, '-', and '_' are allowed"
        ));
    }
    Ok(())
}

fn validate_homepage(homepage: &str) -> Result<(), String> {
    let trimmed = homepage.trim();
    if trimmed.is_empty() {
        return Err(String::from("preferences.homepage cannot be empty"));
    }
    if trimmed.starts_with("about:")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
    {
        return Ok(());
    }
    Err(format!(
        "unsupported preferences.homepage '{homepage}'; use about:, https://, or http://"
    ))
}

fn validate_search_engine(engine: &str) -> Result<(), String> {
    match engine {
        "duckduckgo" | "searxng" | "kagi" | "startpage" | "none" => Ok(()),
        _ => Err(format!("unsupported preferences.search_engine '{engine}'")),
    }
}

fn validate_proxy_url(mode: &ProxyMode, url: &str) -> Result<(), String> {
    match mode {
        ProxyMode::Manual => {
            let trimmed = url.trim();
            if !(trimmed.starts_with("http://")
                || trimmed.starts_with("https://")
                || trimmed.starts_with("socks5://")
                || trimmed.starts_with("socks5h://"))
            {
                return Err(format!(
                    "network.proxy_url '{url}' must be a valid http://, https://, socks5://, or socks5h:// URL when proxy_mode = \"manual\""
                ));
            }
            Ok(())
        }
        ProxyMode::None | ProxyMode::System => Ok(()),
    }
}

fn validate_engine_settings(eng: &EngineSection) -> Result<(), String> {
    let url = eng.update_url.trim();
    if !url.is_empty() && !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(format!(
            "engine.update_url '{url}' must start with https:// or http://"
        ));
    }
    let sha = eng.expected_sha256.trim();
    if !sha.is_empty() && (sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit())) {
        return Err(String::from(
            "engine.expected_sha256 must be a 64-character hex string or empty",
        ));
    }
    Ok(())
}

pub fn validate_config(cfg: &BastionConfig) -> Result<(), String> {
    if cfg.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {}; expected {}",
            cfg.schema_version, CONFIG_SCHEMA_VERSION
        ));
    }
    validate_profile_name(&cfg.profile.active)?;
    validate_profile_name(&cfg.profile.default_name)?;
    validate_homepage(&cfg.preferences.homepage)?;
    validate_search_engine(&cfg.preferences.search_engine)?;

    if !cfg.appearance.ui_scale.is_finite()
        || cfg.appearance.ui_scale < 0.5
        || cfg.appearance.ui_scale > 3.0
    {
        return Err(format!(
            "appearance.ui_scale {} is out of allowed range [0.5, 3.0]",
            cfg.appearance.ui_scale
        ));
    }

    validate_proxy_url(&cfg.network.proxy_mode, &cfg.network.proxy_url)?;
    validate_engine_settings(&cfg.engine)?;
    Ok(())
}

fn parse_quoted_string(raw: &str) -> Result<String, String> {
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return Err(format!("expected double-quoted string, got '{raw}'"));
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => return Err(format!("unsupported escape sequence '\\{other}'")),
                None => return Err(String::from("unterminated escape sequence in string")),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn split_key_value(line: &str) -> Result<(&str, &str), String> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if c == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if c == '=' && !in_quotes {
            let key = line[..idx].trim();
            let val = line[idx + 1..].trim();
            if key.is_empty() || val.is_empty() {
                return Err(format!("malformed key-value pair in line: '{line}'"));
            }
            if key.contains('.') {
                return Err(format!(
                    "dotted keys ('{key}') are not supported in the Bastion TOML subset"
                ));
            }
            return Ok((key, val));
        }
    }
    Err(format!("missing '=' in configuration line: '{line}'"))
}

fn parse_value(raw: &str) -> Result<TomlValue, String> {
    if raw.starts_with('\'') {
        return Err(String::from(
            "single-quoted literal strings are not supported in the Bastion TOML subset; use double quotes",
        ));
    }
    if raw.starts_with('{') {
        return Err(String::from(
            "inline tables are not supported in the Bastion TOML subset",
        ));
    }
    if raw.starts_with('[') {
        return Err(String::from(
            "array values are not supported for scalar configuration keys",
        ));
    }
    if raw.starts_with('"') {
        return Ok(TomlValue::Str(parse_quoted_string(raw)?));
    }
    if raw == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if let Ok(i) = raw.parse::<i64>() {
        return Ok(TomlValue::Int(i));
    }
    if let Ok(f) = raw.parse::<f64>() {
        if !f.is_finite() {
            return Err(format!("non-finite float literal '{raw}'"));
        }
        return Ok(TomlValue::Float(f));
    }
    Err(format!("unsupported or invalid TOML value '{raw}'"))
}

fn expect_str(val: TomlValue, key: &str) -> Result<String, String> {
    match val {
        TomlValue::Str(s) => Ok(s),
        _ => Err(format!("key '{key}' must be a string")),
    }
}

fn expect_bool(val: TomlValue, key: &str) -> Result<bool, String> {
    match val {
        TomlValue::Bool(b) => Ok(b),
        _ => Err(format!("key '{key}' must be a boolean")),
    }
}

fn expect_f64(val: TomlValue, key: &str) -> Result<f64, String> {
    match val {
        TomlValue::Float(f) => Ok(f),
        TomlValue::Int(i) => Ok(i as f64),
        _ => Err(format!("key '{key}' must be a number")),
    }
}

pub fn parse_bastion_toml(input: &str) -> Result<BastionConfig, String> {
    let mut cfg = BastionConfig::default();
    let mut current_section: Option<String> = None;
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();

    for (line_idx, raw_line) in input.lines().enumerate() {
        let line_no = line_idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if trimmed.starts_with("[[") {
            return Err(format!(
                "line {line_no}: array-of-tables syntax is not supported in bastion.toml"
            ));
        }

        if trimmed.starts_with('[') {
            if !trimmed.ends_with(']') {
                return Err(format!(
                    "line {line_no}: unclosed section header '{trimmed}'"
                ));
            }
            let section_name = trimmed[1..trimmed.len() - 1].trim();
            match section_name {
                "profile" | "preferences" | "privacy" | "appearance" | "network" | "engine" => {
                    current_section = Some(section_name.to_string());
                }
                _ => {
                    return Err(format!(
                        "line {line_no}: unknown configuration section '[{section_name}]'"
                    ));
                }
            }
            continue;
        }

        let (key, raw_val) =
            split_key_value(trimmed).map_err(|e| format!("line {line_no}: {e}"))?;
        let val = parse_value(raw_val).map_err(|e| format!("line {line_no}: {e}"))?;

        let qualified_key = match &current_section {
            Some(sec) => format!("{sec}.{key}"),
            None => key.to_string(),
        };

        if !seen_keys.insert(qualified_key.clone()) {
            return Err(format!(
                "line {line_no}: duplicate configuration key '{qualified_key}'"
            ));
        }

        match (current_section.as_deref(), key) {
            (None, "schema_version") => match val {
                TomlValue::Int(v) if v >= 0 => cfg.schema_version = v as u64,
                _ => {
                    return Err(format!(
                        "line {line_no}: schema_version must be a non-negative integer"
                    ))
                }
            },
            (Some("profile"), "active") => {
                cfg.profile.active = expect_str(val, &qualified_key)?;
            }
            (Some("profile"), "default_name") => {
                cfg.profile.default_name = expect_str(val, &qualified_key)?;
            }
            (Some("preferences"), "homepage") => {
                cfg.preferences.homepage = expect_str(val, &qualified_key)?;
            }
            (Some("preferences"), "restore_session") => {
                cfg.preferences.restore_session = expect_bool(val, &qualified_key)?;
            }
            (Some("preferences"), "search_engine") => {
                cfg.preferences.search_engine = expect_str(val, &qualified_key)?;
            }
            (Some("privacy"), "block_third_party_cookies") => {
                cfg.privacy.block_third_party_cookies = expect_bool(val, &qualified_key)?;
            }
            (Some("privacy"), "do_not_track") => {
                cfg.privacy.do_not_track = expect_bool(val, &qualified_key)?;
            }
            (Some("privacy"), "global_privacy_control") => {
                cfg.privacy.global_privacy_control = expect_bool(val, &qualified_key)?;
            }
            (Some("privacy"), "https_only") => {
                cfg.privacy.https_only = expect_bool(val, &qualified_key)?;
            }
            (Some("privacy"), "clear_cache_on_exit") => {
                cfg.privacy.clear_cache_on_exit = expect_bool(val, &qualified_key)?;
            }
            (Some("appearance"), "theme") => {
                let s = expect_str(val, &qualified_key)?;
                cfg.appearance.theme = Theme::parse(&s)?;
            }
            (Some("appearance"), "compact_ui") => {
                cfg.appearance.compact_ui = expect_bool(val, &qualified_key)?;
            }
            (Some("appearance"), "ui_scale") => {
                cfg.appearance.ui_scale = expect_f64(val, &qualified_key)?;
            }
            (Some("network"), "proxy_mode") => {
                let s = expect_str(val, &qualified_key)?;
                cfg.network.proxy_mode = ProxyMode::parse(&s)?;
            }
            (Some("network"), "proxy_url") => {
                cfg.network.proxy_url = expect_str(val, &qualified_key)?;
            }
            (Some("network"), "dns_over_https") => {
                cfg.network.dns_over_https = expect_bool(val, &qualified_key)?;
            }
            (Some("engine"), "auto_update") => {
                cfg.engine.auto_update = expect_bool(val, &qualified_key)?;
            }
            (Some("engine"), "update_url") => {
                cfg.engine.update_url = expect_str(val, &qualified_key)?;
            }
            (Some("engine"), "expected_sha256") => {
                cfg.engine.expected_sha256 = expect_str(val, &qualified_key)?;
            }
            _ => {
                return Err(format!(
                    "line {line_no}: unknown configuration key '{qualified_key}'"
                ));
            }
        }
    }

    validate_config(&cfg)?;
    Ok(cfg)
}

fn escape_toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

pub fn render_bastion_toml(cfg: &BastionConfig) -> String {
    let scale_str = if cfg.appearance.ui_scale.fract() == 0.0 {
        format!("{:.1}", cfg.appearance.ui_scale)
    } else {
        format!("{}", cfg.appearance.ui_scale)
    };
    format!(
        "schema_version = {}\n\n[profile]\nactive = {}\ndefault_name = {}\n\n[preferences]\nhomepage = {}\nrestore_session = {}\nsearch_engine = {}\n\n[privacy]\nblock_third_party_cookies = {}\ndo_not_track = {}\nglobal_privacy_control = {}\nhttps_only = {}\nclear_cache_on_exit = {}\n\n[appearance]\ntheme = {}\ncompact_ui = {}\nui_scale = {}\n\n[network]\nproxy_mode = {}\nproxy_url = {}\ndns_over_https = {}\n\n[engine]\nauto_update = {}\nupdate_url = {}\nexpected_sha256 = {}\n",
        cfg.schema_version,
        escape_toml_str(&cfg.profile.active),
        escape_toml_str(&cfg.profile.default_name),
        escape_toml_str(&cfg.preferences.homepage),
        cfg.preferences.restore_session,
        escape_toml_str(&cfg.preferences.search_engine),
        cfg.privacy.block_third_party_cookies,
        cfg.privacy.do_not_track,
        cfg.privacy.global_privacy_control,
        cfg.privacy.https_only,
        cfg.privacy.clear_cache_on_exit,
        escape_toml_str(cfg.appearance.theme.as_str()),
        cfg.appearance.compact_ui,
        scale_str,
        escape_toml_str(cfg.network.proxy_mode.as_str()),
        escape_toml_str(&cfg.network.proxy_url),
        cfg.network.dns_over_https,
        cfg.engine.auto_update,
        escape_toml_str(&cfg.engine.update_url),
        escape_toml_str(&cfg.engine.expected_sha256),
    )
}

pub fn config_file_path(layout: &PortableLayout) -> Result<std::path::PathBuf, String> {
    let cfg_dir = layout.managed_dir("config")?;
    check_path_safety(layout, &cfg_dir.join(CONFIG_FILE_NAME))
}

pub fn ensure_default_config_non_destructive(
    layout: &PortableLayout,
) -> Result<std::path::PathBuf, String> {
    let cfg_dir = layout.managed_dir("config")?;
    create_dir_safely(&layout.root, cfg_dir)?;
    let path = config_file_path(layout)?;

    if fs::symlink_metadata(&path).is_ok() {
        let _ = load_bastion_config(layout)?;
        return Ok(path);
    }

    let defaults = BastionConfig::default();
    validate_config(&defaults)?;
    let rendered = render_bastion_toml(&defaults);
    write_file_safely(&layout.root, &path, rendered.as_bytes(), true)?;
    Ok(path)
}

pub fn save_bastion_config(
    layout: &PortableLayout,
    cfg: &BastionConfig,
) -> Result<std::path::PathBuf, String> {
    validate_config(cfg)?;
    let cfg_dir = layout.managed_dir("config")?;
    create_dir_safely(&layout.root, cfg_dir)?;
    let path = config_file_path(layout)?;
    let rendered = render_bastion_toml(cfg);
    write_file_safely(&layout.root, &path, rendered.as_bytes(), false)?;
    Ok(path)
}

pub fn load_bastion_config(layout: &PortableLayout) -> Result<BastionConfig, String> {
    let path = config_file_path(layout)?;
    let meta = fs::symlink_metadata(&path)
        .map_err(|e| format!("failed inspecting '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to read configuration through symlink '{}'",
            path.display()
        ));
    }
    let content = fs::read_to_string(&path)
        .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    parse_bastion_toml(&content)
}

pub fn ensure_profile_dir(
    layout: &PortableLayout,
    profile_name: &str,
) -> Result<std::path::PathBuf, String> {
    validate_profile_name(profile_name)?;
    let profiles_root = layout.managed_dir("profiles")?;
    create_dir_safely(&layout.root, profiles_root)?;
    let target = profiles_root.join(profile_name);
    let validated = check_path_safety(layout, &target)?;
    create_dir_safely(&layout.root, &validated)?;
    Ok(validated)
}

pub fn apply_config_to_profile(
    layout: &PortableLayout,
    cfg: &BastionConfig,
    profile_name: &str,
) -> Result<std::path::PathBuf, String> {
    validate_config(cfg)?;
    let profile_dir = ensure_profile_dir(layout, profile_name)?;
    let applied_path = check_path_safety(layout, &profile_dir.join("applied_config.toml"))?;
    let rendered = render_bastion_toml(cfg);
    write_file_safely(&layout.root, &applied_path, rendered.as_bytes(), false)?;
    Ok(applied_path)
}

pub fn check_path_safety(
    layout: &PortableLayout,
    candidate: &Path,
) -> Result<std::path::PathBuf, String> {
    validate_within_root(&layout.root, candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = env::temp_dir().join(format!("bastion_cfg_{label}_{}_{}", process::id(), nanos));
        fs::create_dir_all(&p).unwrap();
        fs::canonicalize(&p).unwrap()
    }

    #[test]
    fn parses_valid_config_and_engine_section() {
        let raw = r#"
schema_version = 1

[profile]
active = "work"

[engine]
auto_update = false
update_url = "https://example.invalid/gecko-linux.tar.gz"
"#;
        let cfg = parse_bastion_toml(raw).unwrap();
        assert_eq!(cfg.profile.active, "work");
        assert!(!cfg.engine.auto_update);
        assert_eq!(
            cfg.engine.update_url,
            "https://example.invalid/gecko-linux.tar.gz"
        );
    }

    #[test]
    fn rejects_invalid_engine_sha256() {
        let raw = "schema_version = 1\n[engine]\nexpected_sha256 = \"abc\"\n";
        assert!(parse_bastion_toml(raw).is_err());
    }

    #[test]
    fn preserves_existing_user_config_non_destructively() {
        let root = temp_root("preserve");
        let exe = root.join("bastion");
        fs::write(&exe, b"").unwrap();
        let layout = PortableLayout::discover_from_exe(&exe).unwrap();
        layout.ensure_initialized().unwrap();

        let cfg_path = ensure_default_config_non_destructive(&layout).unwrap();
        let custom = render_bastion_toml(&BastionConfig {
            profile: ProfileSection {
                active: String::from("custom"),
                default_name: String::from("default"),
            },
            ..BastionConfig::default()
        });
        fs::write(&cfg_path, custom.as_bytes()).unwrap();

        ensure_default_config_non_destructive(&layout).unwrap();
        let loaded = load_bastion_config(&layout).unwrap();
        assert_eq!(loaded.profile.active, "custom");

        let _ = fs::remove_dir_all(&root);
    }
}
