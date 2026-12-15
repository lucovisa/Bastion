mod launcher;

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{self, Command};

const MANAGED_DIRS: [&str; 9] = [
    "profiles",
    "cache",
    "config",
    "logs",
    "extensions",
    "backups",
    "downloads",
    "temp",
    "runtime",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableLayout {
    pub root: PathBuf,
    pub dirs: BTreeMap<String, PathBuf>,
}

impl PortableLayout {
    pub fn discover_from_exe(exe_path: &Path) -> Result<Self, String> {
        let canonical_exe = fs::canonicalize(exe_path)
            .map_err(|e| format!("failed to canonicalize executable path: {e}"))?;

        let exe_parent = canonical_exe
            .parent()
            .ok_or_else(|| String::from("executable has no parent directory"))?;

        let candidate_roots = build_candidate_roots(exe_parent);
        let root = select_unambiguous_root(&candidate_roots)?;

        let mut dirs = BTreeMap::new();
        for name in MANAGED_DIRS {
            let resolved = resolve_managed_path(&root, name)?;
            dirs.insert(name.to_string(), resolved);
        }

        Ok(Self { root, dirs })
    }

    pub fn ensure_initialized(&self) -> Result<(), String> {
        for (name, dir_path) in &self.dirs {
            create_dir_safely(&self.root, dir_path)
                .map_err(|e| format!("failed to initialize managed dir '{name}': {e}"))?;
        }
        Ok(())
    }

    pub fn managed_dir(&self, name: &str) -> Result<&Path, String> {
        self.dirs
            .get(name)
            .map(PathBuf::as_path)
            .ok_or_else(|| format!("unknown managed directory '{name}'"))
    }
}

fn build_candidate_roots(exe_parent: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    candidates.push(exe_parent.to_path_buf());

    if exe_parent.file_name() == Some(OsStr::new("bin")) {
        if let Some(grandparent) = exe_parent.parent() {
            candidates.push(grandparent.to_path_buf());
        }
    }

    candidates.sort();
    candidates.dedup();
    candidates
}

fn select_unambiguous_root(candidates: &[PathBuf]) -> Result<PathBuf, String> {
    let mut valid = Vec::new();

    for candidate in candidates {
        let meta = match fs::symlink_metadata(candidate) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.file_type().is_dir() {
            continue;
        }

        if has_conflicting_non_dirs(candidate)? {
            return Err(format!(
                "ambiguous or invalid portable layout in '{}': conflicting non-directory entry",
                candidate.display()
            ));
        }

        if has_existing_managed_dirs(candidate)? {
            valid.push(candidate.clone());
        }
    }

    match valid.len() {
        1 => Ok(valid.remove(0)),
        0 => {
            if candidates.len() == 1 {
                Ok(candidates[0].clone())
            } else {
                Err(String::from(
                    "ambiguous layout: no existing managed root matched and multiple candidates exist",
                ))
            }
        }
        _ => Err(format!(
            "ambiguous layout: multiple valid portable roots detected ({})",
            valid
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn has_existing_managed_dirs(root: &Path) -> Result<bool, String> {
    for name in MANAGED_DIRS {
        let p = root.join(name);
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "managed directory '{}' must not be a symlink",
                    p.display()
                ));
            }
            if meta.file_type().is_dir() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn has_conflicting_non_dirs(root: &Path) -> Result<bool, String> {
    for name in MANAGED_DIRS {
        let p = root.join(name);
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "symlink detected at managed directory '{}'",
                    p.display()
                ));
            }
            if !meta.file_type().is_dir() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub fn normalize_lexical(path: &Path) -> Result<PathBuf, String> {
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    let mut prefix: Option<std::ffi::OsString> = None;
    let mut has_root = false;

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix = Some(p.as_os_str().to_os_string());
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::Normal(seg) => {
                parts.push(seg.to_os_string());
            }
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(format!(
                        "path traversal escapes root in '{}'",
                        path.display()
                    ));
                }
            }
        }
    }

    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(Component::RootDir.as_os_str());
    }
    for part in parts {
        out.push(part);
    }
    Ok(out)
}

pub fn validate_within_root(canonical_root: &Path, candidate: &Path) -> Result<PathBuf, String> {
    let norm_root = normalize_lexical(canonical_root)?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        norm_root.join(candidate)
    };

    let norm_candidate = normalize_lexical(&joined)?;
    if !norm_candidate.starts_with(&norm_root) {
        return Err(format!(
            "candidate '{}' resolves outside portable root '{}'",
            norm_candidate.display(),
            norm_root.display()
        ));
    }

    // Walk existing prefix components to reject symlink escapes.
    let mut probe = PathBuf::new();
    if norm_candidate.has_root() {
        probe.push(Component::RootDir.as_os_str());
    }
    for comp in norm_candidate.components() {
        if let Component::Normal(seg) = comp {
            probe.push(seg);
            match fs::symlink_metadata(&probe) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let target = fs::canonicalize(&probe).map_err(|e| {
                            format!("failed resolving symlink '{}': {e}", probe.display())
                        })?;
                        if !target.starts_with(&norm_root) {
                            return Err(format!(
                                "symlink '{}' points outside portable root '{}'",
                                probe.display(),
                                norm_root.display()
                            ));
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(format!(
                        "failed inspecting metadata for '{}': {e}",
                        probe.display()
                    ));
                }
            }
        }
    }

    Ok(norm_candidate)
}

pub fn resolve_managed_path(canonical_root: &Path, relative: &str) -> Result<PathBuf, String> {
    let rel_path = Path::new(relative);
    if rel_path.is_absolute() {
        return Err(format!("managed path '{relative}' must be relative"));
    }
    validate_within_root(canonical_root, rel_path)
}

pub fn create_dir_safely(canonical_root: &Path, target: &Path) -> Result<(), String> {
    let validated = validate_within_root(canonical_root, target)?;
    if let Ok(meta) = fs::symlink_metadata(&validated) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to use symlink as directory: '{}'",
                validated.display()
            ));
        }
        if meta.file_type().is_dir() {
            return Ok(());
        }
        return Err(format!(
            "non-directory already exists at '{}'",
            validated.display()
        ));
    }

    let mut builder = DirBuilder::new();
    builder.recursive(true);
    builder
        .create(&validated)
        .map_err(|e| format!("failed creating directory '{}': {e}", validated.display()))?;

    let post_meta = fs::symlink_metadata(&validated).map_err(|e| {
        format!(
            "failed verifying created directory '{}': {e}",
            validated.display()
        )
    })?;
    if post_meta.file_type().is_symlink() || !post_meta.file_type().is_dir() {
        return Err(format!(
            "post-creation check failed for '{}'",
            validated.display()
        ));
    }
    Ok(())
}

pub fn write_file_safely(
    canonical_root: &Path,
    target: &Path,
    content: &[u8],
    exclusive: bool,
) -> Result<(), String> {
    let validated = validate_within_root(canonical_root, target)?;
    if let Some(parent) = validated.parent() {
        create_dir_safely(canonical_root, parent)?;
    }

    if let Ok(meta) = fs::symlink_metadata(&validated) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink '{}'",
                validated.display()
            ));
        }
        if exclusive {
            return Err(format!(
                "file already exists and exclusive mode is set: '{}'",
                validated.display()
            ));
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true);
    if exclusive {
        opts.create_new(true);
    } else {
        opts.create(true).truncate(true);
    }

    let mut file = opts
        .open(&validated)
        .map_err(|e| format!("failed opening file '{}': {e}", validated.display()))?;
    file.write_all(content)
        .map_err(|e| format!("failed writing file '{}': {e}", validated.display()))?;
    file.flush()
        .map_err(|e| format!("failed flushing file '{}': {e}", validated.display()))?;
    Ok(())
}

fn apply_isolated_env(cmd: &mut Command, layout: &PortableLayout) -> Result<(), String> {
    let config_dir = layout.managed_dir("config")?;
    let cache_dir = layout.managed_dir("cache")?;
    let temp_dir = layout.managed_dir("temp")?;
    let profile_dir = layout.managed_dir("profiles")?;

    cmd.current_dir(&layout.root);
    cmd.env("HOME", profile_dir);
    cmd.env("XDG_CONFIG_HOME", config_dir);
    cmd.env("XDG_CACHE_HOME", cache_dir);
    cmd.env("XDG_DATA_HOME", profile_dir);
    cmd.env("XDG_STATE_HOME", layout.managed_dir("logs")?);
    cmd.env("TMPDIR", temp_dir);
    cmd.env("BASTION_PORTABLE_ROOT", &layout.root);
    Ok(())
}

fn parse_launch_args(layout: &PortableLayout, args: &[String]) -> Result<(), String> {
    let mut archive_path: Option<PathBuf> = None;
    let mut expected_sha256: Option<String> = None;
    let mut skip_version_check = false;
    let mut extra_args = Vec::new();

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--archive-sha256" => {
                let archive = args
                    .get(i + 1)
                    .ok_or_else(|| String::from("--archive-sha256 requires <file_path> <hex>"))?;
                let hex = args
                    .get(i + 2)
                    .ok_or_else(|| String::from("--archive-sha256 requires <file_path> <hex>"))?;
                archive_path = Some(PathBuf::from(archive));
                expected_sha256 = Some(hex.clone());
                i += 3;
            }
            "--skip-version-check" => {
                skip_version_check = true;
                i += 1;
            }
            "--" => {
                extra_args.extend(args[i + 1..].iter().cloned());
                break;
            }
            other => {
                extra_args.push(other.to_string());
                i += 1;
            }
        }
    }

    if let (Some(arc), Some(hex)) = (archive_path, expected_sha256.as_deref()) {
        launcher::verify_file_sha256(&arc, hex)?;
    }

    let cfg =
        launcher::build_launch_config(layout, expected_sha256, skip_version_check, extra_args)?;
    let status = launcher::launch_desktop_browser(layout, &cfg)?;
    if !status.success() {
        return Err(format!("browser exited with status: {status}"));
    }
    Ok(())
}

fn run_cli(args: &[String]) -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let layout = PortableLayout::discover_from_exe(&exe)?;
    layout.ensure_initialized()?;

    match args.get(1).map(String::as_str) {
        Some("resolve") => {
            println!("ROOT={}", layout.root.display());
            for (k, v) in &layout.dirs {
                println!("{}={}", k.to_uppercase(), v.display());
            }
            Ok(())
        }
        Some("validate") => {
            let candidate = args
                .get(2)
                .ok_or_else(|| String::from("validate requires a path argument"))?;
            let checked = validate_within_root(&layout.root, Path::new(candidate))?;
            println!("{}", checked.display());
            Ok(())
        }
        Some("write-sample") => {
            let rel = args
                .get(2)
                .ok_or_else(|| String::from("write-sample requires a relative path"))?;
            let data = args.get(3).map(String::as_str).unwrap_or("bastion-state\n");
            let exclusive = args.get(4).map(String::as_str) == Some("--exclusive");
            write_file_safely(
                &layout.root,
                &layout.root.join(rel),
                data.as_bytes(),
                exclusive,
            )
        }
        Some("run-child") => {
            let program = args
                .get(2)
                .ok_or_else(|| String::from("run-child requires a program"))?;
            let mut cmd = Command::new(program);
            if args.len() > 3 {
                cmd.args(&args[3..]);
            }
            apply_isolated_env(&mut cmd, &layout)?;
            let status = cmd
                .status()
                .map_err(|e| format!("failed spawning child '{program}': {e}"))?;
            if !status.success() {
                return Err(format!("child exited with status: {status}"));
            }
            Ok(())
        }
        Some("launch") => parse_launch_args(&layout, args),
        _ => Err(String::from(
            "usage: bastion-phase1 <resolve|validate <path>|write-sample <rel> [data] [--exclusive]|run-child <prog> [args...]|launch [--archive-sha256 <file> <hex>] [--skip-version-check] [-- <args...>]>",
        )),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if let Err(err) = run_cli(&args) {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            env::temp_dir().join(format!("bastion_test_{prefix}_{}_{}", process::id(), nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discovers_root_and_survives_relocation() {
        let base = unique_temp_dir("relocate");
        let root_a = base.join("bundle_a");
        let root_b = base.join("bundle_b");
        fs::create_dir_all(&root_a).unwrap();
        let exe_a = root_a.join("bastion");
        fs::write(&exe_a, b"").unwrap();

        let layout_a = PortableLayout::discover_from_exe(&exe_a).unwrap();
        layout_a.ensure_initialized().unwrap();
        write_file_safely(
            &layout_a.root,
            &layout_a.managed_dir("config").unwrap().join("prefs.txt"),
            b"theme=dark\n",
            false,
        )
        .unwrap();

        fs::rename(&root_a, &root_b).unwrap();
        let exe_b = root_b.join("bastion");
        let layout_b = PortableLayout::discover_from_exe(&exe_b).unwrap();
        layout_b.ensure_initialized().unwrap();

        let canon_b = fs::canonicalize(&root_b).unwrap();
        assert_eq!(layout_b.root, canon_b);
        assert!(layout_b
            .managed_dir("config")
            .unwrap()
            .join("prefs.txt")
            .exists());
        assert!(!layout_b
            .managed_dir("config")
            .unwrap()
            .to_string_lossy()
            .contains("bundle_a"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_traversal_and_symlink_escape() {
        let base = unique_temp_dir("escape");
        let root = base.join("portable");
        let outside = base.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let canon_root = fs::canonicalize(&root).unwrap();
        assert!(validate_within_root(&canon_root, Path::new("../outside/file")).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_path = root.join("cache_link");
            symlink(&outside, &link_path).unwrap();
            assert!(validate_within_root(&canon_root, Path::new("cache_link/secret")).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_ambiguous_layout() {
        let base = unique_temp_dir("ambiguous");
        let parent = base.join("outer");
        let bin_dir = parent.join("bin");
        fs::create_dir_all(parent.join("cache")).unwrap();
        fs::create_dir_all(bin_dir.join("cache")).unwrap();
        let exe = bin_dir.join("bastion");
        fs::write(&exe, b"").unwrap();

        assert!(PortableLayout::discover_from_exe(&exe).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}
