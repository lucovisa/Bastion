use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use crate::config::BastionConfig;
use crate::engine::find_bundled_runtime;
use crate::PortableLayout;

pub const DESKTOP_PROFILE_NAME: &str = "desktop-default";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchConfig {
    pub runtime_exe: PathBuf,
    pub profile_dir: PathBuf,
    pub homepage: String,
    pub extra_args: Vec<String>,
}

pub fn prepare_desktop_profile(layout: &PortableLayout) -> Result<PathBuf, String> {
    let profiles_dir = layout.managed_dir("profiles")?;
    crate::create_dir_safely(&layout.root, profiles_dir)?;

    let profile_path = profiles_dir.join(DESKTOP_PROFILE_NAME);
    let validated = crate::validate_within_root(&layout.root, &profile_path)?;
    crate::create_dir_safely(&layout.root, &validated)?;
    Ok(validated)
}

pub fn build_launch_config(
    layout: &PortableLayout,
    cfg: &BastionConfig,
    extra_args: Vec<String>,
) -> Result<LaunchConfig, String> {
    let runtime_exe = find_bundled_runtime(layout)?.ok_or_else(|| {
        String::from(
            "bundled Gecko runtime not found in engine/ or runtime/; system browser is not used",
        )
    })?;
    let profile_dir = prepare_desktop_profile(layout)?;

    Ok(LaunchConfig {
        runtime_exe,
        profile_dir,
        homepage: cfg.preferences.homepage.clone(),
        extra_args,
    })
}

/// Запускает поставляемый в комплекте бинарник движка с изолированным профилем.
pub fn spawn_gecko_runtime(
    layout: &PortableLayout,
    launch_cfg: &LaunchConfig,
) -> Result<ExitStatus, String> {
    let validated_runtime = crate::validate_within_root(&layout.root, &launch_cfg.runtime_exe)?;
    let validated_profile = crate::validate_within_root(&layout.root, &launch_cfg.profile_dir)?;

    let mut cmd = Command::new(&validated_runtime);
    cmd.arg("--profile")
        .arg(&validated_profile)
        .arg("--no-remote")
        .arg(&launch_cfg.homepage);

    if !launch_cfg.extra_args.is_empty() {
        cmd.args(&launch_cfg.extra_args);
    }

    crate::apply_isolated_env(&mut cmd, layout)?;

    cmd.status().map_err(|e| {
        format!(
            "failed launching bundled Gecko runtime '{}': {e}",
            validated_runtime.display()
        )
    })
}

/// Открывает окно Bastion на Linux. Если поставляемый Gecko runtime уже лежит в engine/ или runtime/,
/// кнопка «Открыть в Gecko» запускает его с профилем из конфига.
pub fn open_linux_browser_window(
    layout: &PortableLayout,
    cfg: &BastionConfig,
    runtime_available: bool,
) -> Result<(), String> {
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return Err(String::from(
            "no graphical display (DISPLAY or WAYLAND_DISPLAY) detected",
        ));
    }

    let icon_path = layout.root.join("icons").join("bastion.png");
    let icon_arg = if icon_path.exists() {
        icon_path.to_string_lossy().to_string()
    } else {
        String::new()
    };

    // Используем GTK3 через PyGObject, если доступен, чтобы быстро дать рабочее окно без лишних C-зависимостей.
    let py_script = r#"
import os, sys, subprocess, gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GdkPixbuf

homepage = sys.argv[1]
profile = sys.argv[2]
runtime_ready = sys.argv[3] == "1"
icon_file = sys.argv[4]
exe_path = sys.argv[5]

win = Gtk.Window(title="Bastion")
win.set_default_size(960, 640)
if icon_file and os.path.exists(icon_file):
    try:
        win.set_icon(GdkPixbuf.Pixbuf.new_from_file(icon_file))
    except Exception:
        pass

vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
vbox.set_border_width(12)

topbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
url_entry = Gtk.Entry()
url_entry.set_text(homepage)
go_btn = Gtk.Button(label="Открыть")
topbar.pack_start(url_entry, True, True, 0)
topbar.pack_start(go_btn, False, False, 0)

status_label = Gtk.Label(
    label=f"Профиль: {profile} | Движок: {'готов' if runtime_ready else 'runtime не найден в engine/'}",
    xalign=0,
)

body = Gtk.TextView()
body.set_editable(False)
body.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
buf = body.get_buffer()
buf.set_text(
    "Bastion Desktop (Linux)\n\n"
    f"Домашняя страница: {homepage}\n"
    f"Каталог профиля: {profile}\n\n"
    + (
        "Нажмите «Открыть», чтобы запустить поставляемый Gecko runtime с текущим URL."
        if runtime_ready
        else "Положите runtime в папку engine/ рядом с bastion, чтобы запускать рендер Gecko."
    )
)

def on_open(_widget):
    target = url_entry.get_text().strip() or homepage
    if runtime_ready:
        subprocess.Popen([exe_path, "launch", target])
    else:
        buf.set_text(f"Runtime не найден в engine/. Выбран адрес: {target}")

go_btn.connect("clicked", on_open)
url_entry.connect("activate", on_open)

vbox.pack_start(topbar, False, False, 0)
vbox.pack_start(status_label, False, False, 0)
vbox.pack_start(body, True, True, 0)
win.add(vbox)
win.connect("destroy", Gtk.main_quit)
win.show_all()
Gtk.main()
"#;

    let profile_dir = prepare_desktop_profile(layout)?;
    let exe_path = std::env::current_exe().unwrap_or_else(|_| layout.root.join("bastion"));

    let status = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(&cfg.preferences.homepage)
        .arg(&profile_dir)
        .arg(if runtime_available { "1" } else { "0" })
        .arg(&icon_arg)
        .arg(&exe_path)
        .status()
        .map_err(|e| format!("failed launching GUI window: {e}"))?;

    if !status.success() {
        return Err(format!("GUI window exited with status {status}"));
    }
    Ok(())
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

    let digest_hex = crate::sync::sha256_bytes(&buf);
    if digest_hex != normalized_expected {
        return Err(format!(
            "SHA-256 mismatch for '{}': got {digest_hex}, expected {normalized_expected}",
            file_path.display()
        ));
    }
    Ok(())
}
