use std::path::PathBuf;
use std::process::{Command, ExitStatus};

use crate::config::{BastionConfig, ProxyMode};
use crate::engine::find_chromium_engine;
use crate::PortableLayout;

pub const DESKTOP_PROFILE_NAME: &str = "desktop-default";
pub const TOR_PROFILE_NAME: &str = "tor-ephemeral";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchConfig {
    pub engine_exe: PathBuf,
    pub profile_dir: PathBuf,
    pub homepage: String,
    pub tor_mode: bool,
    pub proxy_url: Option<String>,
    pub extra_args: Vec<String>,
}

pub fn prepare_profile(layout: &PortableLayout, name: &str) -> Result<PathBuf, String> {
    let profiles_dir = layout.managed_dir("profiles")?;
    crate::create_dir_safely(&layout.root, profiles_dir)?;

    let profile_path = profiles_dir.join(name);
    let validated = crate::validate_within_root(&layout.root, &profile_path)?;
    crate::create_dir_safely(&layout.root, &validated)?;
    Ok(validated)
}

pub fn build_launch_config(
    layout: &PortableLayout,
    cfg: &BastionConfig,
    tor_mode: bool,
    extra_args: Vec<String>,
) -> Result<LaunchConfig, String> {
    let engine_exe = find_chromium_engine(layout)?.ok_or_else(|| {
        String::from("Chromium/CEF engine binary not found in engine/; download it in settings")
    })?;
    let profile_name = if tor_mode {
        TOR_PROFILE_NAME
    } else {
        DESKTOP_PROFILE_NAME
    };
    let profile_dir = prepare_profile(layout, profile_name)?;

    let proxy_url = if tor_mode {
        Some(String::from("socks5://127.0.0.1:9050"))
    } else if cfg.network.proxy_mode == ProxyMode::Manual && !cfg.network.proxy_url.trim().is_empty()
    {
        Some(cfg.network.proxy_url.trim().to_string())
    } else {
        None
    };

    Ok(LaunchConfig {
        engine_exe,
        profile_dir,
        homepage: cfg.preferences.homepage.clone(),
        tor_mode,
        proxy_url,
        extra_args,
    })
}

pub fn spawn_chromium_engine(
    layout: &PortableLayout,
    launch_cfg: &LaunchConfig,
) -> Result<ExitStatus, String> {
    let validated_engine = crate::validate_within_root(&layout.root, &launch_cfg.engine_exe)?;
    let validated_profile = crate::validate_within_root(&layout.root, &launch_cfg.profile_dir)?;

    let mut cmd = Command::new(&validated_engine);
    cmd.arg(format!("--user-data-dir={}", validated_profile.display()));
    cmd.arg("--no-first-run");
    cmd.arg("--no-default-browser-check");
    cmd.arg("--disable-background-networking");
    cmd.arg("--disable-component-update");

    if let Some(proxy) = &launch_cfg.proxy_url {
        cmd.arg(format!("--proxy-server={proxy}"));
        if launch_cfg.tor_mode {
            // Не даём Chromium резолвить DNS напрямую мимо прокси Tor.
            cmd.arg("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1");
        }
    }

    if launch_cfg.tor_mode {
        cmd.arg("--incognito");
        cmd.env("BASTION_TOR_MODE", "1");
    }

    cmd.arg(&launch_cfg.homepage);

    if !launch_cfg.extra_args.is_empty() {
        cmd.args(&launch_cfg.extra_args);
    }

    crate::apply_isolated_env(&mut cmd, layout)?;

    cmd.status().map_err(|e| {
        format!(
            "failed launching Chromium/CEF engine '{}': {e}",
            validated_engine.display()
        )
    })
}

pub fn open_linux_browser_window(
    layout: &PortableLayout,
    cfg: &BastionConfig,
    engine_ready: bool,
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

    let py_script = r#"
import os, sys, subprocess, gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GdkPixbuf

homepage = sys.argv[1]
profile = sys.argv[2]
engine_ready = sys.argv[3] == "1"
icon_file = sys.argv[4]
exe_path = sys.argv[5]
auto_update = sys.argv[6] == "1"
update_url = sys.argv[7]
proxy_url = sys.argv[8]

win = Gtk.Window(title="Bastion (Chromium)")
win.set_default_size(1000, 680)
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
tor_btn = Gtk.Button(label="Новое Tor-окно")
topbar.pack_start(url_entry, True, True, 0)
topbar.pack_start(go_btn, False, False, 0)
topbar.pack_start(tor_btn, False, False, 0)

engine_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
url_upd_entry = Gtk.Entry()
url_upd_entry.set_placeholder_text("URL движка CEF/Chromium (https://...)")
url_upd_entry.set_text(update_url)
download_btn = Gtk.Button(label="Скачать")
update_btn = Gtk.Button(label="Обновить")
auto_chk = Gtk.CheckButton(label="Автообновление")
auto_chk.set_active(auto_update)
engine_box.pack_start(url_upd_entry, True, True, 0)
engine_box.pack_start(download_btn, False, False, 0)
engine_box.pack_start(update_btn, False, False, 0)
engine_box.pack_start(auto_chk, False, False, 0)

status_label = Gtk.Label(
    label=f"Профиль: {profile} | Движок Chromium/CEF: {'готов' if engine_ready else 'не установлен'}",
    xalign=0,
)

body = Gtk.TextView()
body.set_editable(False)
body.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
buf = body.get_buffer()
buf.set_text(
    "Bastion Desktop (Linux / Chromium)\n\n"
    f"Домашняя страница: {homepage}\n"
    f"Профиль: {profile}\n"
    f"Прокси из конфига: {proxy_url or 'нет (системный маршрут / VPN)'}\n"
    "«Новое Tor-окно» запускает изолированный профиль с --proxy-server=socks5://127.0.0.1:9050 и защитой от утечки DNS."
)

def on_open(_widget):
    target = url_entry.get_text().strip() or homepage
    subprocess.Popen([exe_path, "launch", target])

def on_tor_open(_widget):
    target = url_entry.get_text().strip() or homepage
    subprocess.Popen([exe_path, "launch-tor", target])

def run_engine_action(mode):
    u = url_upd_entry.get_text().strip()
    args = [exe_path, "engine", mode]
    if u:
        args.append(u)
    res = subprocess.run(args, capture_output=True, text=True)
    out = (res.stdout + "\n" + res.stderr).strip()
    buf.set_text(out or f"Команда {mode} завершилась с кодом {res.returncode}")

def on_auto_toggled(chk):
    flag = "true" if chk.get_active() else "false"
    res = subprocess.run([exe_path, "engine", "auto-update", flag], capture_output=True, text=True)
    out = (res.stdout + "\n" + res.stderr).strip()
    if out:
        buf.set_text(out)

go_btn.connect("clicked", on_open)
url_entry.connect("activate", on_open)
tor_btn.connect("clicked", on_tor_open)
download_btn.connect("clicked", lambda _w: run_engine_action("download"))
update_btn.connect("clicked", lambda _w: run_engine_action("update"))
auto_chk.connect("toggled", on_auto_toggled)

vbox.pack_start(topbar, False, False, 0)
vbox.pack_start(engine_box, False, False, 0)
vbox.pack_start(status_label, False, False, 0)
vbox.pack_start(body, True, True, 0)
win.add(vbox)
win.connect("destroy", Gtk.main_quit)
win.show_all()
Gtk.main()
"#;

    let profile_dir = prepare_profile(layout, DESKTOP_PROFILE_NAME)?;
    let exe_path = std::env::current_exe().unwrap_or_else(|_| layout.root.join("bastion"));

    let status = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(&cfg.preferences.homepage)
        .arg(&profile_dir)
        .arg(if engine_ready { "1" } else { "0" })
        .arg(&icon_arg)
        .arg(&exe_path)
        .arg(if cfg.engine.auto_update { "1" } else { "0" })
        .arg(&cfg.engine.update_url)
        .arg(&cfg.network.proxy_url)
        .status()
        .map_err(|e| format!("failed launching GUI window: {e}"))?;

    if !status.success() {
        return Err(format!("GUI window exited with status {status}"));
    }
    Ok(())
}
