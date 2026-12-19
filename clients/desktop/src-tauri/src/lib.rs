// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

//! The BastionOS client (ADR-0130): the console of a bastion in a window of
//! its own, and the user's own programs (PuTTY, mstsc, WinSCP, DBeaver…)
//! opened through the bastion from bastionos:// links.
//!
//! What the console's pages may do on the computer: nothing but navigate.
//! They get no capability, so no command of the client; a link they open
//! is the same link a browser hands to the client, redeemed with the
//! bastion and checked before a program starts.

pub mod config;
mod i18n;
pub mod launch;
pub mod programs;

use config::{Bastion, Settings};
use i18n::t;
use launch::{Launch, Link, Refusal};
use programs::{Plan, PlanError, Preset};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::{AppHandle, Manager, Url, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tauri_plugin_opener::OpenerExt;

/// How long the files of a launch (.rdp file, terminal script) are kept.
const LAUNCH_FILES_TTL: Duration = Duration::from_secs(300);

/// What the console's window knows before its page loads: that it is in the
/// client, so that « Mes accès » offers the programs of the computer.
const CLIENT_MARK_SCRIPT: &str =
    "Object.defineProperty(window, 'bastionosClient', { value: true, enumerable: false, configurable: false });";

struct State {
    settings: Mutex<Settings>,
    /// Links handled lately: the same link may arrive twice (from the
    /// window and from the system, or twice from the system).
    seen: Mutex<Vec<(String, std::time::Instant)>>,
    path: PathBuf,
    launch_dir: PathBuf,
}

fn settings(app: &AppHandle) -> Settings {
    app.state::<State>().settings.lock().map(|s| s.clone()).unwrap_or_default()
}

// ---------------------------------------------------------------- commands
// Called by the settings window only (capabilities/settings.json).

#[derive(Serialize)]
struct SettingsView {
    settings: Settings,
    presets: BTreeMap<&'static str, Vec<Preset>>,
    platform: &'static str,
    version: &'static str,
}

#[tauri::command]
fn get_settings(app: AppHandle) -> SettingsView {
    let presets = ["ssh", "sftp", "rdp", "database"]
        .into_iter()
        .map(|k| (k, programs::presets(k)))
        .collect();
    let platform = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    SettingsView {
        settings: settings(&app),
        presets,
        platform,
        version: env!("CARGO_PKG_VERSION"),
    }
}

#[tauri::command]
fn save_settings(app: AppHandle, settings: Settings) -> Result<Settings, String> {
    let s = settings.validated()?;
    let st = app.state::<State>();
    config::save(&st.path, &s).map_err(|e| e.to_string())?;
    *st.settings.lock().map_err(|e| e.to_string())? = s.clone();
    let _ = rebuild_menu(&app);
    Ok(s)
}

#[tauri::command]
async fn pick_program(app: AppHandle) -> Option<String> {
    app.dialog()
        .file()
        .blocking_pick_file()
        .and_then(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().into_owned())
}

/// Checks that url answers as a BastionOS console; the normalized URL.
#[tauri::command]
async fn check_bastion(url: String) -> Result<String, String> {
    let url = config::normalize_bastion(&url)?;
    let probe = url.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let c = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .https_only(true)
            .build()
            .map_err(|e| e.to_string())?;
        let r = c
            .get(format!("{probe}/api/v1/system/health"))
            .send()
            .map_err(|e| launch::chain(&e))?;
        let v: serde_json::Value = r.json().map_err(|_| "not a BastionOS console".to_string())?;
        if v.get("service").is_some() {
            Ok(probe)
        } else {
            Err("not a BastionOS console".to_string())
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn open_bastion(app: AppHandle, url: String) -> Result<(), String> {
    let url = config::normalize_bastion(&url)?;
    let st = app.state::<State>();
    let s = {
        let mut s = st.settings.lock().map_err(|e| e.to_string())?;
        if !s.bastions.iter().any(|b| b.url == url) {
            return Err("unknown bastion".into());
        }
        s.current = Some(url.clone());
        s.clone()
    };
    config::save(&st.path, &s).map_err(|e| e.to_string())?;
    open_console(&app, &url).map_err(|e| e.to_string())
}

// ----------------------------------------------------------------- windows

fn open_settings(app: &AppHandle) -> tauri::Result<()> {
    if let Some(w) = app.get_webview_window("settings") {
        return w.set_focus();
    }
    WebviewWindowBuilder::new(app, "settings", WebviewUrl::App("index.html".into()))
        .title(t("settings.title", &[]))
        .inner_size(760.0, 720.0)
        .min_inner_size(560.0, 480.0)
        .build()
        .map(|_| ())
}

/// The navigation policy of the console's window: the bastion's pages and
/// those of its identity providers stay in it; a bastionos:// link is
/// handled by the client; anything else opens in the system's browser.
fn navigation(app: &AppHandle, url: &Url) -> bool {
    match url.scheme() {
        "https" | "about" | "blob" | "data" => true,
        launch::SCHEME => {
            // From the console's own page: no question asked.
            let from = app.get_webview_window("main").and_then(|w| w.url().ok());
            let s = settings(app);
            let trusted = match (from.as_ref().and_then(config::authority), launch::parse_link(url.as_str())) {
                (Some(a), Ok(l)) => a == l.bastion && s.bastion_for(&a).is_some(),
                _ => false,
            };
            handle_link(app.clone(), url.to_string(), trusted);
            false
        }
        "http" | "mailto" => {
            let _ = app.opener().open_url(url.as_str(), None::<&str>);
            false
        }
        _ => false,
    }
}

fn open_console(app: &AppHandle, url: &str) -> tauri::Result<()> {
    let target: Url = url.parse().map_err(|_| tauri::Error::InvalidWebviewUrl("bastion"))?;
    if let Some(w) = app.get_webview_window("main") {
        w.navigate(target)?;
        return w.set_focus();
    }
    let nav = app.clone();
    let menu = build_menu(app)?;
    WebviewWindowBuilder::new(app, "main", WebviewUrl::External(target))
        .title("BastionOS")
        .inner_size(1360.0, 860.0)
        .min_inner_size(800.0, 560.0)
        .menu(menu)
        .initialization_script(CLIENT_MARK_SCRIPT)
        .on_navigation(move |u| navigation(&nav, u))
        .build()
        .map(|_| ())
}

fn build_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let s = settings(app);
    let bastions: Vec<MenuItem<tauri::Wry>> = s
        .bastions
        .iter()
        .enumerate()
        .map(|(i, b)| MenuItem::with_id(app, format!("bastion:{i}"), &b.name, true, None::<&str>))
        .collect::<tauri::Result<_>>()?;
    let refs: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> =
        bastions.iter().map(|m| m as &dyn tauri::menu::IsMenuItem<tauri::Wry>).collect();
    let menu = Menu::with_items(
        app,
        &[
            &Submenu::with_items(
                app,
                t("menu.app", &[]),
                true,
                &[
                    &MenuItem::with_id(app, "settings", t("menu.settings", &[]), true, Some("CmdOrCtrl+,"))?,
                    &MenuItem::with_id(app, "reload", t("menu.reload", &[]), true, Some("CmdOrCtrl+R"))?,
                    &PredefinedMenuItem::separator(app)?,
                    &MenuItem::with_id(app, "quit", t("menu.quit", &[]), true, Some("CmdOrCtrl+Q"))?,
                ],
            )?,
            &Submenu::with_items(app, t("menu.bastions", &[]), true, &refs)?,
            &Submenu::with_items(
                app,
                t("menu.edit", &[]),
                true,
                &[
                    &PredefinedMenuItem::undo(app, None)?,
                    &PredefinedMenuItem::redo(app, None)?,
                    &PredefinedMenuItem::separator(app)?,
                    &PredefinedMenuItem::cut(app, None)?,
                    &PredefinedMenuItem::copy(app, None)?,
                    &PredefinedMenuItem::paste(app, None)?,
                    &PredefinedMenuItem::select_all(app, None)?,
                ],
            )?,
        ],
    )?;
    Ok(menu)
}

fn rebuild_menu(app: &AppHandle) -> tauri::Result<()> {
    if let Some(w) = app.get_webview_window("main") {
        w.set_menu(build_menu(app)?)?;
    }
    Ok(())
}

fn on_menu(app: &AppHandle, id: &str) {
    match id {
        "settings" => {
            let _ = open_settings(app);
        }
        "reload" => {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.eval("window.location.reload()");
            }
        }
        "quit" => app.exit(0),
        _ => {
            if let Some(i) = id.strip_prefix("bastion:").and_then(|i| i.parse::<usize>().ok()) {
                if let Some(b) = settings(app).bastions.get(i).cloned() {
                    let _ = open_bastion(app.clone(), b.url);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- launches

fn tell(app: &AppHandle, text: String) {
    app.dialog()
        .message(text)
        .title(t("error.title", &[]))
        .kind(MessageDialogKind::Error)
        .blocking_show();
}

fn refusal_text(r: &Refusal) -> String {
    match r {
        Refusal::Malformed => t("error.malformed", &[]),
        Refusal::UnknownBastion(b) => t("error.unknown", &[b]),
        Refusal::Expired => t("error.expired", &[]),
        Refusal::Denied(why) => t("error.denied", &[why]),
        Refusal::Unreachable(why) => t("error.unreachable", &[why]),
        Refusal::Invalid(what) => t("error.invalid", &[what]),
    }
}

/// The name of the program a launch would start, as the settings show it.
fn program_name(s: &Settings, l: &Launch) -> String {
    let kind = programs::setting_of(&l.kind);
    let c = match kind {
        "ssh" => &s.programs.ssh,
        "sftp" => &s.programs.sftp,
        "rdp" => &s.programs.rdp,
        _ => &s.programs.database,
    };
    if c.preset == "custom" {
        return c.path.clone().unwrap_or_default();
    }
    let presets = programs::presets(kind);
    presets
        .iter()
        .find(|p| p.id == c.preset)
        .or(presets.first())
        .map_or_else(String::new, |p| p.name.to_string())
}

/// Opens link: from the console's own window (trusted), or from elsewhere,
/// a browser or another program, after the user said yes.
fn handle_link(app: AppHandle, link: String, trusted: bool) {
    if let Ok(mut seen) = app.state::<State>().seen.lock() {
        seen.retain(|(_, at)| at.elapsed() < Duration::from_secs(120));
        if seen.iter().any(|(l, _)| *l == link) {
            return;
        }
        seen.push((link.clone(), std::time::Instant::now()));
    }
    std::thread::spawn(move || {
        if let Err(r) = open_link(&app, &link, trusted) {
            tell(&app, r);
        }
    });
}

fn open_link(app: &AppHandle, link: &str, trusted: bool) -> Result<(), String> {
    let Link { bastion, code } = launch::parse_link(link).map_err(|r| refusal_text(&r))?;
    let s = settings(app);
    let b: Bastion = s
        .bastion_for(&bastion)
        .cloned()
        .ok_or_else(|| refusal_text(&Refusal::UnknownBastion(bastion.clone())))?;
    let l = launch::redeem(
        &b.url,
        &Link {
            bastion: bastion.clone(),
            code,
        },
    )
    .map_err(|r| refusal_text(&r))?;
    let program = program_name(&s, &l);
    if !trusted {
        let yes = app
            .dialog()
            .message(t("confirm.text", &[&l.account_username, &l.asset_name, &l.user, &b.name, &program]))
            .title(t("confirm.title", &[]))
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom(
                t("confirm.open", &[]),
                t("confirm.cancel", &[]),
            ))
            .blocking_show();
        if !yes {
            // The ticket or the token expires unused.
            return Ok(());
        }
    }
    let choice = match programs::setting_of(&l.kind) {
        "ssh" => &s.programs.ssh,
        "sftp" => &s.programs.sftp,
        "rdp" => &s.programs.rdp,
        _ => &s.programs.database,
    };
    let dir = app.state::<State>().launch_dir.clone();
    let plan = programs::plan(&l, choice, &s.programs.ssh, &dir).map_err(|e| match e {
        PlanError::Unsupported(p) => t("error.unsupported", &[&p]),
        PlanError::NoProgram => t("error.noprogram", &[]),
        PlanError::Io(e) => t("error.start", &[&program, &e]),
    })?;
    run(&plan).map_err(|e| t("error.start", &[&plan.program.to_string_lossy(), &e.to_string()]))
}

fn run(plan: &Plan) -> std::io::Result<()> {
    let mut c = std::process::Command::new(&plan.program);
    c.args(&plan.args).envs(plan.env.iter().map(|(k, v)| (k, v)));
    c.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        if plan.new_console {
            c.creation_flags(CREATE_NEW_CONSOLE);
            c.stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit());
        }
    }
    let started = c.spawn();
    let ok = started.is_ok();
    let files = plan.files.clone();
    if !files.is_empty() {
        // The .rdp file carries a ticket of five minutes; the scripts remove
        // themselves; whatever is left goes after that.
        std::thread::spawn(move || {
            std::thread::sleep(if ok { LAUNCH_FILES_TTL } else { Duration::ZERO });
            for f in files {
                let _ = std::fs::remove_file(f);
            }
        });
    }
    started.map(|_| ())
}

// --------------------------------------------------------------------- run

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run_app() {
    let mut builder = tauri::Builder::default();
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        // One client: a link opened while it runs reaches the running one
        // (the deep-link feature hands it to on_open_url).
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            if let Some(w) = app.get_webview_window("main").or_else(|| app.get_webview_window("settings")) {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }));
    }
    builder
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            get_settings,
            save_settings,
            pick_program,
            check_bastion,
            open_bastion
        ])
        .on_menu_event(|app, e| on_menu(app, e.id().as_ref()))
        .setup(|app| {
            let handle = app.handle().clone();
            let path = app.path().app_config_dir()?.join("config.json");
            let launch_dir = app.path().app_cache_dir()?.join("launch");
            let s = config::load(&path);
            app.manage(State {
                settings: Mutex::new(s.clone()),
                seen: Mutex::new(Vec::new()),
                path,
                launch_dir,
            });
            #[cfg(any(windows, target_os = "linux"))]
            {
                // Installed builds register the scheme; this also covers a
                // client run from where it was unpacked.
                let _ = app.deep_link().register_all();
            }
            let links = handle.clone();
            app.deep_link().on_open_url(move |event| {
                for u in event.urls() {
                    handle_link(links.clone(), u.to_string(), false);
                }
            });
            if let Ok(Some(urls)) = app.deep_link().get_current() {
                for u in urls {
                    handle_link(handle.clone(), u.to_string(), false);
                }
            }
            match s.current_bastion() {
                Some(b) => open_console(&handle, &b.url)?,
                None => open_settings(&handle)?,
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("BastionOS client")
        .run(|_, _| {});
}
