use chrono::Local;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, WindowEvent};
use walkdir::WalkDir;

const MENU_WIDTH: f64 = 236.0;
const MENU_HEIGHT: f64 = 324.0;
const TOAST_WIDTH: f64 = 356.0;
const TOAST_HEIGHT: f64 = 78.0;
/// Files processed inside this window are merged into a single toast.
const BATCH_WINDOW: Duration = Duration::from_millis(1100);

/// Downloads watcher waits until a file/folder stops changing for this long.
const STABLE_WINDOW: Duration = Duration::from_millis(1200);
const READY_POLL: Duration = Duration::from_millis(200);
const FILE_READY_TIMEOUT: Duration = Duration::from_secs(60);
const DIR_READY_TIMEOUT: Duration = Duration::from_secs(180);
/// Soft caps so a pathological folder can never hang the worker for minutes.
const MAX_SCAN_FILES: usize = 25_000;
const MAX_STABILITY_ITEMS: usize = 10_000;

/// Large files scanner threshold (strictly greater than 200 MB) and result cap.
const LARGE_FILE_THRESHOLD: u64 = 200 * 1024 * 1024;
const LARGE_RESULTS_LIMIT: usize = 200;

/// "Sacred" names: never touched, never moved, never scanned into.
const SACRED_NAMES: &[&str] = &[
    "_to_delete",
    "_shortcuts",
    "installers",
    "desktop.ini",
];

/// Anything related to zapret is excluded from the VPN audit.
const ZAPRET_MARKERS: &[&str] = &["zapret", "winws"];

/// Real VPN / proxy clients only (no generic "vpn"/"proxy" noise).
const VPN_KEYWORDS: &[&str] = &[
    "wireguard",
    "wire guard",
    "openvpn",
    "open vpn",
    "amnezia",
    "outline vpn", "outline client",
    "psiphon",
    "windscribe",
    "wind scribe",
    "protonvpn",
    "proton vpn",
    "nekoray",
    "v2ray",
    "hiddify",
    "clash verge", "clash for windows", "clash nyanpasu", "clashx",
    "tunnelbear",
    "tunnel bear",
    "hidemyname",
    "hide my name",
    "cloudflare warp",
    "radmin vpn",
    "hamachi",
    "zerotier",
    "zero tier",
    "tailscale",
    "tail scale",
];

/// Phrases that must never be reported as VPN leftovers (games, PowerToys, vendors, launchers).
const VPN_FALSE_POSITIVES: &[&str] = &[
    "powertoys",
    "power toys",
    "clash of clans",
    "clash royale",
    "clash mini",
    "clash quest",
    "clash of kings",
    "clash of lords",
    "supercell",
    "steam",
    "epic games",
    "riot games",
    "battle.net",
    "gog galaxy",
    "ubisoft",
    "electronic arts",
    "origin games",
    "xbox",
    "nvidia",
    "realtek",
    "microsoft corporation",
    "microsoft windows",
    "windows defender",
    "windows security",
    "opera software",
    "discord inc",
];

/// Noisy system / launcher / game directories skipped while walking user folders for VPN leftovers.
const NOISE_FS_NAMES: &[&str] = &[
    "temp",
    "tmp",
    "packages",
    "microsoft",
    "google",
    "mozilla",
    "crashdumps",
    "d3dscache",
    "npm-cache",
    "pip",
    "pip_cache",
    "connecteddevicesplatform",
    "comms",
    "intel",
    "nvidia",
    "amd",
    "windows",
    "powertoys",
    "steam",
    "steamapps",
    "timberline studio",
    "node_modules",
    "cache",
    "caches",
    "code cache",
    "gpucache",
    "shadercache",
    "epic games",
    "riot games",
    "battle.net",
    "gog galaxy",
    "ubisoft",
    "ubisoft game launcher",
    "origin games",
    "ea games",
    "xboxgames",
    "saved games",
    "games",
    "program files",
    "program files (x86)",
    "programdata",
    "windowsapps",
];

/// System directories never scanned (and never accepted for moves) by the Large Files tab.
const LARGE_SCAN_IGNORED_DIRS: &[&str] = &[
    "windows",
    "appdata",
    "program files",
    "program files (x86)",
    "programdata",
    "$recycle.bin",
    "system volume information",
    "recovery",
    "perflogs",
    "$windows.~bt",
    "$windows.~ws",
    "winsxs",
    "config.msi",
    "msocache",
    "documents and settings",
    "boot",
    "efi",
    ".cargo",
    ".rustup",
    "node_modules",
    "nvidia",
    "discord",
    "telegram desktop",
    "steamlibrary",
];

/// Extensions never reported nor moved by the Large Files tab (packed/system binaries).
const LARGE_SCAN_IGNORED_EXTS: &[&str] = &[".nvph", ".asar", ".pak", ".vpk", ".dll", ".sys"];

/// Critical system files at the drive root, never reported nor moved by the Large Files tab.
const LARGE_SCAN_IGNORED_FILES: &[&str] = &[
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log.tmp",
    "bootmgr",
    "bootnxt",
];

/// Processes whose caches Smart Cache may clean; used to warn before cleaning.
const CACHE_PROCESS_NAMES: &[&str] = &[
    "opera.exe",
    "chrome.exe",
    "msedge.exe",
    "discord.exe",
    "discordptb.exe",
    "discordcanary.exe",
];

// ==============================================================================
// ЯЗЫК ИНТЕРФЕЙСА И CONFIG.JSON
// ==============================================================================
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    En,
    Ru,
}

impl Lang {
    fn from_code(code: &str) -> Self {
        if code.trim().eq_ignore_ascii_case("ru") {
            Lang::Ru
        } else {
            Lang::En
        }
    }

    fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Ru => "ru",
        }
    }
}

/// Picks the English or Russian variant of a backend-generated string.
fn pick(lang: Lang, en: String, ru: String) -> String {
    match lang {
        Lang::En => en,
        Lang::Ru => ru,
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct AppConfig {
    language: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            language: "en".to_string(),
        }
    }
}

fn normalize_config(mut cfg: AppConfig) -> AppConfig {
    cfg.language = Lang::from_code(&cfg.language).code().to_string();
    cfg
}

fn load_config(paths: &Paths) -> AppConfig {
    fs::read_to_string(&paths.config_file)
        .ok()
        .and_then(|s| serde_json::from_str::<AppConfig>(&s).ok())
        .map(normalize_config)
        .unwrap_or_default()
}

fn save_config(paths: &Paths, cfg: &AppConfig) -> Result<(), String> {
    fs::create_dir_all(&paths.shared_dir).map_err(|e| format!("Cannot create _shared dir: {}", e))?;
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Cannot serialize config: {}", e))?;
    fs::write(&paths.config_file, json).map_err(|e| format!("Cannot write config.json: {}", e))
}

// ==============================================================================
// ПРАВИЛА ПУТЕЙ И ЗАЩИТА ("СВЯТЫНИ")
// ==============================================================================
fn is_sacred_name(name: &str) -> bool {
    let n = name.trim().to_lowercase();
    SACRED_NAMES.contains(&n.as_str())
}

fn is_sacred_path(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(s) => s.to_str().map(is_sacred_name).unwrap_or(false),
        _ => false,
    })
}

fn is_zapret_related(value: &str) -> bool {
    let v = value.to_lowercase();
    ZAPRET_MARKERS.iter().any(|m| v.contains(m))
}

// ==============================================================================
// ИСКЛЮЧЕНИЯ ПОЛЬЗОВАТЕЛЯ (exclusions.json)
// ==============================================================================
/// User-defined path exclusions shared by all modules.
static EXCLUSIONS: once_cell::sync::Lazy<Mutex<Vec<String>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(Vec::new()));

/// Trim, drop trailing separators, lowercase — canonical form for comparison.
fn normalize_excl(raw: &str) -> String {
    let mut s = raw.trim().trim_end_matches(['/', '\\']).to_lowercase();
    if s.is_empty() {
        return s;
    }
    // Strip \\?\ prefix used by long-path APIs.
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    s
}

fn load_exclusions(app: &AppHandle) {
    let paths = Paths::get();
    if !paths.exclusions_file.exists() {
        if let Ok(legacy_dir) = app.path().app_config_dir() {
            let legacy_file = legacy_dir.join("exclusions.json");
            if legacy_file.exists() {
                let _ = fs::create_dir_all(&paths.shared_dir);
                let _ = fs::copy(&legacy_file, &paths.exclusions_file);
            }
        }
    }
    let Ok(text) = fs::read_to_string(&paths.exclusions_file) else {
        return;
    };
    if let Ok(list) = serde_json::from_str::<Vec<String>>(&text) {
        let mut guard = EXCLUSIONS.lock().unwrap();
        *guard = list
            .iter()
            .map(|s| normalize_excl(s))
            .filter(|s| !s.is_empty())
            .collect();
        guard.dedup();
    }
}

fn save_exclusions(_app: &AppHandle) -> Result<(), String> {
    let paths = Paths::get();
    fs::create_dir_all(&paths.shared_dir)
        .map_err(|e| format!("Cannot create _shared dir: {}", e))?;
    let list = EXCLUSIONS.lock().unwrap().clone();
    let json = serde_json::to_string_pretty(&list)
        .map_err(|e| format!("Cannot serialize exclusions: {}", e))?;
    fs::write(&paths.exclusions_file, json)
        .map_err(|e| format!("Cannot write exclusions.json: {}", e))
}

/// Single source of truth: is this path covered by a user exclusion?
/// Matches the excluded entry itself and everything inside an excluded folder.
fn is_excluded(path: &Path) -> bool {
    let target = normalize_excl(&path.to_string_lossy());
    if target.is_empty() {
        return false;
    }
    let guard = EXCLUSIONS.lock().unwrap();
    guard.iter().any(|ex| {
        if ex.is_empty() {
            return false;
        }
        target == *ex || target.starts_with(&format!("{}\\", ex)) || target.starts_with(&format!("{}/", ex))
    })
}

#[derive(Serialize)]
struct ModuleManifest {
    id: String,
    name: String,
    version: String,
    author: String,
    description: String,
    exe_path: String,
    supports_hub: bool,
}

struct Paths {
    home: PathBuf,
    desktop: PathBuf,
    downloads: PathBuf,
    pictures: PathBuf,
    videos: PathBuf,
    music: PathBuf,
    documents: PathBuf,
    quarantine: PathBuf,
    shortcuts: PathBuf,
    installers: PathBuf,
    suite_root: PathBuf,
    shared_dir: PathBuf,
    module_dir: PathBuf,
    data_dir: PathBuf,
    log_file: PathBuf,
    config_file: PathBuf,
    exclusions_file: PathBuf,
    manifest_file: PathBuf,
    startup_bat: PathBuf,
}

impl Paths {
    fn get() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("C:\\"));
        let desktop = dirs::desktop_dir().unwrap_or_else(|| home.join("Desktop"));
        let downloads = dirs::download_dir().unwrap_or_else(|| home.join("Downloads"));
        let pictures = dirs::picture_dir().unwrap_or_else(|| home.join("Pictures"));
        let videos = dirs::video_dir().unwrap_or_else(|| home.join("Videos"));
        let music = dirs::audio_dir().unwrap_or_else(|| home.join("Music"));
        let documents = dirs::document_dir()
            .unwrap_or_else(|| home.join("Documents"))
            .join("My_Docs");

        let quarantine = desktop.join("_To_Delete");
        let shortcuts = desktop.join("_Shortcuts");
        let installers = downloads.join("Installers");

        let local_base = dirs::data_local_dir().unwrap_or_else(|| home.join("AppData\\Local"));
        let suite_root = local_base.join("Bento");
        let shared_dir = suite_root.join("_shared");
        let module_dir = suite_root.join("bento-cleaner");
        let data_dir = module_dir.join("data");

        let log_file = data_dir.join("history.log");
        let config_file = shared_dir.join("settings.json");
        let exclusions_file = shared_dir.join("exclusions.json");
        let manifest_file = module_dir.join("manifest.json");

        let appdata = std::env::var("APPDATA").unwrap_or_default();
        let startup_bat = PathBuf::from(appdata)
            .join("Microsoft\\Windows\\Start Menu\\Programs\\Startup\\BentoCleaner.bat");

        Self {
            home,
            desktop,
            downloads,
            pictures,
            videos,
            music,
            documents,
            quarantine,
            shortcuts,
            installers,
            suite_root,
            shared_dir,
            module_dir,
            data_dir,
            log_file,
            config_file,
            exclusions_file,
            manifest_file,
            startup_bat,
        }
    }
}

fn ensure_bento_layout(paths: &Paths) {
    let _ = fs::create_dir_all(&paths.suite_root);
    let _ = fs::create_dir_all(&paths.shared_dir);
    let _ = fs::create_dir_all(&paths.module_dir);
    let _ = fs::create_dir_all(&paths.data_dir);
    let _ = fs::create_dir_all(&paths.downloads);
    let _ = fs::create_dir_all(&paths.quarantine);
    let _ = fs::create_dir_all(&paths.shortcuts);

    if !paths.config_file.exists() {
        let _ = save_config(paths, &AppConfig::default());
    }

    let exe_str = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let manifest = ModuleManifest {
        id: "bento-cleaner".to_string(),
        name: "Bento Cleaner".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        author: "OwenPers".to_string(),
        description: "Smart Downloads Autopilot, Desktop Sweep & Cache Cleaner".to_string(),
        exe_path: exe_str,
        supports_hub: true,
    };
    if let Ok(json) = serde_json::to_string_pretty(&manifest) {
        let _ = fs::write(&paths.manifest_file, json);
    }
}

fn log_action(paths: &Paths, msg: &str) {
    let _ = fs::create_dir_all(&paths.data_dir);
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.log_file)
    {
        let _ = writeln!(file, "[{}] {}", ts, msg);
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    let units = ["KB", "MB", "GB", "TB"];
    let mut value = bytes as f64 / 1024.0;
    let mut idx = 0usize;
    while value >= 1024.0 && idx < units.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    format!("{:.1} {}", value, units[idx])
}

// ==============================================================================
// СОСТОЯНИЕ И ТОСТЫ
// ==============================================================================
#[derive(Clone, Serialize)]
struct ToastPayload {
    kind: String,
    title: String,
    subtitle: String,
    target_path: String,
    accent: String,
}

#[derive(Clone, Serialize)]
struct AppStatusDto {
    paused: bool,
    undo_name: Option<String>,
    quarantine_count: usize,
    autostart: bool,
}

struct AppState {
    paused: bool,
    lang: Lang,
    history: Vec<(PathBuf, PathBuf)>,
    recently_handled: HashMap<PathBuf, Instant>,
}

impl AppState {
    fn new(lang: Lang) -> Self {
        Self {
            paused: false,
            lang,
            history: Vec::new(),
            recently_handled: HashMap::new(),
        }
    }
}

fn app_lang(app: &AppHandle) -> Lang {
    app.state::<Mutex<AppState>>()
        .lock()
        .map(|g| g.lang)
        .unwrap_or(Lang::En)
}

struct ProcessedItem {
    kind: &'static str,
    title: String,
    subtitle: String,
    target: PathBuf,
    accent: &'static str,
}

fn send_toast(
    app: &AppHandle,
    kind: &str,
    title: &str,
    subtitle: &str,
    target: &Path,
    accent: &str,
) {
    if let Some(toast_win) = app.get_webview_window("toast") {
        if let Ok(Some(monitor)) = toast_win.primary_monitor() {
            let size = monitor.size();
            let origin = monitor.position();
            let scale = monitor.scale_factor();
            let w = (TOAST_WIDTH * scale) as i32;
            let h = (TOAST_HEIGHT * scale) as i32;
            let x = origin.x + size.width as i32 - w - (18.0 * scale) as i32;
            let y = origin.y + size.height as i32 - h - (54.0 * scale) as i32;
            let _ = toast_win.set_position(PhysicalPosition::new(x, y));
        }
        let payload = ToastPayload {
            kind: kind.to_string(),
            title: title.to_string(),
            subtitle: subtitle.to_string(),
            target_path: target.to_string_lossy().to_string(),
            accent: accent.to_string(),
        };
        // Не всплываем поверх полноэкранных игр (QUNS_RUNNING_D3D_FULL_SCREEN = 3, QUNS_PRESENTATION_MODE = 4)
        #[link(name = "shell32")]
        extern "system" {
            fn SHQueryUserNotificationState(pquns: *mut i32) -> i32;
        }
        let mut quns: i32 = 0;
        let in_fullscreen_game = unsafe { SHQueryUserNotificationState(&mut quns) == 0 && (quns == 3 || quns == 4) };
        if !in_fullscreen_game {
            let _ = toast_win.show();
            let _ = app.emit_to("toast", "show-toast", payload);
        }
    }
}

// ==============================================================================
// ФАЙЛОВЫЕ ОПЕРАЦИИ
// ==============================================================================
fn file_sha256(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Waits until a file stops growing/changing for `STABLE_WINDOW` (1.2 s) and can be opened.
fn wait_until_file_ready(path: &Path) -> bool {
    let start = Instant::now();
    let mut last: Option<(u64, Option<SystemTime>)> = None;
    let mut last_change = Instant::now();
    while start.elapsed() < FILE_READY_TIMEOUT {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        let sig = (meta.len(), meta.modified().ok());
        // The file is still exclusively locked by the writing process.
        if File::open(path).is_err() {
            last = None;
            last_change = Instant::now();
            thread::sleep(READY_POLL);
            continue;
        }
        match last {
            Some(prev) if prev == sig => {
                if last_change.elapsed() >= STABLE_WINDOW {
                    return true;
                }
            }
            _ => {
                last = Some(sig);
                last_change = Instant::now();
            }
        }
        thread::sleep(READY_POLL);
    }
    false
}

/// Returns (total bytes, number of files + folders) for a directory tree.
fn dir_signature(path: &Path) -> Option<(u64, usize)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let mut bytes = 0u64;
    let mut items = 0usize;
    for entry in WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !e.file_type().is_symlink())
    {
        let Ok(entry) = entry else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        items += 1;
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                bytes = bytes.saturating_add(meta.len());
            }
        }
        if items >= MAX_STABILITY_ITEMS {
            break;
        }
    }
    Some((bytes, items))
}

/// Waits until total size and item count of a folder stay unchanged for `STABLE_WINDOW`.
fn wait_until_folder_ready(path: &Path) -> bool {
    let start = Instant::now();
    let Some(mut last) = dir_signature(path) else {
        return false;
    };
    let mut last_change = Instant::now();
    while start.elapsed() < DIR_READY_TIMEOUT {
        thread::sleep(Duration::from_millis(450));
        let Some(cur) = dir_signature(path) else {
            return false;
        };
        if cur != last {
            last = cur;
            last_change = Instant::now();
        } else if last_change.elapsed() >= STABLE_WINDOW {
            return true;
        }
    }
    false
}

fn wait_until_ready(path: &Path, is_dir: bool) -> bool {
    if is_dir {
        wait_until_folder_ready(path)
    } else {
        wait_until_file_ready(path)
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else {
            fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

fn unique_dest_path(dest_dir: &Path, file_name: &str, is_dir: bool) -> PathBuf {
    let mut counter = 2usize;
    if is_dir {
        loop {
            let candidate = dest_dir.join(format!("{}_{}", file_name, counter));
            if !candidate.exists() {
                return candidate;
            }
            counter += 1;
        }
    }
    let path = Path::new(file_name);
    let stem = path
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    loop {
        let candidate = dest_dir.join(format!("{}_{}{}", stem, counter, ext));
        if !candidate.exists() {
            return candidate;
        }
        counter += 1;
    }
}

fn safe_move(
    paths: &Paths,
    state_mutex: &Mutex<AppState>,
    src: &Path,
    dest_dir: &Path,
    new_name: Option<&str>,
    record_undo: bool,
) -> Option<PathBuf> {
    if is_excluded(src) {
        return None;
    }
    let _ = fs::create_dir_all(dest_dir);
    let file_name = new_name.map(String::from).unwrap_or_else(|| {
        src.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string()
    });
    if file_name.trim().is_empty() {
        return None;
    }
    let mut dest_path = dest_dir.join(&file_name);
    let orig_src = src.to_path_buf();
    let src_is_dir = src.is_dir();

    if dest_path.exists() {
        if dest_path.is_file() && src.is_file() {
            let same_content = matches!(
                (file_sha256(src), file_sha256(&dest_path)),
                (Some(a), Some(b)) if a == b
            );
            if same_content {
                let _ = fs::create_dir_all(&paths.quarantine);
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let dup_name = format!("DUP_{}_{}", ts, file_name);
                let mut q_path = paths.quarantine.join(&dup_name);
                if q_path.exists() {
                    q_path = unique_dest_path(&paths.quarantine, &dup_name, false);
                }
                if fs::rename(src, &q_path).is_err() {
                    if fs::copy(src, &q_path).is_err() {
                        return None;
                    }
                    let _ = fs::remove_file(src);
                }
                if record_undo {
                    if let Ok(mut st) = state_mutex.lock() {
                        st.history.push((q_path.clone(), orig_src));
                    }
                }
                log_action(paths, &format!("DUPLICATE: {} -> {:?}", file_name, q_path));
                return Some(q_path);
            }
        }
        dest_path = unique_dest_path(dest_dir, &file_name, src_is_dir);
    }

    if fs::rename(src, &dest_path).is_err() {
        if src_is_dir {
            if copy_dir_recursive(src, &dest_path).is_err() {
                let _ = fs::remove_dir_all(&dest_path);
                return None;
            }
            let _ = fs::remove_dir_all(src);
        } else {
            if fs::copy(src, &dest_path).is_err() {
                let _ = fs::remove_file(&dest_path);
                return None;
            }
            let _ = fs::remove_file(src);
        }
    }

    if record_undo {
        if let Ok(mut st) = state_mutex.lock() {
            st.history.push((dest_path.clone(), orig_src));
        }
    }
    log_action(paths, &format!("MOVED: {} -> {:?}", file_name, dest_path));
    Some(dest_path)
}

// ==============================================================================
// УМНАЯ СОРТИРОВКА ПАПОК ПО СОДЕРЖИМОМУ
// ==============================================================================
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum FolderCategory {
    Images,
    Videos,
    Audio,
    Documents,
    Code,
    Archives,
    Junk,
}

impl FolderCategory {
    const KNOWN: [FolderCategory; 6] = [
        FolderCategory::Images,
        FolderCategory::Videos,
        FolderCategory::Audio,
        FolderCategory::Documents,
        FolderCategory::Code,
        FolderCategory::Archives,
    ];

    /// Frontend icon / item kind.
    fn kind(self) -> &'static str {
        match self {
            FolderCategory::Images => "img",
            FolderCategory::Videos => "vid",
            FolderCategory::Audio => "aud",
            FolderCategory::Documents => "doc",
            FolderCategory::Code => "code",
            FolderCategory::Archives => "archive",
            FolderCategory::Junk => "junk",
        }
    }

    /// English-only prefix used in generated on-disk folder names.
    fn name_en(self) -> &'static str {
        match self {
            FolderCategory::Images => "Photos",
            FolderCategory::Videos => "Videos",
            FolderCategory::Audio => "Music",
            FolderCategory::Documents => "Documents",
            FolderCategory::Code => "Code",
            FolderCategory::Archives => "Archives",
            FolderCategory::Junk => "Junk",
        }
    }

    fn accent(self) -> &'static str {
        match self {
            FolderCategory::Images => "#BB9AF7",
            FolderCategory::Videos => "#F7768E",
            FolderCategory::Audio => "#E0AF68",
            FolderCategory::Documents => "#7AA2F7",
            FolderCategory::Code => "#41A6B5",
            FolderCategory::Archives => "#7DCFFF",
            FolderCategory::Junk => "#E0AF68",
        }
    }

    /// Relative destination shown in the UI (on-disk folder names stay English).
    fn target_rel(self) -> &'static str {
        match self {
            FolderCategory::Images => "Pictures/Albums",
            FolderCategory::Videos => "Videos/Clips",
            FolderCategory::Audio => "Music/Packs",
            FolderCategory::Documents => "My_Docs/Study",
            FolderCategory::Code => "My_Docs/Texts_Code",
            FolderCategory::Archives => "My_Docs/Archives_&_Mods",
            FolderCategory::Junk => "_To_Delete",
        }
    }

    /// Toast subtitle path.
    fn subtitle(self) -> &'static str {
        match self {
            FolderCategory::Images => "Pictures › Albums",
            FolderCategory::Videos => "Videos › Clips",
            FolderCategory::Audio => "Music › Packs",
            FolderCategory::Documents => "My_Docs › Study",
            FolderCategory::Code => "My_Docs › Texts_Code",
            FolderCategory::Archives => "My_Docs › Archives_&_Mods",
            FolderCategory::Junk => "Desktop › _To_Delete",
        }
    }

    fn destination(self, paths: &Paths) -> PathBuf {
        match self {
            FolderCategory::Images => paths.pictures.join("Albums"),
            FolderCategory::Videos => paths.videos.join("Clips"),
            FolderCategory::Audio => paths.music.join("Packs"),
            FolderCategory::Documents => paths.documents.join("Study"),
            FolderCategory::Code => paths.documents.join("Texts_Code"),
            FolderCategory::Archives => paths.documents.join("Archives_&_Mods"),
            FolderCategory::Junk => paths.quarantine.clone(),
        }
    }

    fn index(self) -> Option<usize> {
        match self {
            FolderCategory::Images => Some(0),
            FolderCategory::Videos => Some(1),
            FolderCategory::Audio => Some(2),
            FolderCategory::Documents => Some(3),
            FolderCategory::Code => Some(4),
            FolderCategory::Archives => Some(5),
            FolderCategory::Junk => None,
        }
    }
}

fn folder_file_category(ext: &str) -> Option<FolderCategory> {
    match ext {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "svg" | "webp" | "avif" | "tif" | "tiff"
        | "heic" | "heif" | "ico" | "psd" | "raw" => Some(FolderCategory::Images),
        "mp4" | "mkv" | "mov" | "avi" | "flv" | "wmv" | "webm" | "m4v" | "mpg" | "mpeg"
        | "3gp" | "mts" | "m2ts" => Some(FolderCategory::Videos),
        "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" | "opus" | "wma" | "aiff" | "mid"
        | "midi" => Some(FolderCategory::Audio),
        "pdf" | "docx" | "pptx" | "xlsx" | "doc" | "ppt" | "xls" | "rtf" | "odt" | "ods"
        | "odp" | "epub" | "fb2" | "djvu" => Some(FolderCategory::Documents),
        "txt" | "md" | "markdown" | "py" | "js" | "jsx" | "ts" | "tsx" | "rs" | "json"
        | "toml" | "yaml" | "yml" | "xml" | "html" | "htm" | "css" | "scss" | "less" | "csv"
        | "tsv" | "sh" | "bat" | "cmd" | "ps1" | "c" | "h" | "cpp" | "hpp" | "cs" | "java"
        | "kt" | "go" | "rb" | "php" | "sql" | "lua" | "ini" | "cfg" | "conf" | "log"
        | "env" | "gitignore" => Some(FolderCategory::Code),
        "jar" | "zip" | "rar" | "7z" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "cab"
        | "apk" | "xapk" => Some(FolderCategory::Archives),
        _ => None,
    }
}

struct FolderScan {
    category: FolderCategory,
    files: usize,
    total_bytes: u64,
    largest: Option<(PathBuf, u64)>,
}

/// Scans a folder up to 2 levels deep, ignoring sacred names and symlinks.
fn scan_folder_contents(dir: &Path) -> FolderScan {
    let mut counts = [0usize; 6];
    let mut bytes_by = [0u64; 6];
    let mut files = 0usize;
    let mut total_bytes = 0u64;
    let mut largest: Option<(PathBuf, u64)> = None;
    let mut visited = 0usize;

    let walker = WalkDir::new(dir)
        .min_depth(1)
        .max_depth(2)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            !is_sacred_name(&name) && !e.file_type().is_symlink()
        });

    for entry in walker {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        visited += 1;
        if visited > MAX_SCAN_FILES {
            break;
        }
        let name = entry.file_name().to_string_lossy().to_lowercase();
        let ext = Path::new(&name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_string();
        if ["crdownload", "part", "bentopart", "tmp", "opdownload", "download"].contains(&ext.as_str()) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let size = meta.len();
        files += 1;
        total_bytes = total_bytes.saturating_add(size);
        if largest.as_ref().map(|(_, s)| size > *s).unwrap_or(true) {
            largest = Some((entry.path().to_path_buf(), size));
        }
        if let Some(cat) = folder_file_category(&ext) {
            if let Some(i) = cat.index() {
                counts[i] += 1;
                bytes_by[i] = bytes_by[i].saturating_add(size);
            }
        }
    }

    let mut best: Option<(FolderCategory, usize, u64)> = None;
    for cat in FolderCategory::KNOWN {
        if let Some(i) = cat.index() {
            let c = counts[i];
            if c == 0 {
                continue;
            }
            let b = bytes_by[i];
            let better = match best {
                None => true,
                Some((_, bc, bb)) => c > bc || (c == bc && b > bb),
            };
            if better {
                best = Some((cat, c, b));
            }
        }
    }
    let category = best.map(|(c, _, _)| c).unwrap_or(FolderCategory::Junk);
    FolderScan {
        category,
        files,
        total_bytes,
        largest,
    }
}

fn is_reserved_device_name(name: &str) -> bool {
    let base = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Builds a safe, human-readable name from the largest file inside a folder.
fn clean_file_stem(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_string_lossy();
    let mut out = String::new();
    let mut depth = 0i32;
    for ch in stem.chars() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            _ if depth > 0 => {}
            '_' | '.' => out.push(' '),
            c if c.is_alphanumeric() || c == '-' || c == ' ' => out.push(c),
            _ => out.push(' '),
        }
    }
    let collapsed = out.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim_matches(|c: char| c == '-' || c == ' ' || c == '.').to_string();
    let limited: String = trimmed.chars().take(60).collect::<String>().trim().to_string();
    // On-disk folder names must be English-only (ASCII Latin), so non-ASCII
    // stems fall back to the generated `<Category>_<Date>_<Count>items` name.
    if limited.chars().count() < 2
        || !limited.chars().any(|c| c.is_ascii_alphabetic())
        || !limited.is_ascii()
        || is_reserved_device_name(&limited)
    {
        return None;
    }
    Some(limited)
}

/// Template / junk folder names that should be renamed by content.
fn is_template_folder_name(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    if lower.is_empty() {
        return true;
    }
    let markers = ["новая папка", "new folder", "untitled", "download", "temp"];
    if markers.iter().any(|m| lower.contains(m)) {
        return true;
    }
    // Only digits / punctuation / symbols, no letters at all.
    !lower.chars().any(|c| c.is_alphabetic())
}

struct FolderPlan {
    category: FolderCategory,
    total_bytes: u64,
    new_name: Option<String>,
}

/// Decides where a folder goes and (for template names) what it should be called.
fn plan_folder(path: &Path) -> Option<FolderPlan> {
    let name = path.file_name()?.to_string_lossy().to_string();
    if name.is_empty() || is_sacred_name(&name) || is_sacred_path(path) || !path.is_dir() {
        return None;
    }
    let scan = scan_folder_contents(path);
    let new_name = if is_template_folder_name(&name) {
        let from_file = scan.largest.as_ref().and_then(|(p, size)| {
            if *size > 0 {
                clean_file_stem(p)
            } else {
                None
            }
        });
        Some(from_file.unwrap_or_else(|| {
            format!(
                "{}_{}_{}items",
                scan.category.name_en(),
                Local::now().format("%Y-%m-%d"),
                scan.files
            )
        }))
    } else {
        None
    };
    Some(FolderPlan {
        category: scan.category,
        total_bytes: scan.total_bytes,
        new_name,
    })
}

// ==============================================================================
// АВТОПИЛОТ ЗАГРУЗОК: ОДИН WORKER-ПОТОК + ОЧЕРЕДЬ С ДЕДУПЛИКАЦИЕЙ
// ==============================================================================
fn is_download_candidate_name(name: &str) -> bool {
    if is_sacred_name(name) {
        return false;
    }
    if name.to_uppercase().contains("KEEP") {
        return false;
    }
    true
}

fn is_eligible_download_entry(path: &Path, downloads: &Path) -> bool {
    if path.parent() != Some(downloads) {
        return false;
    }
    if is_excluded(path) {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !is_download_candidate_name(name) {
        return false;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            !meta.file_type().is_symlink() && (meta.is_file() || meta.is_dir())
        }
        Err(_) => false,
    }
}

/// Routes a fully downloaded regular file into its destination folder.
fn sort_download_file(
    paths: &Paths,
    state_mutex: &Mutex<AppState>,
    filepath: &Path,
    lang: Lang,
) -> Option<ProcessedItem> {
    let ext = filepath
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    let name = filepath
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let name_lower = name.to_lowercase();
    let stem = filepath
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    // 1. WebP / AVIF -> PNG (Pictures/Converted)
    if ext == "webp" || ext == "avif" {
        if let Ok(img) = image::open(filepath) {
            let _ = fs::create_dir_all(&paths.data_dir);
            let out_dir = paths.pictures.join("Converted");
            let png_name = format!("{}.png", stem);
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let tmp_png = paths
                .data_dir
                .join(format!("tmp_convert_{}_{}.png", ts, stem));
            if img.save(&tmp_png).is_ok() {
                if let Some(final_png) = safe_move(
                    paths,
                    state_mutex,
                    &tmp_png,
                    &out_dir,
                    Some(&png_name),
                    false,
                ) {
                    let orig_q = format!("ORIG_{}", name);
                    safe_move(
                        paths,
                        state_mutex,
                        filepath,
                        &paths.quarantine,
                        Some(&orig_q),
                        true,
                    );
                    return Some(ProcessedItem {
                        kind: "img",
                        title: pick(
                            lang,
                            format!("Converted: {}", png_name),
                            format!("Конвертировано: {}", png_name),
                        ),
                        subtitle: "Pictures › Converted".to_string(),
                        target: final_png,
                        accent: "#73DACA",
                    });
                }
                let _ = fs::remove_file(&tmp_png);
            }
        }
        return None;
    }

    // 2. Картинки (Pictures/Screenshots, Pictures/Photos)
    if ["jpg", "jpeg", "png", "gif", "bmp", "svg"].contains(&ext.as_str()) {
        let is_screen = ["screenshot", "screen", "snip", "снимок", "скрин", "scr_"]
            .iter()
            .any(|k| name_lower.contains(k));
        let sub = if is_screen { "Screenshots" } else { "Photos" };
        if let Some(final_path) = safe_move(
            paths,
            state_mutex,
            filepath,
            &paths.pictures.join(sub),
            None,
            true,
        ) {
            return Some(ProcessedItem {
                kind: "img",
                title: name,
                subtitle: format!("Pictures › {}", sub),
                target: final_path,
                accent: "#BB9AF7",
            });
        }
    }
    // 3. Видео (Videos/Clips)
    if ["mp4", "mkv", "mov", "avi", "flv", "wmv", "webm"].contains(&ext.as_str()) {
        if let Some(final_path) = safe_move(
            paths,
            state_mutex,
            filepath,
            &paths.videos.join("Clips"),
            None,
            true,
        ) {
            return Some(ProcessedItem {
                kind: "vid",
                title: name,
                subtitle: "Videos › Clips".to_string(),
                target: final_path,
                accent: "#F7768E",
            });
        }
    }
    // 4. Аудио (Music/Tracks, Music/Samples)
    if ["mp3", "wav", "flac", "ogg", "m4a", "aac"].contains(&ext.as_str()) {
        let is_short = fs::metadata(filepath)
            .map(|m| m.len() < 1_200_000)
            .unwrap_or(false);
        let sub = if is_short { "Samples" } else { "Tracks" };
        if let Some(final_path) = safe_move(
            paths,
            state_mutex,
            filepath,
            &paths.music.join(sub),
            None,
            true,
        ) {
            return Some(ProcessedItem {
                kind: "aud",
                title: name,
                subtitle: format!("Music › {}", sub),
                target: final_path,
                accent: "#E0AF68",
            });
        }
    }
    // 5. ZIP -> распаковка в Documents/My_Docs/Archives_Extracted (кроме крупных модов/прошивок с бинарниками)
    if ext == "zip" {
        if let Ok(file) = File::open(filepath) {
            if let Ok(mut archive) = zip::ZipArchive::new(file) {
                let mut should_extract = archive.len() <= 30;
                if should_extract {
                    let mut total_unpacked: u64 = 0;
                    for i in 0..archive.len() {
                        if let Ok(entry) = archive.by_index_raw(i) {
                            total_unpacked = total_unpacked.saturating_add(entry.size());
                            if total_unpacked > 500 * 1024 * 1024 {
                                should_extract = false;
                                break;
                            }
                            let entry_lower = entry.name().to_lowercase();
                            if [".exe", ".dll", ".msi", ".iso", ".sys", ".jar", ".apk"]
                                .iter()
                                .any(|bin_ext| entry_lower.ends_with(bin_ext))
                            {
                                should_extract = false;
                                break;
                            }
                        }
                    }
                }
                if should_extract {
                    let base = paths.documents.join("Archives_Extracted");
                    let _ = fs::create_dir_all(&base);
                    let mut extract_root = base.join(&stem);
                    let mut idx = 2usize;
                    while extract_root.exists() {
                        extract_root = base.join(format!("{}_{}", stem, idx));
                        idx += 1;
                    }
                    if archive.extract(&extract_root).is_ok() {
                        let arch_q = format!("ARCHIVE_{}", name);
                        safe_move(
                            paths,
                            state_mutex,
                            filepath,
                            &paths.quarantine,
                            Some(&arch_q),
                            true,
                        );
                        return Some(ProcessedItem {
                            kind: "zip",
                            title: pick(
                                lang,
                                format!("Extracted: {}", stem),
                                format!("Распаковано: {}", stem),
                            ),
                            subtitle: "My_Docs › Archives_Extracted".to_string(),
                            target: extract_root,
                            accent: "#7DCFFF",
                        });
                    }
                    let _ = fs::remove_dir_all(&extract_root);
                }
            }
        }
    }
    // 6. Другие архивы (и нераспакованные ZIP) -> My_Docs/Archives_Packed
    if ["zip", "rar", "7z", "tar", "gz"].contains(&ext.as_str()) {
        if let Some(final_path) = safe_move(
            paths,
            state_mutex,
            filepath,
            &paths.documents.join("Archives_Packed"),
            None,
            true,
        ) {
            return Some(ProcessedItem {
                kind: "zip",
                title: name,
                subtitle: "My_Docs › Archives_Packed".to_string(),
                target: final_path,
                accent: "#7DCFFF",
            });
        }
    }
    // 7. Документы -> My_Docs/Study или My_Docs/General
    if [
        "pdf", "docx", "doc", "xlsx", "xls", "pptx", "epub", "fb2", "rtf", "odt",
    ]
    .contains(&ext.as_str())
    {
        let study_kw = [
            "study",
            "lecture",
            "homework",
            "notes",
            "course",
            "exam",
            "реферат",
            "лаба",
            "лаборатор",
            "лекция",
            "билет",
            "конспект",
            "курс",
            "учеб",
            "дз",
        ];
        let is_study = study_kw.iter().any(|k| name_lower.contains(k));
        let sub = if is_study { "Study" } else { "General" };
        if let Some(final_path) = safe_move(
            paths,
            state_mutex,
            filepath,
            &paths.documents.join(sub),
            None,
            true,
        ) {
            return Some(ProcessedItem {
                kind: "doc",
                title: name,
                subtitle: format!("My_Docs › {}", sub),
                target: final_path,
                accent: "#7AA2F7",
            });
        }
    }
    // 8. Код и тексты -> My_Docs/Texts_Code
    if [
        "txt", "md", "py", "js", "ts", "tsx", "rs", "json", "toml", "yaml", "yml", "xml", "html",
        "css", "csv", "sh", "bat", "ps1",
    ]
    .contains(&ext.as_str())
    {
        if let Some(final_path) = safe_move(
            paths,
            state_mutex,
            filepath,
            &paths.documents.join("Texts_Code"),
            None,
            true,
        ) {
            return Some(ProcessedItem {
                kind: "code",
                title: name,
                subtitle: "My_Docs › Texts_Code".to_string(),
                target: final_path,
                accent: "#41A6B5",
            });
        }
    }
    // 9. Установщики -> Downloads/Installers
    if ["exe", "msi", "msix", "appx", "iso", "torrent"].contains(&ext.as_str()) {
        if let Some(final_path) = safe_move(
            paths,
            state_mutex,
            filepath,
            &paths.installers,
            None,
            true,
        ) {
            return Some(ProcessedItem {
                kind: "app",
                title: name,
                subtitle: "Downloads › Installers".to_string(),
                target: final_path,
                accent: "#7AA2F7",
            });
        }
    }
    None
}

/// Processes a single new entry in Downloads: regular files and ordinary folders.
fn process_download_entry(app: &AppHandle, filepath: &Path) -> Option<ProcessedItem> {
    let paths = Paths::get();
    let state_mutex = app.state::<Mutex<AppState>>();
    let lang = app_lang(app);

    let meta = fs::symlink_metadata(filepath).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if is_excluded(filepath) {
        return None;
    }
    let is_dir = meta.is_dir();
    if !is_dir && !meta.is_file() {
        return None;
    }
    if filepath.parent() != Some(paths.downloads.as_path()) {
        return None;
    }
    let name = filepath.file_name()?.to_string_lossy().to_string();
    if !is_download_candidate_name(&name) {
        return None;
    }

    let ext = filepath
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if !is_dir && ["crdownload", "part", "bentopart", "tmp", "opdownload", "download", "ini"].contains(&ext.as_str())
    {
        return None;
    }

    {
        let mut st = state_mutex.lock().ok()?;
        if st.paused {
            return None;
        }
        if st.recently_handled.len() > 512 {
            st.recently_handled
                .retain(|_, t| t.elapsed() < Duration::from_secs(120));
        }
        if let Some(last) = st.recently_handled.get(filepath) {
            if last.elapsed() < Duration::from_secs(4) {
                return None;
            }
        }
        st.recently_handled
            .insert(filepath.to_path_buf(), Instant::now());
    }

    if !wait_until_ready(filepath, is_dir) {
        return None;
    }

    // Respect a pause toggled while the transfer was settling.
    {
        let st = state_mutex.lock().ok()?;
        if st.paused {
            return None;
        }
    }

    if is_dir {
        if !filepath.is_dir() || is_sacred_path(filepath) {
            return None;
        }
        let plan = plan_folder(filepath)?;
        let dest_dir = plan.category.destination(&paths);
        let final_path = safe_move(
            &paths,
            &state_mutex,
            filepath,
            &dest_dir,
            plan.new_name.as_deref(),
            true,
        )?;
        let title = match &plan.new_name {
            Some(new_name) if *new_name != name => format!("{} → {}", name, new_name),
            _ => name,
        };
        return Some(ProcessedItem {
            kind: plan.category.kind(),
            title,
            subtitle: plan.category.subtitle().to_string(),
            target: final_path,
            accent: plan.category.accent(),
        });
    }

    sort_download_file(&paths, &state_mutex, filepath, lang)
}

/// Show one toast for a single processed item, or one grouped toast for a batch
/// of items processed within `BATCH_WINDOW` (1.1 s).
fn flush_toast_batch(app: &AppHandle, items: Vec<ProcessedItem>) {
    let lang = app_lang(app);
    match items.len() {
        0 => {}
        1 => {
            let item = &items[0];
            send_toast(
                app,
                item.kind,
                &item.title,
                &item.subtitle,
                &item.target,
                item.accent,
            );
        }
        count => {
            let mut destinations: HashSet<String> = HashSet::new();
            for item in &items {
                destinations.insert(item.subtitle.clone());
            }
            let (subtitle, target) = if destinations.len() == 1 {
                let target = items[0]
                    .target
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| Paths::get().downloads);
                (items[0].subtitle.clone(), target)
            } else {
                (
                    pick(
                        lang,
                        format!("{} destination folders", destinations.len()),
                        format!("Папок назначения: {}", destinations.len()),
                    ),
                    Paths::get().downloads,
                )
            };
            let title = pick(
                lang,
                format!("{} files sorted", count),
                format!("Отсортировано файлов: {}", count),
            );
            send_toast(app, "batch", &title, &subtitle, &target, "#7AA2F7");
        }
    }
}

fn collect_toasts(app: AppHandle, rx: Receiver<ProcessedItem>) {
    let mut pending: Vec<ProcessedItem> = Vec::new();
    let mut window_start: Option<Instant> = None;
    loop {
        let timeout = match window_start {
            Some(start) => BATCH_WINDOW.saturating_sub(start.elapsed()),
            None => Duration::from_secs(3600),
        };
        match rx.recv_timeout(timeout) {
            Ok(item) => {
                if window_start.is_none() {
                    window_start = Some(Instant::now());
                }
                pending.push(item);
            }
            Err(RecvTimeoutError::Timeout) => {
                if !pending.is_empty() {
                    flush_toast_batch(&app, std::mem::take(&mut pending));
                }
                window_start = None;
            }
            Err(RecvTimeoutError::Disconnected) => {
                if !pending.is_empty() {
                    flush_toast_batch(&app, std::mem::take(&mut pending));
                }
                break;
            }
        }
    }
}

fn enqueue_path(tx: &Sender<PathBuf>, pending: &Mutex<HashSet<PathBuf>>, path: PathBuf) {
    let mut set = pending.lock().unwrap_or_else(|e| e.into_inner());
    if set.insert(path.clone()) {
        let _ = tx.send(path);
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// Single background worker: pulls paths from the queue, never lets a panic kill the app.
fn autopilot_worker(
    app: AppHandle,
    rx: Receiver<PathBuf>,
    pending: Arc<Mutex<HashSet<PathBuf>>>,
    result_tx: Sender<ProcessedItem>,
) {
    while let Ok(path) = rx.recv() {
        if let Ok(mut set) = pending.lock() {
            set.remove(&path);
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            process_download_entry(&app, &path)
        }));
        match outcome {
            Ok(Some(item)) => {
                let _ = result_tx.send(item);
            }
            Ok(None) => {}
            Err(payload) => {
                let msg = panic_message(payload.as_ref());
                let paths = Paths::get();
                log_action(
                    &paths,
                    &format!("PANIC caught while processing {:?}: {}", path, msg),
                );
                // Avoid a tight retry loop on an item that keeps panicking.
                if let Ok(mut st) = app.state::<Mutex<AppState>>().lock() {
                    st.recently_handled.insert(path.clone(), Instant::now());
                }
            }
        }
    }
}

fn autopilot_watcher(app: AppHandle, result_tx: Sender<ProcessedItem>) {
    let paths = Paths::get();

    // Give the hidden windows a moment to load so the first toast event is not missed.
    thread::sleep(Duration::from_millis(700));

    let (queue_tx, queue_rx) = mpsc::channel::<PathBuf>();
    let pending: Arc<Mutex<HashSet<PathBuf>>> = Arc::new(Mutex::new(HashSet::new()));

    {
        let worker_app = app.clone();
        let worker_pending = pending.clone();
        let worker_out = result_tx.clone();
        thread::spawn(move || autopilot_worker(worker_app, queue_rx, worker_pending, worker_out));
    }

    // Initial pass over the existing files and folders in Downloads.
    if let Ok(entries) = fs::read_dir(&paths.downloads) {
        let mut initial: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        initial.sort();
        for p in initial {
            if is_eligible_download_entry(&p, &paths.downloads) {
                enqueue_path(&queue_tx, &pending, p);
            }
        }
    }

    let (tx, rx) = mpsc::channel();
    let mut watcher: RecommendedWatcher = match Watcher::new(tx, notify::Config::default()) {
        Ok(w) => w,
        Err(_) => return,
    };
    if watcher
        .watch(&paths.downloads, RecursiveMode::NonRecursive)
        .is_err()
    {
        return;
    }

    for res in rx {
        let Ok(event) = res else {
            continue;
        };
        match event.kind {
            EventKind::Create(_) | EventKind::Modify(_) | EventKind::Any | EventKind::Other => {
                for p in event.paths {
                    if is_eligible_download_entry(&p, &paths.downloads) {
                        enqueue_path(&queue_tx, &pending, p);
                    }
                }
            }
            _ => {}
        }
    }
}

// ==============================================================================
// DESKTOP SWEEP
// ==============================================================================
#[derive(Clone, Serialize)]
struct SweepItem {
    name: String,
    path: String,
    size: u64,
    kind: String,
    is_dir: bool,
    target: String,
    new_name: Option<String>,
}

#[derive(Serialize)]
struct SweepReport {
    items: Vec<SweepItem>,
    junk_count: usize,
    shortcut_count: usize,
    sorted_count: usize,
    total_bytes: u64,
    quarantine_path: String,
    shortcuts_path: String,
}

#[derive(Serialize)]
struct SweepResult {
    junk_moved: usize,
    shortcuts_moved: usize,
    sorted_moved: usize,
    freed_bytes: u64,
    failed: usize,
}

fn is_screenshot_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    ["screenshot", "screen", "снимок"]
        .iter()
        .any(|k| lower.contains(k))
}

/// Loose Desktop files are routed by extension. Desktop folders are routed by content.
fn classify_desktop_item(_name: &str, ext: &str) -> &'static str {
    match ext {
        "lnk" | "url" => "shortcut",
        "pptx" | "ppt" | "docx" | "doc" | "pdf" | "xlsx" | "xls" => "doc",
        "jpg" | "jpeg" | "png" | "webp" | "avif" | "gif" | "bmp" | "svg" => "img",
        "mp4" | "mkv" | "mov" | "avi" | "webm" | "wmv" | "flv" => "vid",
        "zip" | "rar" | "7z" | "jar" | "tar" | "gz" => "archive",
        _ => "junk",
    }
}

fn desktop_target_label(kind: &str, name: &str) -> String {
    match kind {
        "shortcut" => "_Shortcuts".to_string(),
        "doc" => "My_Docs/Study".to_string(),
        "img" => {
            if is_screenshot_name(name) {
                "Pictures/Screenshots".to_string()
            } else {
                "Pictures/Photos".to_string()
            }
        }
        "vid" => "Videos/Clips".to_string(),
        "archive" => "My_Docs/Archives_&_Mods".to_string(),
        _ => "_To_Delete".to_string(),
    }
}

fn desktop_destination(paths: &Paths, kind: &str, name: &str) -> PathBuf {
    match kind {
        "shortcut" => paths.shortcuts.clone(),
        "doc" => paths.documents.join("Study"),
        "img" => {
            let sub = if is_screenshot_name(name) {
                "Screenshots"
            } else {
                "Photos"
            };
            paths.pictures.join(sub)
        }
        "vid" => paths.videos.join("Clips"),
        "archive" => paths.documents.join("Archives_&_Mods"),
        _ => paths.quarantine.clone(),
    }
}

fn scan_desktop_report(paths: &Paths) -> SweepReport {
    let mut items: Vec<SweepItem> = Vec::new();
    if let Ok(entries) = fs::read_dir(&paths.desktop) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            // Sacred names are never touched.
            if name.is_empty() || is_sacred_name(&name) || is_excluded(&path) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                // Ordinary folder: classify by content (up to 2 levels deep).
                let Some(plan) = plan_folder(&path) else {
                    continue;
                };
                items.push(SweepItem {
                    name,
                    path: path.to_string_lossy().to_string(),
                    size: plan.total_bytes,
                    kind: plan.category.kind().to_string(),
                    is_dir: true,
                    target: plan.category.target_rel().to_string(),
                    new_name: plan.new_name,
                });
            } else if ft.is_file() {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_lowercase();
                let kind = classify_desktop_item(&name, &ext);
                let target = desktop_target_label(kind, &name);
                items.push(SweepItem {
                    name,
                    path: path.to_string_lossy().to_string(),
                    size: meta.len(),
                    kind: kind.to_string(),
                    is_dir: false,
                    target,
                    new_name: None,
                });
            }
        }
    }
    items.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    let junk_count = items.iter().filter(|i| i.kind == "junk").count();
    let shortcut_count = items.iter().filter(|i| i.kind == "shortcut").count();
    let sorted_count = items
        .iter()
        .filter(|i| !matches!(i.kind.as_str(), "junk" | "shortcut"))
        .count();
    let total_bytes = items.iter().map(|i| i.size).sum();
    SweepReport {
        items,
        junk_count,
        shortcut_count,
        sorted_count,
        total_bytes,
        quarantine_path: paths.quarantine.to_string_lossy().to_string(),
        shortcuts_path: paths.shortcuts.to_string_lossy().to_string(),
    }
}

#[tauri::command]
async fn scan_desktop() -> Result<SweepReport, String> {
    tauri::async_runtime::spawn_blocking(|| scan_desktop_report(&Paths::get()))
        .await
        .map_err(|e| format!("Scan task failed: {}", e))
}

/// Moves only the selected Desktop items. `selected == None` means "everything".
#[tauri::command]
async fn run_desktop_sweep(app: AppHandle, selected: Option<Vec<String>>) -> SweepResult {
    let paths = Paths::get();
    let state = app.state::<Mutex<AppState>>();
    let _ = fs::create_dir_all(&paths.quarantine);
    let _ = fs::create_dir_all(&paths.shortcuts);

    let selected_set: Option<HashSet<PathBuf>> =
        selected.map(|list| list.into_iter().map(PathBuf::from).collect());
    let candidates: Vec<PathBuf> = match &selected_set {
        Some(set) => set.iter().cloned().collect(),
        None => scan_desktop_report(&paths)
            .items
            .into_iter()
            .map(|i| PathBuf::from(i.path))
            .collect(),
    };

    let mut junk_moved = 0usize;
    let mut shortcuts_moved = 0usize;
    let mut sorted_moved = 0usize;
    let mut freed_bytes = 0u64;
    let mut failed = 0usize;

    for src in candidates {
        let Ok(meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let is_dir = meta.is_dir();
        if !is_dir && !meta.is_file() {
            continue;
        }
        let name = src
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        if name.is_empty()
            || is_sacred_name(&name)
            || is_excluded(&src)
            || src.parent() != Some(paths.desktop.as_path())
        {
            continue;
        }

        let (kind, dest_dir, new_name, size): (&'static str, PathBuf, Option<String>, u64) =
            if is_dir {
                let Some(plan) = plan_folder(&src) else {
                    continue;
                };
                (
                    plan.category.kind(),
                    plan.category.destination(&paths),
                    plan.new_name,
                    plan.total_bytes,
                )
            } else {
                let ext = src
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_lowercase();
                let kind = classify_desktop_item(&name, &ext);
                (
                    kind,
                    desktop_destination(&paths, kind, &name),
                    None,
                    meta.len(),
                )
            };

        if safe_move(&paths, &state, &src, &dest_dir, new_name.as_deref(), true).is_some() {
            match kind {
                "shortcut" => shortcuts_moved += 1,
                "junk" => junk_moved += 1,
                _ => sorted_moved += 1,
            }
            freed_bytes = freed_bytes.saturating_add(size);
        } else {
            failed += 1;
        }
    }
    log_action(
        &paths,
        &format!(
            "DESKTOP SWEEP: junk={}, shortcuts={}, sorted={}, failed={}",
            junk_moved, shortcuts_moved, sorted_moved, failed
        ),
    );
    SweepResult {
        junk_moved,
        shortcuts_moved,
        sorted_moved,
        freed_bytes,
        failed,
    }
}

// ==============================================================================
// VPN & PROXY AUDIT
// ==============================================================================
#[derive(Clone, Serialize)]
struct VpnFinding {
    name: String,
    source: String,
    location: String,
    kind: String,
}

#[derive(Serialize)]
struct VpnReport {
    findings: Vec<VpnFinding>,
    registry_scanned: usize,
    fs_checked: usize,
    scanned_at: String,
}

fn is_vpn_false_positive(value: &str) -> bool {
    let lower = value.to_lowercase();
    VPN_FALSE_POSITIVES.iter().any(|fp| lower.contains(fp))
}

/// Whole-word / whole-token keyword match so "outline" never hits "outliner", etc.
fn contains_keyword(haystack: &str, kw: &str) -> bool {
    if kw.is_empty() {
        return false;
    }
    let mut from = 0usize;
    while from < haystack.len() {
        let Some(rel) = haystack[from..].find(kw) else {
            break;
        };
        let start = from + rel;
        let end = start + kw.len();
        let before_ok = haystack[..start]
            .chars()
            .next_back()
            .map(|c| !c.is_alphanumeric())
            .unwrap_or(true);
        let after_ok = haystack[end..]
            .chars()
            .next()
            .map(|c| !c.is_alphanumeric())
            .unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
        from = start
            + haystack[start..]
                .chars()
                .next()
                .map(|c| c.len_utf8())
                .unwrap_or(1);
    }
    false
}

fn matches_vpn_keyword(value: &str) -> bool {
    if is_zapret_related(value) || is_sacred_name(value) {
        return false;
    }
    let lower = value.trim().to_lowercase();
    if lower.is_empty() || lower.ends_with(".dll") {
        return false;
    }
    if is_vpn_false_positive(&lower) {
        return false;
    }
    VPN_KEYWORDS.iter().any(|kw| contains_keyword(&lower, kw))
}

fn is_noise_folder(lower_name: &str) -> bool {
    NOISE_FS_NAMES.contains(&lower_name) || lower_name.contains("powertoys")
}

fn audit_registry(findings: &mut Vec<VpnFinding>) -> usize {
    use winreg::enums::*;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    let targets: [(&RegKey, &str, &str, &str, u32); 3] = [
        (
            &hklm,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "Registry · HKLM 64-bit",
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            &hklm,
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "Registry · HKLM 32-bit",
            // Literal WOW6432Node path: read it through the 64-bit view so it is
            // never redirected a second time, and so `uninstall_vpn` can open it
            // with the same path later.
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            &hkcu,
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            "Registry · HKCU",
            KEY_READ,
        ),
    ];

    let mut scanned = 0usize;
    for (root, root_name, key_path, label, flags) in targets {
        let Ok(uninstall_key) = root.open_subkey_with_flags(key_path, flags) else {
            continue;
        };
        for sub in uninstall_key.enum_keys().flatten() {
            let Ok(app_key) = uninstall_key.open_subkey_with_flags(sub.as_str(), flags) else {
                continue;
            };
            scanned += 1;
            let display_name: String = app_key.get_value("DisplayName").unwrap_or_default();
            let publisher: String = app_key.get_value("Publisher").unwrap_or_default();
            let install_location: String = app_key.get_value("InstallLocation").unwrap_or_default();
            let display_name = display_name.trim().to_string();
            if display_name.is_empty() {
                continue;
            }
            let combined = format!("{} {} {}", display_name, publisher, install_location);
            if (!install_location.trim().is_empty()
                && is_excluded(Path::new(install_location.trim())))
                || is_zapret_related(&combined)
                || is_sacred_name(&display_name)
                || is_sacred_name(&sub)
                || is_vpn_false_positive(&combined)
            {
                continue;
            }
            if matches_vpn_keyword(&display_name)
                || matches_vpn_keyword(&publisher)
                || matches_vpn_keyword(&install_location)
            {
                findings.push(VpnFinding {
                    name: display_name,
                    source: label.to_string(),
                    location: format!("{}\\{}\\{}", root_name, key_path, sub),
                    kind: "registry".to_string(),
                });
            }
        }
    }
    scanned
}

fn audit_folders(paths: &Paths, findings: &mut Vec<VpnFinding>) -> usize {
    let mut roots: Vec<(&str, PathBuf)> = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            roots.push(("LocalAppData", PathBuf::from(local)));
        }
    }
    if let Ok(roaming) = std::env::var("APPDATA") {
        if !roaming.trim().is_empty() {
            roots.push(("Roaming", PathBuf::from(roaming)));
        }
    }
    roots.push(("Desktop", paths.desktop.clone()));
    roots.push(("Downloads", paths.downloads.clone()));

    let mut checked = 0usize;
    for (label, root) in roots {
        if !root.is_dir() {
            continue;
        }
        let mut walker = WalkDir::new(&root)
            .min_depth(1)
            .max_depth(2)
            .follow_links(false)
            .into_iter();
        while let Some(res) = walker.next() {
            let Ok(entry) = res else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_lowercase();
            let is_dir = entry.file_type().is_dir();

            // Never scan into sacred folders, zapret items, system/game/PowerToys folders or games.
            if is_sacred_name(&name)
                || is_excluded(entry.path())
                || is_zapret_related(&name)
                || is_noise_folder(&lower)
                || (is_dir && is_vpn_false_positive(&lower))
            {
                if is_dir {
                    walker.skip_current_dir();
                }
                continue;
            }

            // Libraries and other .dll files are never VPN leftovers.
            if !is_dir && lower.ends_with(".dll") {
                continue;
            }
            checked += 1;
            let parent_name = entry
                .path()
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            let combined = format!("{} {}", parent_name, name);
            if matches_vpn_keyword(&name) || matches_vpn_keyword(&combined) {
                findings.push(VpnFinding {
                    name,
                    source: label.to_string(),
                    location: entry.path().to_string_lossy().to_string(),
                    kind: if is_dir { "folder" } else { "file" }.to_string(),
                });
                if is_dir {
                    walker.skip_current_dir();
                }
            }
        }
    }
    checked
}

#[tauri::command]
async fn audit_vpn() -> VpnReport {
    let paths = Paths::get();
    let mut findings: Vec<VpnFinding> = Vec::new();
    let registry_scanned = audit_registry(&mut findings);
    let fs_checked = audit_folders(&paths, &mut findings);

    let mut seen_registry: HashSet<String> = HashSet::new();
    let mut seen_folders: HashSet<String> = HashSet::new();
    findings.retain(|f| {
        if f.kind == "registry" {
            seen_registry.insert(f.name.to_lowercase())
        } else {
            seen_folders.insert(f.location.to_lowercase())
        }
    });
    findings.sort_by(|a, b| {
        let ak = if a.kind == "registry" { 0 } else { 1 };
        let bk = if b.kind == "registry" { 0 } else { 1 };
        ak.cmp(&bk)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    VpnReport {
        findings,
        registry_scanned,
        fs_checked,
        scanned_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
    }
}

#[tauri::command]
fn uninstall_vpn(app: AppHandle, location: String) -> Result<(), String> {
    use winreg::enums::*;
    use winreg::RegKey;

    let lang = app_lang(&app);
    if is_zapret_related(&location) || is_sacred_path(Path::new(&location)) {
        return Err(pick(
            lang,
            "Protected path".to_string(),
            "Защищённый путь".to_string(),
        ));
    }

    let (root_name, sub_path) = location.split_once('\\').ok_or_else(|| {
        pick(
            lang,
            "Invalid registry location".to_string(),
            "Некорректный путь в реестре".to_string(),
        )
    })?;
    if !sub_path
        .to_lowercase()
        .contains("\\currentversion\\uninstall\\")
    {
        return Err(pick(
            lang,
            "Not an uninstall registry entry".to_string(),
            "Это не запись деинсталляции".to_string(),
        ));
    }
    let is_hklm = root_name.eq_ignore_ascii_case("HKLM");
    let root = if is_hklm {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else if root_name.eq_ignore_ascii_case("HKCU") {
        RegKey::predef(HKEY_CURRENT_USER)
    } else {
        return Err(pick(
            lang,
            "Unsupported registry root".to_string(),
            "Неподдерживаемый корень реестра".to_string(),
        ));
    };

    let key = if is_hklm {
        root.open_subkey_with_flags(sub_path, KEY_READ | KEY_WOW64_64KEY)
            .or_else(|_| {
                let stripped = sub_path
                    .strip_prefix("SOFTWARE\\WOW6432Node\\")
                    .or_else(|| sub_path.strip_prefix("Software\\WOW6432Node\\"))
                    .unwrap_or(sub_path);
                root.open_subkey_with_flags(stripped, KEY_READ | KEY_WOW64_32KEY)
            })
    } else {
        root.open_subkey_with_flags(sub_path, KEY_READ)
    }
    .map_err(|e| {
        pick(
            lang,
            format!("Cannot open registry key: {}", e),
            format!("Не удалось открыть ключ реестра: {}", e),
        )
    })?;

    let uninstall: String = key
        .get_value("UninstallString")
        .or_else(|_| key.get_value("QuietUninstallString"))
        .map_err(|_| {
            pick(
                lang,
                "No UninstallString found".to_string(),
                "UninstallString не найден".to_string(),
            )
        })?;
    let uninstall = uninstall.trim().to_string();
    if uninstall.is_empty() {
        return Err(pick(
            lang,
            "UninstallString is empty".to_string(),
            "UninstallString пуст".to_string(),
        ));
    }

    let (exe_path, extra_args) = if let Some(rest) = uninstall.strip_prefix('"') {
        if let Some((quoted_exe, tail)) = rest.split_once('"') {
            (quoted_exe.trim().to_string(), tail.trim().to_string())
        } else {
            (uninstall.trim_matches('"').to_string(), String::new())
        }
    } else if let Some(idx) = uninstall.to_lowercase().find(".exe") {
        let split_at = idx + 4;
        let exe = uninstall[..split_at].trim().to_string();
        let tail = uninstall[split_at..].trim().to_string();
        (exe, tail)
    } else {
        let mut parts = uninstall.splitn(2, char::is_whitespace);
        (
            parts.next().unwrap_or("").to_string(),
            parts.next().unwrap_or("").trim().to_string(),
        )
    };

    if exe_path.is_empty() {
        return Err(pick(
            lang,
            "Invalid uninstaller executable".to_string(),
            "Некорректный путь деинсталлятора".to_string(),
        ));
    }

    let mut cmd = Command::new(&exe_path);
    if !extra_args.is_empty() {
        for arg in extra_args.split_whitespace() {
            cmd.arg(arg);
        }
    }
    cmd.spawn().map_err(|e| {
        pick(
            lang,
            format!("Failed to launch uninstaller: {}", e),
            format!("Не удалось запустить деинсталлятор: {}", e),
        )
    })?;

    let paths = Paths::get();
    log_action(
        &paths,
        &format!("VPN UNINSTALL: {} ({})", location, uninstall),
    );
    Ok(())
}

#[tauri::command]
async fn delete_vpn_finding(app: AppHandle, location: String) -> Result<(), String> {
    let paths = Paths::get();
    let lang = app_lang(&app);
    let src = PathBuf::from(&location);
    if !src.is_absolute() || !src.exists() {
        return Err(pick(
            lang,
            "Path no longer exists".to_string(),
            "Путь больше не существует".to_string(),
        ));
    }
    if fs::symlink_metadata(&src)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
    {
        return Err(pick(
            lang,
            "Protected path".to_string(),
            "Защищённый путь".to_string(),
        ));
    }
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_string();
    if name.is_empty()
        || is_sacred_name(&name)
        || is_sacred_path(&src)
        || is_excluded(&src)
        || is_zapret_related(&location)
    {
        return Err(pick(
            lang,
            "Protected path".to_string(),
            "Защищённый путь".to_string(),
        ));
    }
    let parent_name = src
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_string();
    let parent_lower = parent_name.to_lowercase();
    if is_noise_folder(&parent_lower) || is_vpn_false_positive(&parent_lower) {
        return Err(pick(
            lang,
            "Protected system or game folder".to_string(),
            "Защищённая системная или игровая папка".to_string(),
        ));
    }
    let combined = format!("{} {}", parent_name, name);
    if !matches_vpn_keyword(&name) && !matches_vpn_keyword(&combined) {
        return Err(pick(
            lang,
            "Not a VPN or proxy item".to_string(),
            "Это не элемент VPN или прокси".to_string(),
        ));
    }

    let state = app.state::<Mutex<AppState>>();
    let _ = fs::create_dir_all(&paths.quarantine);
    match safe_move(&paths, &state, &src, &paths.quarantine, None, true) {
        Some(_) => {
            log_action(
                &paths,
                &format!("VPN DELETE: {} -> Desktop/_To_Delete", location),
            );
            Ok(())
        }
        None => Err(pick(
            lang,
            "Could not move item to Desktop/_To_Delete".to_string(),
            "Не удалось перенести элемент в Desktop/_To_Delete".to_string(),
        )),
    }
}

// ==============================================================================
// SMART CACHE CLEAN
// ==============================================================================
struct CacheSpec {
    id: &'static str,
    label: &'static str,
    paths: Vec<PathBuf>,
}

#[derive(Clone, Serialize)]
struct CacheEntry {
    id: String,
    label: String,
    path: String,
    exists: bool,
    bytes: u64,
    files: usize,
}

#[derive(Serialize)]
struct CacheReport {
    entries: Vec<CacheEntry>,
    total_bytes: u64,
    total_files: usize,
}

#[derive(Serialize)]
struct CleanResult {
    freed_bytes: u64,
    removed: usize,
    failed: usize,
    remaining_bytes: u64,
    entries: Vec<CacheEntry>,
    running: Vec<String>,
}

fn local_app_data() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok()
        .or_else(dirs::data_local_dir)
        .unwrap_or_default()
}

fn roaming_app_data() -> PathBuf {
    std::env::var("APPDATA")
        .map(PathBuf::from)
        .ok()
        .or_else(dirs::data_dir)
        .unwrap_or_default()
}

fn temp_dir() -> PathBuf {
    std::env::var("TEMP")
        .or_else(|_| std::env::var("TMP"))
        .map(PathBuf::from)
        .ok()
        .filter(|p| p.is_absolute())
        .unwrap_or_else(std::env::temp_dir)
}

/// Cache locations. On-disk folder names are fixed and English-only.
fn cache_specs() -> Vec<CacheSpec> {
    let local = local_app_data();
    let roaming = roaming_app_data();
    let temp = temp_dir();

    let chrome = local
        .join("Google")
        .join("Chrome")
        .join("User Data")
        .join("Default");
    let edge = local
        .join("Microsoft")
        .join("Edge")
        .join("User Data")
        .join("Default");
    let opera_gx_local = local.join("Opera Software").join("Opera GX Stable");
    let opera_gx_roaming = roaming.join("Opera Software").join("Opera GX Stable");
    let discord = roaming.join("discord");
    let discord_ptb = roaming.join("discordptb");
    let discord_canary = roaming.join("discordcanary");

    let mut discord_paths = Vec::new();
    for base in [&discord, &discord_ptb, &discord_canary] {
        discord_paths.push(base.join("Cache"));
        discord_paths.push(base.join("Code Cache"));
        discord_paths.push(base.join("GPUCache"));
    }

    vec![
        CacheSpec {
            id: "temp",
            label: "Temporary Files (%TEMP%)",
            paths: vec![temp],
        },
        CacheSpec {
            id: "chrome",
            label: "Google Chrome",
            paths: vec![
                chrome.join("Cache").join("Cache_Data"),
                chrome.join("Code Cache"),
                chrome.join("GPUCache"),
                chrome.join("Service Worker").join("CacheStorage"),
            ],
        },
        CacheSpec {
            id: "edge",
            label: "Microsoft Edge",
            paths: vec![
                edge.join("Cache").join("Cache_Data"),
                edge.join("Code Cache"),
                edge.join("GPUCache"),
                edge.join("Service Worker").join("CacheStorage"),
            ],
        },
        CacheSpec {
            id: "opera",
            label: "Opera GX",
            paths: vec![
                opera_gx_local.join("Cache").join("Cache_Data"),
                opera_gx_local.join("Code Cache"),
                opera_gx_roaming.join("Cache"),
            ],
        },
        CacheSpec {
            id: "discord",
            label: "Discord",
            paths: discord_paths,
        },
        CacheSpec {
            id: "pip",
            label: "pip",
            paths: vec![local.join("pip").join("cache")],
        },
        CacheSpec {
            id: "npm",
            label: "npm",
            paths: vec![local.join("npm-cache"), roaming.join("npm-cache")],
        },
    ]
}

fn dir_stats(path: &Path) -> (u64, usize) {
    let mut bytes = 0u64;
    let mut files = 0usize;
    for entry in WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                bytes = bytes.saturating_add(meta.len());
                files += 1;
            }
        }
    }
    (bytes, files)
}

fn build_cache_report(specs: &[CacheSpec]) -> CacheReport {
    let mut entries = Vec::with_capacity(specs.len());
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;

    for spec in specs {
        let mut bytes = 0u64;
        let mut files = 0usize;
        let mut exists = false;
        let mut first_existing: Option<&Path> = None;

        for path in &spec.paths {
            if !path.is_absolute() || !path.is_dir() || is_excluded(path) {
                continue;
            }
            if first_existing.is_none() {
                first_existing = Some(path.as_path());
            }
            exists = true;
            let (b, f) = dir_stats(path);
            bytes = bytes.saturating_add(b);
            files += f;
        }

        let shown = first_existing
            .map(Path::to_path_buf)
            .unwrap_or_else(|| spec.paths.first().cloned().unwrap_or_default());
        total_bytes = total_bytes.saturating_add(bytes);
        total_files += files;
        entries.push(CacheEntry {
            id: spec.id.to_string(),
            label: spec.label.to_string(),
            path: shown.to_string_lossy().to_string(),
            exists,
            bytes,
            files,
        });
    }

    CacheReport {
        entries,
        total_bytes,
        total_files,
    }
}

/// Removes everything inside `path` (keeps the cache folder itself).
/// Returns (freed bytes, removed top-level items, failed top-level items).
fn purge_dir(path: &Path) -> (u64, usize, usize) {
    if !path.is_absolute()
        || !path.is_dir()
        || is_sacred_path(path)
        || is_excluded(path)
        || path.components().count() < 3
    {
        return (0, 0, 0);
    }
    let Ok(rd) = fs::read_dir(path) else {
        return (0, 0, 1);
    };
    let children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    let mut freed = 0u64;
    let mut removed = 0usize;
    let mut failed = 0usize;

    for child in children {
        let Ok(meta) = fs::symlink_metadata(&child) else {
            failed += 1;
            continue;
        };
        if meta.file_type().is_symlink() {
            let res = fs::remove_file(&child);
            match res {
                Ok(_) => removed += 1,
                Err(_) => failed += 1,
            }
            continue;
        }
        let size = if meta.is_dir() {
            dir_stats(&child).0
        } else {
            meta.len()
        };
        let res = if meta.is_dir() {
            fs::remove_dir_all(&child)
        } else {
            fs::remove_file(&child)
        };
        match res {
            Ok(_) => {
                freed = freed.saturating_add(size);
                removed += 1;
            }
            Err(_) => failed += 1,
        }
    }
    (freed, removed, failed)
}

/// Lists running browsers / Discord among the apps whose caches we clean.
fn running_cache_processes() -> Vec<String> {
    let mut cmd = Command::new("tasklist");
    cmd.args(["/FO", "CSV", "/NH"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let Ok(output) = cmd.output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut seen: HashSet<String> = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let image = if let Some(rest) = line.strip_prefix('"') {
            rest.split('"').next().unwrap_or("")
        } else {
            line.split(',').next().unwrap_or("")
        }
        .trim()
        .to_lowercase();
        if CACHE_PROCESS_NAMES.contains(&image.as_str()) {
            seen.insert(image);
        }
    }
    // Stable, predictable order.
    CACHE_PROCESS_NAMES
        .iter()
        .filter(|name| seen.contains(**name))
        .map(|name| name.to_string())
        .collect()
}

#[tauri::command]
fn check_running_apps() -> Vec<String> {
    running_cache_processes()
}

#[tauri::command]
async fn scan_cache() -> Result<CacheReport, String> {
    tauri::async_runtime::spawn_blocking(|| build_cache_report(&cache_specs()))
        .await
        .map_err(|e| format!("Scan task failed: {}", e))
}

#[tauri::command]
async fn clean_cache(app: AppHandle, targets: Option<Vec<String>>) -> CleanResult {
    let paths = Paths::get();
    let lang = app_lang(&app);
    let specs = cache_specs();
    let selected: HashSet<String> = targets.unwrap_or_default().into_iter().collect();

    let mut freed_bytes = 0u64;
    let mut removed = 0usize;
    let mut failed = 0usize;

    for spec in &specs {
        if !selected.is_empty() && !selected.contains(spec.id) {
            continue;
        }
        for path in &spec.paths {
            let (freed, rem, fail) = purge_dir(path);
            freed_bytes = freed_bytes.saturating_add(freed);
            removed += rem;
            failed += fail;
        }
    }

    let report = build_cache_report(&specs);
    let running = running_cache_processes();
    let target = temp_dir();

    if freed_bytes > 0 || removed > 0 {
        let subtitle = if failed > 0 {
            pick(
                lang,
                format!(
                    "{} item{} removed · {} in use",
                    removed,
                    if removed == 1 { "" } else { "s" },
                    failed
                ),
                format!("Удалено элементов: {} · занято: {}", removed, failed),
            )
        } else {
            pick(
                lang,
                format!(
                    "{} item{} removed",
                    removed,
                    if removed == 1 { "" } else { "s" }
                ),
                format!("Удалено элементов: {}", removed),
            )
        };
        send_toast(
            &app,
            "cache",
            &pick(
                lang,
                format!("Freed {}", format_bytes(freed_bytes)),
                format!("Освобождено {}", format_bytes(freed_bytes)),
            ),
            &subtitle,
            &target,
            "#73DACA",
        );
    } else if failed > 0 {
        send_toast(
            &app,
            "cache",
            &pick(
                lang,
                "Some cache files are in use".to_string(),
                "Часть файлов кэша используется".to_string(),
            ),
            &pick(
                lang,
                "Close apps and try again".to_string(),
                "Закройте приложения и повторите".to_string(),
            ),
            &target,
            "#E0AF68",
        );
    } else {
        send_toast(
            &app,
            "cache",
            &pick(
                lang,
                "Caches are already empty".to_string(),
                "Кэш уже пуст".to_string(),
            ),
            &pick(
                lang,
                "Nothing to clean".to_string(),
                "Нечего очищать".to_string(),
            ),
            &target,
            "#8B93A7",
        );
    }

    log_action(
        &paths,
        &format!(
            "CACHE CLEAN: freed={}, removed={}, failed={}",
            freed_bytes, removed, failed
        ),
    );

    CleanResult {
        freed_bytes,
        removed,
        failed,
        remaining_bytes: report.total_bytes,
        entries: report.entries,
        running,
    }
}

// ==============================================================================
// LARGE FILES SCANNER
// ==============================================================================
#[derive(Clone, Serialize)]
struct LargeFile {
    name: String,
    path: String,
    size: u64,
    modified: String,
}

#[derive(Serialize)]
struct LargeFilesReport {
    items: Vec<LargeFile>,
    total_bytes: u64,
    root: String,
    truncated: bool,
    threshold_mb: u64,
}

fn is_large_scan_ignored_dir(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    SACRED_NAMES.contains(&lower.as_str()) || LARGE_SCAN_IGNORED_DIRS.contains(&lower.as_str())
}

fn is_large_scan_ignored_file(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    is_sacred_name(&lower)
        || LARGE_SCAN_IGNORED_FILES.contains(&lower.as_str())
        || LARGE_SCAN_IGNORED_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn is_large_scan_protected_path(path: &Path) -> bool {
    path.ancestors().any(|a| match a.file_name() {
        Some(n) => {
            let name = n.to_string_lossy();
            is_large_scan_ignored_dir(&name) || is_large_scan_ignored_file(&name)
        }
        None => false,
    })
}

fn scan_large_files_blocking(scope: &str) -> LargeFilesReport {
    let paths = Paths::get();
    let drive_scope = scope.eq_ignore_ascii_case("drive");
    let root = if drive_scope {
        PathBuf::from("C:\\")
    } else {
        paths.home.clone()
    };

    let mut items: Vec<LargeFile> = Vec::new();
    let mut total_bytes = 0u64;
    let mut found_count = 0usize;

    let walker = WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_symlink() || is_excluded(e.path()) {
                return false;
            }
            let name = e.file_name().to_string_lossy();
            if e.file_type().is_dir() {
                !is_large_scan_ignored_dir(&name)
            } else {
                !is_large_scan_ignored_file(&name)
            }
        });

    for entry in walker {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let size = meta.len();
        if size <= LARGE_FILE_THRESHOLD {
            continue;
        }
        found_count += 1;
        total_bytes = total_bytes.saturating_add(size);
        let name = entry.file_name().to_string_lossy().to_string();
        let modified = meta
            .modified()
            .ok()
            .map(|t| {
                chrono::DateTime::<Local>::from(t)
                    .format("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_default();
        items.push(LargeFile {
            name,
            path: entry.path().to_string_lossy().to_string(),
            size,
            modified,
        });
    }

    items.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
    let truncated = found_count > LARGE_RESULTS_LIMIT;
    if items.len() > LARGE_RESULTS_LIMIT {
        items.truncate(LARGE_RESULTS_LIMIT);
    }

    LargeFilesReport {
        items,
        total_bytes,
        root: root.to_string_lossy().to_string(),
        truncated,
        threshold_mb: LARGE_FILE_THRESHOLD / (1024 * 1024),
    }
}

#[tauri::command]
async fn scan_large_files(scope: Option<String>) -> Result<LargeFilesReport, String> {
    let scope = scope.unwrap_or_else(|| "user".to_string());
    tauri::async_runtime::spawn_blocking(move || scan_large_files_blocking(&scope))
        .await
        .map_err(|e| format!("Scan task failed: {}", e))
}

#[tauri::command]
async fn move_large_file(app: AppHandle, path: String) -> Result<String, String> {
    let paths = Paths::get();
    let lang = app_lang(&app);
    let src = PathBuf::from(&path);
    if !src.is_absolute() {
        return Err(pick(
            lang,
            "Invalid path".to_string(),
            "Некорректный путь".to_string(),
        ));
    }
    if is_excluded(&src) || is_large_scan_protected_path(&src) {
        return Err(pick(
            lang,
            "Protected path".to_string(),
            "Защищённый путь".to_string(),
        ));
    }
    let meta = fs::symlink_metadata(&src).map_err(|_| {
        pick(
            lang,
            "File no longer exists".to_string(),
            "Файл больше не существует".to_string(),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(pick(
            lang,
            "Not a regular file".to_string(),
            "Это не обычный файл".to_string(),
        ));
    }
    if meta.len() <= LARGE_FILE_THRESHOLD {
        return Err(pick(
            lang,
            format!(
                "File is no longer larger than {} MB",
                LARGE_FILE_THRESHOLD / (1024 * 1024)
            ),
            format!(
                "Файл больше не превышает {} МБ",
                LARGE_FILE_THRESHOLD / (1024 * 1024)
            ),
        ));
    }
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if name.is_empty() || is_large_scan_protected_path(&src) {
        return Err(pick(
            lang,
            "Protected system location".to_string(),
            "Защищённое системное расположение".to_string(),
        ));
    }

    let state = app.state::<Mutex<AppState>>();
    let _ = fs::create_dir_all(&paths.quarantine);
    let Some(dest) = safe_move(&paths, &state, &src, &paths.quarantine, None, true) else {
        return Err(pick(
            lang,
            "Could not move file to Desktop/_To_Delete".to_string(),
            "Не удалось перенести файл в Desktop/_To_Delete".to_string(),
        ));
    };
    log_action(&paths, &format!("LARGE FILE MOVE: {} -> {:?}", path, dest));
    send_toast(
        &app,
        "trash",
        &pick(
            lang,
            format!("Moved: {}", name),
            format!("Перенесено: {}", name),
        ),
        "Desktop › _To_Delete",
        &paths.quarantine,
        "#73DACA",
    );
    Ok(dest.to_string_lossy().to_string())
}

// ==============================================================================
// КОМАНДЫ ДЛЯ ФРОНТЕНДА И ТРЕЯ
// ==============================================================================
#[tauri::command]
fn get_config() -> AppConfig {
    load_config(&Paths::get())
}

#[tauri::command]
fn set_language(app: AppHandle, lang: String) -> Result<AppConfig, String> {
    let paths = Paths::get();
    let cfg = AppConfig {
        language: Lang::from_code(&lang).code().to_string(),
    };
    save_config(&paths, &cfg)?;
    let parsed = Lang::from_code(&cfg.language);
    if let Ok(mut st) = app.state::<Mutex<AppState>>().lock() {
        st.lang = parsed;
    }
    let _ = app.emit("language-changed", cfg.language.clone());
    Ok(cfg)
}

#[tauri::command]
fn get_status(app: AppHandle) -> AppStatusDto {
    let paths = Paths::get();
    let st = app.state::<Mutex<AppState>>();
    let guard = match st.lock() {
        Ok(g) => g,
        Err(_) => {
            return AppStatusDto {
                paused: false,
                undo_name: None,
                quarantine_count: 0,
                autostart: paths.startup_bat.exists(),
            }
        }
    };
    let q_count = fs::read_dir(&paths.quarantine)
        .map(|rd| rd.filter_map(Result::ok).count())
        .unwrap_or(0);
    let undo_name = guard
        .history
        .last()
        .and_then(|(_, orig)| orig.file_name())
        .map(|n| n.to_string_lossy().to_string());
    AppStatusDto {
        paused: guard.paused,
        undo_name,
        quarantine_count: q_count,
        autostart: paths.startup_bat.exists(),
    }
}

#[tauri::command]
fn toggle_pause(app: AppHandle) {
    let paths = Paths::get();
    let lang = app_lang(&app);
    let paused = {
        let st = app.state::<Mutex<AppState>>();
        let mut guard = match st.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        guard.paused = !guard.paused;
        guard.paused
    };
    if paused {
        send_toast(
            &app,
            "pause",
            &pick(
                lang,
                "Autopilot paused".to_string(),
                "Автопилот на паузе".to_string(),
            ),
            &pick(
                lang,
                "Downloads are no longer sorted".to_string(),
                "Загрузки больше не сортируются".to_string(),
            ),
            &paths.downloads,
            "#8B93A7",
        );
    } else {
        send_toast(
            &app,
            "play",
            &pick(
                lang,
                "Autopilot active".to_string(),
                "Автопилот активен".to_string(),
            ),
            &pick(
                lang,
                "Downloads are sorted automatically".to_string(),
                "Загрузки сортируются автоматически".to_string(),
            ),
            &paths.downloads,
            "#7AA2F7",
        );
    }
}

#[tauri::command]
fn undo_last(app: AppHandle) {
    let paths = Paths::get();
    let lang = app_lang(&app);
    let state = app.state::<Mutex<AppState>>();
    let item = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        guard.history.pop()
    };
    if let Some((curr, orig)) = item {
        if curr.exists() {
            if let Some(parent) = orig.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::rename(&curr, &orig).is_err() {
                if curr.is_dir() {
                    if copy_dir_recursive(&curr, &orig).is_ok() {
                        let _ = fs::remove_dir_all(&curr);
                    }
                } else if fs::copy(&curr, &orig).is_ok() {
                    let _ = fs::remove_file(&curr);
                }
            }
            // Prevent the watcher from re-processing the restored entry.
            if let Ok(mut guard) = state.lock() {
                guard.recently_handled.insert(orig.clone(), Instant::now());
            }
            let name = orig
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            log_action(&paths, &format!("UNDO: {:?} -> {:?}", curr, orig));
            send_toast(
                &app,
                "undo",
                &pick(
                    lang,
                    format!("Restored: {}", name),
                    format!("Возвращено: {}", name),
                ),
                &pick(
                    lang,
                    "Back in original location".to_string(),
                    "На прежнем месте".to_string(),
                ),
                &orig,
                "#E0AF68",
            );
        } else {
            send_toast(
                &app,
                "doc",
                &pick(
                    lang,
                    "File no longer exists".to_string(),
                    "Файл больше не существует".to_string(),
                ),
                &pick(
                    lang,
                    "Nothing to restore".to_string(),
                    "Нечего возвращать".to_string(),
                ),
                &paths.desktop,
                "#8B93A7",
            );
        }
    } else {
        send_toast(
            &app,
            "doc",
            &pick(
                lang,
                "Nothing to undo".to_string(),
                "Нечего отменять".to_string(),
            ),
            &pick(
                lang,
                "Move history is empty".to_string(),
                "История переносов пуста".to_string(),
            ),
            &paths.desktop,
            "#8B93A7",
        );
    }
}

#[tauri::command]
async fn clean_quarantine(app: AppHandle) {
    let paths = Paths::get();
    let lang = app_lang(&app);
    let mut count = 0usize;
    let mut failed = 0usize;

    if let Ok(entries) = fs::read_dir(&paths.quarantine) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if is_sacred_name(&name) {
                continue;
            }
            if trash::delete(&path).is_ok() {
                count += 1;
            } else {
                failed += 1;
            }
        }
    }

    if count > 0 {
        let state = app.state::<Mutex<AppState>>();
        if let Ok(mut guard) = state.lock() {
            guard
                .history
                .retain(|(curr, _)| !curr.starts_with(&paths.quarantine));
        };
    }

    log_action(
        &paths,
        &format!("QUARANTINE CLEAN: deleted={}, failed={}", count, failed),
    );

    if count > 0 {
        send_toast(
            &app,
            "trash",
            &pick(
                lang,
                format!(
                    "{} item{} moved to Recycle Bin",
                    count,
                    if count == 1 { "" } else { "s" }
                ),
                format!("Перемещено в корзину: {}", count),
            ),
            &pick(
                lang,
                "Desktop/_To_Delete emptied".to_string(),
                "Desktop/_To_Delete очищена".to_string(),
            ),
            &paths.quarantine,
            "#73DACA",
        );
    } else if failed > 0 {
        send_toast(
            &app,
            "trash",
            &pick(
                lang,
                "Could not delete some items".to_string(),
                "Не удалось удалить часть элементов".to_string(),
            ),
            &pick(
                lang,
                "Files may be open in another app".to_string(),
                "Возможно, файлы открыты в другой программе".to_string(),
            ),
            &paths.quarantine,
            "#E0AF68",
        );
    } else {
        send_toast(
            &app,
            "trash",
            &pick(
                lang,
                "Nothing to delete".to_string(),
                "Нечего удалять".to_string(),
            ),
            &pick(
                lang,
                "Desktop/_To_Delete is empty".to_string(),
                "Desktop/_To_Delete пуста".to_string(),
            ),
            &paths.quarantine,
            "#8B93A7",
        );
    }
}

fn open_in_explorer(target: &Path) {
    if target.is_dir() {
        let _ = Command::new("explorer").arg(target).spawn();
    } else if target.exists() {
        let _ = Command::new("explorer")
            .arg(format!("/select,{}", target.to_string_lossy()))
            .spawn();
    } else if let Some(parent) = target.parent() {
        if parent.is_dir() {
            let _ = Command::new("explorer").arg(parent).spawn();
        }
    }
}

#[tauri::command]
fn open_folder(kind: String) {
    let paths = Paths::get();
    let target = match kind.as_str() {
        "downloads" => paths.downloads,
        "desktop" => paths.desktop,
        "documents" => paths.documents,
        "pictures" => paths.pictures,
        "videos" => paths.videos,
        "music" => paths.music,
        "quarantine" => paths.quarantine,
        "shortcuts" => paths.shortcuts,
        "logs" => paths.log_file,
        "data" => paths.data_dir,
        other => PathBuf::from(other),
    };
    open_in_explorer(&target);
}

#[tauri::command]
fn reveal_in_explorer(path: String) {
    open_in_explorer(Path::new(&path));
}

#[tauri::command]
fn toggle_autostart(app: AppHandle) {
    let paths = Paths::get();
    let lang = app_lang(&app);
    if paths.startup_bat.exists() {
        let _ = fs::remove_file(&paths.startup_bat);
        log_action(&paths, "AUTOSTART: disabled");
        send_toast(
            &app,
            "power",
            &pick(
                lang,
                "Autostart disabled".to_string(),
                "Автозапуск отключён".to_string(),
            ),
            &pick(
                lang,
                "Removed from Windows Startup".to_string(),
                "Удалено из автозагрузки Windows".to_string(),
            ),
            &paths.desktop,
            "#8B93A7",
        );
    } else if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = paths.startup_bat.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let content = format!("@echo off\r\nstart \"\" \"{}\"\r\n", exe.to_string_lossy());
        if fs::write(&paths.startup_bat, content).is_ok() {
            log_action(&paths, "AUTOSTART: enabled");
            send_toast(
                &app,
                "power",
                &pick(
                    lang,
                    "Autostart enabled".to_string(),
                    "Автозапуск включён".to_string(),
                ),
                &pick(
                    lang,
                    "Bento Cleaner will run with Windows".to_string(),
                    "Bento Cleaner будет запускаться вместе с Windows".to_string(),
                ),
                &paths.desktop,
                "#73DACA",
            );
        }
    }
}

#[tauri::command]
fn hide_window(app: AppHandle, label: String) {
    if let Some(win) = app.get_webview_window(&label) {
        let _ = win.hide();
    }
}

#[tauri::command]
fn show_main(app: AppHandle) {
    if let Some(menu) = app.get_webview_window("menu") {
        let _ = menu.hide();
    }
    if let Some(main) = app.get_webview_window("main") {
        let _ = main.unminimize();
        let _ = main.show();
        let _ = main.set_focus();
    }
}

#[tauri::command]
fn quit_app(app: AppHandle) {
    app.exit(0);
}

// ==============================================================================
// ИСКЛЮЧЕНИЯ: КОМАНДЫ ФРОНТЕНДА
// ==============================================================================
#[tauri::command]
fn get_exclusions() -> Vec<String> {
    EXCLUSIONS.lock().unwrap().clone()
}

/// Opens a native Windows dialog to pick a folder (kind="folder") or file (kind="file").
#[tauri::command]
async fn pick_exclusion(app: AppHandle, kind: String) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;

    let picked = if kind == "file" {
        app.dialog().file().blocking_pick_file()
    } else {
        app.dialog().file().blocking_pick_folder()
    };

    Ok(picked
        .and_then(|fp| fp.into_path().ok())
        .map(|p| p.to_string_lossy().into_owned()))
}

#[tauri::command]
fn add_exclusion(app: AppHandle, path: String) -> Result<Vec<String>, String> {
    let norm = normalize_excl(&path);
    if norm.is_empty() {
        return Err("Empty exclusion path".to_string());
    }
    {
        let mut guard = EXCLUSIONS.lock().unwrap();
        if !guard.contains(&norm) {
            guard.push(norm);
            guard.sort();
        }
    }
    save_exclusions(&app)?;
    Ok(EXCLUSIONS.lock().unwrap().clone())
}

#[tauri::command]
fn remove_exclusion(app: AppHandle, path: String) -> Result<Vec<String>, String> {
    let norm = normalize_excl(&path);
    {
        let mut guard = EXCLUSIONS.lock().unwrap();
        guard.retain(|e| *e != norm);
    }
    save_exclusions(&app)?;
    Ok(EXCLUSIONS.lock().unwrap().clone())
}

fn position_menu(menu_win: &tauri::WebviewWindow, position: PhysicalPosition<f64>) {
    if let Ok(Some(monitor)) = menu_win.primary_monitor() {
        let scale = monitor.scale_factor();
        let origin = monitor.position();
        let scr_w = monitor.size().width as i32;
        let scr_h = monitor.size().height as i32;
        let w = (MENU_WIDTH * scale) as i32;
        let h = (MENU_HEIGHT * scale) as i32;
        let tray_x = position.x as i32 - origin.x;
        let tray_y = position.y as i32 - origin.y;
        let rel_x = (tray_x - w / 2).clamp(10, (scr_w - w - 10).max(10));
        let rel_y = if tray_y > scr_h / 2 {
            (tray_y - h - (10.0 * scale) as i32).max(10)
        } else {
            (tray_y + (10.0 * scale) as i32).min((scr_h - h - 10).max(10))
        };
        let _ = menu_win.set_position(PhysicalPosition::new(origin.x + rel_x, origin.y + rel_y));
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let startup_paths = Paths::get();
    ensure_bento_layout(&startup_paths);
    let hub_mode = std::env::args().any(|a| a == "--hub-mode");
    let show_on_start = std::env::args().any(|a| a == "--show");
    let startup_config = load_config(&startup_paths);
    let startup_lang = Lang::from_code(&startup_config.language);
    log_action(&startup_paths, "=== Bento Cleaner RUST/TAURI STARTED ===");

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .manage(Mutex::new(AppState::new(startup_lang)))
        .invoke_handler(tauri::generate_handler![
            get_config,
            set_language,
            get_status,
            toggle_pause,
            undo_last,
            clean_quarantine,
            scan_desktop,
            run_desktop_sweep,
            audit_vpn,
            uninstall_vpn,
            delete_vpn_finding,
            check_running_apps,
            scan_cache,
            clean_cache,
            scan_large_files,
            move_large_file,
            open_folder,
            reveal_in_explorer,
            toggle_autostart,
            hide_window,
            show_main,
            quit_app,
            get_exclusions,
            pick_exclusion,
            add_exclusion,
            remove_exclusion
        ])
        .setup(move |app| {
            let app_handle = app.handle().clone();
            load_exclusions(&app_handle);

            if !hub_mode { // Tray icon
            let tray_icon = app.default_window_icon().cloned().unwrap();
            let _tray = TrayIconBuilder::new()
                .icon(tray_icon)
                .tooltip("Bento Cleaner")
                .on_tray_icon_event(move |tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left | MouseButton::Right,
                        button_state: MouseButtonState::Up,
                        position,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(menu_win) = app.get_webview_window("menu") {
                            if menu_win.is_visible().unwrap_or(false) {
                                let _ = menu_win.hide();
                            } else {
                                position_menu(&menu_win, position);
                                let _ = app.emit_to("menu", "refresh-menu", ());
                                let _ = menu_win.show();
                                let _ = menu_win.set_focus();
                            }
                        }
                    }
                })
                .build(app)?; }

            // Menu hides on focus loss.
            if let Some(menu_win) = app.get_webview_window("menu") {
                let win_clone = menu_win.clone();
                menu_win.on_window_event(move |event| match event {
                    WindowEvent::Focused(false) => {
                        let _ = win_clone.hide();
                    }
                    WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        let _ = win_clone.hide();
                    }
                    _ => {}
                });
            }

            // Main window hides to tray instead of being destroyed.
            if let Some(main_win) = app.get_webview_window("main") {
                if show_on_start { let _ = main_win.show(); let _ = main_win.set_focus(); }
                let win_clone = main_win.clone();
                main_win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = win_clone.hide();
                    }
                });
            }

            // Toast window just hides on close.
            if let Some(toast_win) = app.get_webview_window("toast") {
                let win_clone = toast_win.clone();
                toast_win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = win_clone.hide();
                    }
                });
            }

            // Background Downloads autopilot: single worker + batch toast grouping.
            let (result_tx, result_rx) = mpsc::channel::<ProcessedItem>();
            let collector_handle = app_handle.clone();
            thread::spawn(move || collect_toasts(collector_handle, result_rx));

            let watcher_handle = app_handle.clone();
            thread::spawn(move || autopilot_watcher(watcher_handle, result_tx));

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

