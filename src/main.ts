import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";

// ============================================================================
// TYPES (match Rust serde output)
// ============================================================================
interface AppConfig {
  language: string;
}

interface AppStatus {
  paused: boolean;
  undo_name: string | null;
  quarantine_count: number;
  autostart: boolean;
}

interface ToastPayload {
  kind: string;
  title: string;
  subtitle: string;
  target_path: string;
  accent: string;
}

interface SweepItem {
  name: string;
  path: string;
  size: number;
  kind: string;
  is_dir: boolean;
  target: string;
  new_name: string | null;
}

interface SweepReport {
  items: SweepItem[];
  junk_count: number;
  shortcut_count: number;
  sorted_count: number;
  total_bytes: number;
  quarantine_path: string;
  shortcuts_path: string;
}

interface SweepResult {
  junk_moved: number;
  shortcuts_moved: number;
  sorted_moved: number;
  freed_bytes: number;
  failed: number;
}

interface VpnFinding {
  name: string;
  source: string;
  location: string;
  kind: string;
}

interface VpnReport {
  findings: VpnFinding[];
  registry_scanned: number;
  fs_checked: number;
  scanned_at: string;
}

interface CacheEntry {
  id: string;
  label: string;
  path: string;
  exists: boolean;
  bytes: number;
  files: number;
}

interface CacheReport {
  entries: CacheEntry[];
  total_bytes: number;
  total_files: number;
}

interface CleanResult {
  freed_bytes: number;
  removed: number;
  failed: number;
  remaining_bytes: number;
  entries: CacheEntry[];
  running: string[];
}

interface LargeFile {
  name: string;
  path: string;
  size: number;
  modified: string;
}

interface LargeFilesReport {
  items: LargeFile[];
  total_bytes: number;
  root: string;
  truncated: boolean;
  threshold_mb: number;
}

// ============================================================================
// SVG ICONS
// ============================================================================
const svg = (inner: string) =>
  `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${inner}</svg>`;

const ICONS: Record<string, string> = {
  img: svg(
    '<rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="M21 15l-5-5L5 21"/>'
  ),
  vid: svg(
    '<rect x="2" y="4" width="20" height="16" rx="3"/><polygon points="10 9 15 12 10 15 10 9" fill="currentColor"/>'
  ),
  aud: svg(
    '<path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>'
  ),
  zip: svg(
    '<path d="M21 8v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8"/><path d="M10 12h4"/><rect x="2" y="3" width="20" height="5" rx="1"/>'
  ),
  doc: svg(
    '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h8"/>'
  ),
  code: svg('<path d="m8 6-6 6 6 6"/><path d="m16 6 6 6-6 6"/>'),
  app: svg(
    '<path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/>'
  ),
  batch: svg(
    '<path d="m12 2 9 5-9 5-9-5 9-5z"/><path d="m3 12 9 5 9-5"/><path d="m3 17 9 5 9-5"/>'
  ),
  cache: svg(
    '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v6c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 11v6c0 1.66 4 3 9 3s9-1.34 9-3v-6"/>'
  ),
  trash: svg(
    '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/>'
  ),
  shield: svg(
    '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>'
  ),
  folder: svg(
    '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>'
  ),
  registry: svg(
    '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.01M7 17h.01"/>'
  ),
  shortcut: svg(
    '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14 21 3"/>'
  ),
  checkCircle: svg('<circle cx="12" cy="12" r="9"/><path d="m8.5 12.5 2.5 2.5 4.5-5"/>'),
  inbox: svg(
    '<path d="M3 13h5l1.5 3h5L16 13h5"/><path d="M5 5h14l2 8v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-5z"/>'
  ),
  temp: svg(
    '<path d="M14 14.76V4a2 2 0 0 0-4 0v10.76a4 4 0 1 0 4 0z"/>'
  ),
  globe: svg(
    '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>'
  ),
  chat: svg(
    '<path d="M21 15a2 2 0 0 1-2 2H8l-5 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>'
  ),
  terminal: svg('<path d="m4 17 6-6-6-6"/><path d="M12 19h8"/>'),
  box: svg(
    '<path d="M21 8v8a2 2 0 0 1-1 1.73l-7 4a2 2 0 0 1-2 0l-7-4A2 2 0 0 1 3 16V8a2 2 0 0 1 1-1.73l7-4a2 2 0 0 1 2 0l7 4A2 2 0 0 1 21 8z"/><path d="m3.3 7 8.7 5 8.7-5"/><path d="M12 22V12"/>'
  ),
  pause: svg(
    '<rect x="7" y="5" width="3" height="14" rx="1"/><rect x="14" y="5" width="3" height="14" rx="1"/>'
  ),
  play: svg('<path d="M8 5v14l11-7z"/>'),
  undo: svg('<path d="M9 14 4 9l5-5"/><path d="M4 9h10a6 6 0 0 1 0 12h-3"/>'),
  power: svg('<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>'),
};
// Aliases used by toast kinds coming from folder classification.
ICONS.archive = ICONS.zip;
ICONS.junk = ICONS.trash;

const CACHE_ICONS: Record<string, string> = {
  temp: ICONS.temp,
  chrome: ICONS.globe,
  edge: ICONS.globe,
  opera: ICONS.globe,
  discord: ICONS.chat,
  pip: ICONS.terminal,
  npm: ICONS.box,
};

const SWEEP_ICONS: Record<string, { icon: string; cls: string }> = {
  shortcut: { icon: ICONS.shortcut, cls: "shortcut" },
  doc: { icon: ICONS.doc, cls: "doc" },
  img: { icon: ICONS.img, cls: "img" },
  vid: { icon: ICONS.vid, cls: "vid" },
  aud: { icon: ICONS.aud, cls: "aud" },
  code: { icon: ICONS.code, cls: "code" },
  archive: { icon: ICONS.archive, cls: "archive" },
  junk: { icon: ICONS.junk, cls: "junk" },
  app: { icon: ICONS.app, cls: "app" },
};

// ============================================================================
// I18N (RU / EN)
// ============================================================================
type Lang = "en" | "ru";

let lang: Lang = "en";

const STRINGS: Record<Lang, Record<string, string>> = {
  en: {
    winMin: "Minimize",
    winClose: "Hide to tray",
    tabSweep: "Desktop Sweep",
    tabVpn: "VPN Audit",
    tabCache: "Smart Cache",
    tabLarge: "Large Files",

    btnScan: "Scan",
    sweepRun: "Sweep",
    sweepScanning: "Scanning Desktop…",
    sweepClean: "Desktop is clean — nothing to sweep.",
    sweepFound: "Found {items} on Desktop.",
    sweepScanFailed: "Scan failed: {err}",
    sweepSweeping: "Sweeping Desktop…",
    sweepNothing: "Nothing to sweep.",
    sweepDone: "Swept: {parts} ({size} moved)",
    sweepFailed: "Sweep failed: {err}",
    sweepFailedItems: "{n} failed",
    sweepSortedFiles: "{files} sorted",
    sweepToDelete: "{files} → _To_Delete",
    sweepShortcuts: "{shortcuts} → _Shortcuts",
    reasonShortcut: "Shortcut → _Shortcuts",
    reasonDoc: "Document → My_Docs/Study",
    reasonImage: "Image → Pictures/Photos",
    reasonScreenshot: "Screenshot → Pictures/Screenshots",
    reasonVideo: "Video → Videos/Clips",
    reasonArchive: "Archive → My_Docs/Archives_&_Mods",
    reasonJunk: "Other file → _To_Delete",
    reasonFolder: "Folder → {target}",
    reasonRename: "rename",

    vpnRun: "Run Audit",
    vpnRunning: "Auditing…",
    vpnSourceRegistry: "Registry",
    vpnInitial: "Run an audit to look for third-party VPN and proxy traces.",
    vpnClean: "No third-party VPN or proxy leftovers found.",
    vpnUninstall: "Uninstall",
    vpnOpen: "Open",
    vpnDelete: "Delete",
    vpnScanningMsg: "Scanning registry and user folders…",
    vpnFindingsMsg: "{findings} · scanned at {time}",
    vpnCleanMsg: "Clean · scanned at {time}",
    vpnAuditFailed: "Audit failed: {err}",
    vpnMoved: "Moved to Desktop/_To_Delete: {path}",
    vpnDeleteFailed: "Delete failed: {err}",
    vpnUninstallStarted: "Uninstaller launched. Refreshing list…",
    vpnUninstallFailed: "Uninstall failed: {err}",

    cacheScan: "Scan",
    cacheClean: "Clean Selected",
    cacheCleanAnyway: "Clean Anyway",
    cacheMeasuring: "Measuring cache sizes…",
    cacheNoLocations: "No cache locations detected.",
    cacheNotFound: "Not found on this system",
    cacheFilesCount: "{n} files",
    cacheTemp: "Temporary Files (%TEMP%)",
    cacheCanClean: "{size} of cache can be cleaned.",
    cacheEmpty: "Caches are already empty.",
    cacheScanFailed: "Scan failed: {err}",
    cacheSelectOne: "Select at least one cache to clean.",
    cacheCleaning: "Cleaning selected caches…",
    cacheFreed: "Freed {size}",
    cacheResult: "{parts}",
    cacheRemoved: "{items} removed",
    cacheInUse: "{n} in use",
    cacheCleanFailed: "Clean failed: {err}",
    cacheRunningScan: "Running now: {apps}. Close them before cleaning for best results.",
    cacheRunningConfirm: "Running now: {apps}. Press the button again to clean anyway.",
    appOpera: "Opera GX",
    appChrome: "Google Chrome",
    appEdge: "Microsoft Edge",
    appDiscord: "Discord",

    largeScopeUser: "User folder",
    largeScopeDrive: "C:\\ drive",
    largeScan: "Scan",
    largeScanning: "Scanning…",
    largeInitial: "Scan to find files over 200 MB.",
    largeScanningList: "Scanning for large files…",
    largeEmpty: "No files over 200 MB found.",
    largeTruncated: "Showing the {n} largest files.",
    largeFoundTruncated: "{items} · {size} total · showing the {n} largest",
    largeMove: "Move to _To_Delete",
    largeMoveTitle: "Move to Desktop/_To_Delete",
    largeModified: "Modified {date}",
    largeScanningMsg: "Scanning for files over 200 MB…",
    largeFoundMsg: "{items} · {size} total",
    largeNoneMsg: "Nothing over 200 MB found.",
    largeScanFailed: "Scan failed: {err}",
    largeMovedMsg: "Moved to Desktop/_To_Delete: {name}",
    largeMoveFailed: "Move failed: {err}",

    autoActive: "Autopilot active",
    autoPaused: "Autopilot paused",

    summaryIdle: "Not scanned yet",
    summaryScanning: "Scanning…",
    summaryLine: "{items} · {size}",
    footerQuarantineLink: "_To_Delete: {items} · Empty",
    footerQuarantineTitle: "Empty _To_Delete (move to Recycle Bin)",
    exclBtnLabel: "Exclusions:",
    exclBtnTitle: "Exclusions",
    exclTitle: "Exclusions",
    exclDesc: "Folders and files here are never scanned, moved or cleaned.",
    exclAddFolder: "Add folder…",
    exclAddFile: "Add file…",
    exclEmpty: "No exclusions yet.",
    exclRemove: "Remove",
    modalClose: "Close",

    menuOpen: "Open Bento Cleaner",
    menuPause: "Pause autopilot",
    menuResume: "Resume autopilot",
    menuUndo: "Undo last move",
    menuUndoNamed: "Undo: {name}",
    menuRestoreTitle: "Restore {name}",
    menuNothingUndo: "Nothing to undo",
    menuEmpty: "Empty _To_Delete ({n})",
    menuEmptyDefault: "Empty _To_Delete (0)",
    menuDesktop: "Open Desktop",
    menuDownloads: "Open Downloads",
    menuLogs: "Open Logs",
    menuAutostartOn: "Autostart: On",
    menuAutostartOff: "Autostart: Off",
    menuQuit: "Quit",
    menuQuarantineTitle: "Items in Desktop/_To_Delete",

    toastTitle: "File moved",
    toastSub: "Destination",
  },
  ru: {
    winMin: "Свернуть",
    winClose: "Скрыть в трей",
    tabSweep: "Рабочий стол",
    tabVpn: "VPN-аудит",
    tabCache: "Умный кэш",
    tabLarge: "Большие файлы",

    btnScan: "Сканировать",
    sweepRun: "Разложить",
    sweepScanning: "Сканирование рабочего стола…",
    sweepClean: "Рабочий стол чист — нечего разбирать.",
    sweepFound: "Найдено на рабочем столе: {items}.",
    sweepScanFailed: "Ошибка сканирования: {err}",
    sweepSweeping: "Разбираем рабочий стол…",
    sweepNothing: "Нечего разбирать.",
    sweepDone: "Готово: {parts} ({size} перенесено)",
    sweepFailed: "Ошибка: {err}",
    sweepFailedItems: "не удалось: {n}",
    sweepSortedFiles: "разложено: {files}",
    sweepToDelete: "{files} → _To_Delete",
    sweepShortcuts: "{shortcuts} → _Shortcuts",
    reasonShortcut: "Ярлык → _Shortcuts",
    reasonDoc: "Документ → My_Docs/Study",
    reasonImage: "Изображение → Pictures/Photos",
    reasonScreenshot: "Скриншот → Pictures/Screenshots",
    reasonVideo: "Видео → Videos/Clips",
    reasonArchive: "Архив → My_Docs/Archives_&_Mods",
    reasonJunk: "Прочее → _To_Delete",
    reasonFolder: "Папка → {target}",
    reasonRename: "переименовать",

    vpnRun: "Запустить аудит",
    vpnRunning: "Проверка…",
    vpnSourceRegistry: "Реестр",
    vpnInitial: "Запустите аудит, чтобы найти следы сторонних VPN и прокси.",
    vpnClean: "Следов сторонних VPN и прокси не найдено.",
    vpnUninstall: "Деинсталлировать",
    vpnOpen: "Открыть",
    vpnDelete: "Удалить",
    vpnScanningMsg: "Сканируем реестр и папки пользователя…",
    vpnFindingsMsg: "{findings} · проверено в {time}",
    vpnCleanMsg: "Чисто · проверено в {time}",
    vpnAuditFailed: "Ошибка аудита: {err}",
    vpnMoved: "Перенесено в Desktop/_To_Delete: {path}",
    vpnDeleteFailed: "Не удалось удалить: {err}",
    vpnUninstallStarted: "Запущен деинсталлятор. Обновляем список…",
    vpnUninstallFailed: "Не удалось запустить удаление: {err}",

    cacheScan: "Сканировать",
    cacheClean: "Очистить выбранное",
    cacheCleanAnyway: "Всё равно очистить",
    cacheMeasuring: "Измеряем размер кэша…",
    cacheNoLocations: "Папки кэша не найдены.",
    cacheNotFound: "Не найдено в системе",
    cacheFilesCount: "файлов: {n}",
    cacheTemp: "Временные файлы (%TEMP%)",
    cacheCanClean: "Можно очистить: {size}.",
    cacheEmpty: "Кэш уже пуст.",
    cacheScanFailed: "Ошибка сканирования: {err}",
    cacheSelectOne: "Выберите хотя бы один кэш для очистки.",
    cacheCleaning: "Очищаем выбранные кэши…",
    cacheFreed: "Освобождено {size}",
    cacheResult: "{parts}",
    cacheRemoved: "Удалено: {items}",
    cacheInUse: "занято: {n}",
    cacheCleanFailed: "Ошибка очистки: {err}",
    cacheRunningScan: "Сейчас запущены: {apps}. Закройте их перед очисткой для лучшего результата.",
    cacheRunningConfirm: "Сейчас запущены: {apps}. Нажмите кнопку ещё раз, чтобы очистить всё равно.",
    appOpera: "Opera GX",
    appChrome: "Google Chrome",
    appEdge: "Microsoft Edge",
    appDiscord: "Discord",

    largeScopeUser: "Папка пользователя",
    largeScopeDrive: "Диск C:\\",
    largeScan: "Сканировать",
    largeScanning: "Сканирование…",
    largeInitial: "Запустите сканирование, чтобы найти файлы больше 200 МБ.",
    largeScanningList: "Ищем большие файлы…",
    largeEmpty: "Файлы больше 200 МБ не найдены.",
    largeTruncated: "Показаны {n} самых больших файлов.",
    largeFoundTruncated: "{items} · всего {size} · показаны {n} самых больших",
    largeMove: "В _To_Delete",
    largeMoveTitle: "Перенести в Desktop/_To_Delete",
    largeModified: "Изменён {date}",
    largeScanningMsg: "Ищем файлы больше 200 МБ…",
    largeFoundMsg: "Найдено: {items} · всего {size}",
    largeNoneMsg: "Файлов больше 200 МБ не найдено.",
    largeScanFailed: "Ошибка сканирования: {err}",
    largeMovedMsg: "Перенесено в Desktop/_To_Delete: {name}",
    largeMoveFailed: "Не удалось перенести: {err}",

    autoActive: "Автопилот активен",
    autoPaused: "Автопилот на паузе",

    summaryIdle: "Ещё не проверено",
    summaryScanning: "Сканирование…",
    summaryLine: "{items} · {size}",
    footerQuarantineLink: "_To_Delete: {items} · Очистить",
    footerQuarantineTitle: "Очистить _To_Delete (в корзину)",
    exclBtnLabel: "Исключения:",
    exclBtnTitle: "Исключения",
    exclTitle: "Исключения",
    exclDesc: "Папки и файлы отсюда никогда не сканируются, не перемещаются и не очищаются.",
    exclAddFolder: "Добавить папку…",
    exclAddFile: "Добавить файл…",
    exclEmpty: "Пока нет исключений.",
    exclRemove: "Убрать",
    modalClose: "Закрыть",

    menuOpen: "Открыть Bento Cleaner",
    menuPause: "Пауза автопилота",
    menuResume: "Возобновить автопилот",
    menuUndo: "Отменить последний перенос",
    menuUndoNamed: "Отменить: {name}",
    menuRestoreTitle: "Вернуть {name}",
    menuNothingUndo: "Нечего отменять",
    menuEmpty: "Очистить _To_Delete ({n})",
    menuEmptyDefault: "Очистить _To_Delete (0)",
    menuDesktop: "Открыть рабочий стол",
    menuDownloads: "Открыть загрузки",
    menuLogs: "Открыть журнал",
    menuAutostartOn: "Автозапуск: вкл",
    menuAutostartOff: "Автозапуск: выкл",
    menuQuit: "Выход",
    menuQuarantineTitle: "Элементов в Desktop/_To_Delete",

    toastTitle: "Файл перемещён",
    toastSub: "Назначение",
  },
};

type Params = Record<string, string | number>;

function t(key: string, params?: Params): string {
  let text = STRINGS[lang][key] ?? STRINGS.en[key] ?? key;
  if (params) {
    for (const [name, value] of Object.entries(params)) {
      text = text.split(`{${name}}`).join(String(value));
    }
  }
  return text;
}

type CountKind = "item" | "file" | "finding" | "shortcut" | "folder";

const RU_FORMS: Record<CountKind, [string, string, string]> = {
  item: ["элемент", "элемента", "элементов"],
  file: ["файл", "файла", "файлов"],
  finding: ["находка", "находки", "находок"],
  shortcut: ["ярлык", "ярлыка", "ярлыков"],
  folder: ["папка", "папки", "папок"],
};

const EN_FORMS: Record<CountKind, [string, string]> = {
  item: ["item", "items"],
  file: ["file", "files"],
  finding: ["finding", "findings"],
  shortcut: ["shortcut", "shortcuts"],
  folder: ["folder", "folders"],
};

function countLabel(n: number, kind: CountKind): string {
  if (lang === "ru") {
    const forms = RU_FORMS[kind];
    const abs = Math.abs(n) % 100;
    const last = abs % 10;
    let word = forms[2];
    if (abs > 10 && abs < 20) word = forms[2];
    else if (last > 1 && last < 5) word = forms[1];
    else if (last === 1) word = forms[0];
    return `${n} ${word}`;
  }
  const forms = EN_FORMS[kind];
  return `${n} ${n === 1 ? forms[0] : forms[1]}`;
}

const langHooks: Array<() => void> = [];

function onLangChange(hook: () => void): void {
  langHooks.push(hook);
}

function syncLangButtons(): void {
  document.querySelectorAll<HTMLButtonElement>(".lang-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.lang === lang);
  });
}

function applyStatic(): void {
  document.querySelectorAll<HTMLElement>("[data-i18n]").forEach((node) => {
    const key = node.dataset.i18n;
    if (key) node.textContent = t(key);
  });
  document.querySelectorAll<HTMLElement>("[data-i18n-title]").forEach((node) => {
    const key = node.dataset.i18nTitle;
    if (key) node.title = t(key);
  });
  document.querySelectorAll<HTMLElement>("[data-i18n-html]").forEach((node) => {
    const key = node.dataset.i18nHtml;
    if (key) node.innerHTML = t(key);
  });
  document.documentElement.lang = lang;
}

// ============================================================================
// HELPERS
// ============================================================================
function el<T extends HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

function esc(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      default:
        return "&#39;";
    }
  });
}

function fmtBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const digits = value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[idx]}`;
}

type Tone = "ok" | "warn" | "error";

function setMsg(id: string, text: string, tone?: Tone): void {
  const node = el<HTMLDivElement>(id);
  node.textContent = text;
  node.className = tone ? `panel-msg ${tone}` : "panel-msg";
}

interface MsgState {
  key: string;
  params?: Params | (() => Params);
  tone?: Tone;
}

const panelMsgs: Record<string, MsgState | null> = {};

function resolveParams(state: MsgState): Params | undefined {
  return typeof state.params === "function" ? state.params() : state.params;
}

/** Stores the message as a translation key so it re-renders when language changes. */
function showMsg(id: string, state: MsgState | null): void {
  panelMsgs[id] = state;
  if (!state) {
    setMsg(id, "");
    return;
  }
  setMsg(id, t(state.key, resolveParams(state)), state.tone);
}

function refreshMsgs(): void {
  for (const [id, state] of Object.entries(panelMsgs)) {
    if (state) setMsg(id, t(state.key, resolveParams(state)), state.tone);
  }
}

function emptyHtml(icon: string, text: string): string {
  const label = text ? `<span>${esc(text)}</span>` : "";
  return `<div class="empty">${icon}${label}</div>`;
}

/** One-line summary above each list; re-rendered on language change like panelMsgs. */
const summaries: Record<string, MsgState | null> = {};

function setSummary(id: string, state: MsgState | null): void {
  summaries[id] = state;
  const node = el<HTMLElement>(`${id}-summary`);
  if (!node) return;
  node.textContent = state ? t(state.key, resolveParams(state)) : "";
}

function refreshSummaries(): void {
  for (const [id, state] of Object.entries(summaries)) {
    if (state) setSummary(id, state);
  }
}

function applyLanguage(next: Lang): void {
  lang = next;
  applyStatic();
  syncLangButtons();
  for (const hook of langHooks) {
    try {
      hook();
    } catch (err) {
      console.error("[bento] language hook failed:", err);
    }
  }
  refreshMsgs();
  refreshSummaries();
}

async function initLanguage(): Promise<void> {
  let next: Lang = "en";
  try {
    const cfg = await invoke<AppConfig>("get_config");
    next = cfg.language === "ru" ? "ru" : "en";
  } catch (err) {
    console.error("[bento] config load failed:", err);
  }
  applyLanguage(next);
}

async function changeLanguage(next: Lang): Promise<void> {
  if (next === lang) return;
  applyLanguage(next);
  try {
    await invoke("set_language", { lang: next });
  } catch (err) {
    console.error("[bento] saving language failed:", err);
  }
}

const currentWin = getCurrentWebviewWindow();
const label = currentWin.label;

// Other windows react to the language saved by the main window.
void listen<string>("language-changed", (event) => {
  const next: Lang = event.payload === "ru" ? "ru" : "en";
  if (next !== lang) applyLanguage(next);
}).catch((err) => console.error("[bento] language listener failed:", err));

// ============================================================================
// TRAY MENU WINDOW
// ============================================================================
function initMenu(): void {
  el("view-menu").classList.remove("hidden");

  const statusDot = el<HTMLSpanElement>("status-dot");
  const statusSub = el<HTMLSpanElement>("status-sub");
  const pill = el<HTMLSpanElement>("menu-quarantine");
  const lblPause = el<HTMLSpanElement>("lbl-pause");
  const lblUndo = el<HTMLSpanElement>("lbl-undo");
  const lblClean = el<HTMLSpanElement>("lbl-clean");
  const lblAutostart = el<HTMLSpanElement>("lbl-autostart");

  const refreshMenu = async () => {
    try {
      const st = await invoke<AppStatus>("get_status");
      statusDot.className = st.paused ? "dot paused" : "dot active";
      statusSub.textContent = st.paused ? t("autoPaused") : t("autoActive");
      pill.textContent = st.quarantine_count > 99 ? "99+" : String(st.quarantine_count);
      pill.title = t("menuQuarantineTitle");
      lblPause.textContent = st.paused ? t("menuResume") : t("menuPause");
      if (st.undo_name) {
        const short = st.undo_name.length > 16 ? `${st.undo_name.slice(0, 15)}…` : st.undo_name;
        lblUndo.textContent = t("menuUndoNamed", { name: short });
        lblUndo.title = t("menuRestoreTitle", { name: st.undo_name });
      } else {
        lblUndo.textContent = t("menuUndo");
        lblUndo.title = t("menuNothingUndo");
      }
      lblClean.textContent = t("menuEmpty", { n: st.quarantine_count });
      lblAutostart.textContent = st.autostart ? t("menuAutostartOn") : t("menuAutostartOff");
    } catch (err) {
      console.error("[bento] refresh menu failed:", err);
    }
  };

  const hideMenu = () => invoke("hide_window", { label: "menu" });

  const runMenuAction = async (cmd: string, args?: Record<string, unknown>) => {
    try {
      await hideMenu();
      await invoke(cmd, args);
    } catch (err) {
      console.error(`[bento] ${cmd} failed:`, err);
    }
  };

  el("btn-open").addEventListener("click", () => void runMenuAction("show_main"));
  el("btn-pause").addEventListener("click", () => void runMenuAction("toggle_pause"));
  el("btn-undo").addEventListener("click", () => void runMenuAction("undo_last"));
  el("btn-clean").addEventListener("click", () => void runMenuAction("clean_quarantine"));
  document.getElementById("btn-desktop")?.addEventListener("click", () =>
    void runMenuAction("open_folder", { kind: "desktop" })
  );
  document.getElementById("btn-downloads")?.addEventListener("click", () =>
    void runMenuAction("open_folder", { kind: "downloads" })
  );
  document.getElementById("btn-logs")?.addEventListener("click", () =>
    void runMenuAction("open_folder", { kind: "logs" })
  );
  el("btn-autostart").addEventListener("click", () => void runMenuAction("toggle_autostart"));
  el("btn-quit").addEventListener("click", () => {
    void invoke("quit_app").catch((err) => console.error("[bento] quit failed:", err));
  });

  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      void hideMenu().catch(() => undefined);
    }
  });

  void listen("refresh-menu", () => {
    void refreshMenu();
  });
  void listen<string>("language-changed", (event) => {
    const next: Lang = event.payload === "ru" ? "ru" : "en";
    if (next !== lang) applyLanguage(next);
    void refreshMenu();
  }).catch((err) => console.error("[bento] menu language listener failed:", err));
  window.addEventListener("focus", () => {
    void refreshMenu();
  });
  void refreshMenu();
}

// ============================================================================
// TOAST WINDOW
// ============================================================================
function initToast(): void {
  el("view-toast").classList.remove("hidden");

  const toastBox = el<HTMLDivElement>("toast-box");
  const badge = el<HTMLDivElement>("toast-badge");
  const titleEl = el<HTMLDivElement>("toast-title");
  const subEl = el<HTMLDivElement>("toast-sub");
  const progress = el<HTMLDivElement>("toast-progress");

  const TOAST_MS = 3200;
  let toastTimer: number | undefined;
  let toastTarget = "";
  let toastGeneration = 0;
  let toastClicking = false;
  let lastToast: ToastPayload | null = null;

  const stopToastTimer = () => {
    if (toastTimer !== undefined) {
      window.clearInterval(toastTimer);
      toastTimer = undefined;
    }
  };

  toastBox.addEventListener("click", async () => {
    if (toastClicking) return;
    toastClicking = true;
    const target = toastTarget;
    toastGeneration += 1;
    stopToastTimer();
    try {
      await invoke("hide_window", { label: "toast" });
      if (target) {
        await invoke("reveal_in_explorer", { path: target });
      }
    } catch (err) {
      console.error("[bento] toast open failed:", err);
    }
    toastClicking = false;
  });

  onLangChange(() => {
    // Keep an already localized backend toast visible while the language changes.
    if (lastToast) {
      titleEl.textContent = lastToast.title;
      subEl.textContent = lastToast.subtitle;
    }
  });

  void listen<ToastPayload>("show-toast", (event) => {
    const p = event.payload;
    lastToast = p;
    toastTarget = p.target_path;
    toastClicking = false;
    titleEl.textContent = p.title;
    subEl.textContent = p.subtitle;
    titleEl.title = p.title;
    subEl.title = p.subtitle;

    badge.innerHTML = ICONS[p.kind] ?? ICONS.doc;
    badge.style.color = p.accent;
    badge.style.background = `${p.accent}1F`;
    badge.style.border = `1px solid ${p.accent}40`;
    progress.style.background = p.accent;
    progress.style.width = "100%";

    // Retrigger the slide-in animation for every new toast.
    toastBox.classList.remove("pop");
    void toastBox.offsetWidth;
    toastBox.classList.add("pop");

    stopToastTimer();
    toastGeneration += 1;
    const generation = toastGeneration;
    const started = performance.now();

    // Fixed 3.2 s lifetime (no pause on hover).
    toastTimer = window.setInterval(() => {
      if (generation !== toastGeneration) {
        stopToastTimer();
        return;
      }
      const elapsed = performance.now() - started;
      const pct = Math.max(0, 100 - (elapsed / TOAST_MS) * 100);
      progress.style.width = `${pct}%`;
      if (elapsed >= TOAST_MS) {
        stopToastTimer();
        void invoke("hide_window", { label: "toast" }).catch(() => undefined);
      }
    }, 40);
  });
}

// ============================================================================
// MAIN WINDOW
// ============================================================================
function initMain(): void {
  el("view-main").classList.remove("hidden");

  document.getElementById("win-min")?.addEventListener("click", () => {
    void currentWin.minimize().catch((err) => console.error("[bento] minimize failed:", err));
  });
  el("win-close").addEventListener("click", () => {
    void currentWin.hide().catch((err) => console.error("[bento] hide failed:", err));
  });

  document.querySelectorAll<HTMLButtonElement>(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next: Lang = btn.dataset.lang === "ru" ? "ru" : "en";
      void changeLanguage(next);
    });
  });

  // ----- Footer: autopilot dot (titlebar) + quarantine link (bottom) -----
  let footerStatus: AppStatus | null = null;
  const renderFooter = () => {
    if (!footerStatus) return;
    const st = footerStatus;
    const dot = el<HTMLSpanElement>("main-dot");
    dot.className = st.paused ? "bento-pulse paused" : "bento-pulse";
    dot.title = st.paused ? t("autoPaused") : t("autoActive");
    const qText = el<HTMLSpanElement>("quarantine-text");
    if (qText) {
      qText.textContent = t("footerQuarantineLink", {
        items: countLabel(st.quarantine_count, "item"),
      });
    }
  };
  const refreshFooter = async () => {
    try {
      footerStatus = await invoke<AppStatus>("get_status");
      renderFooter();
    } catch {
      /* status refresh is best-effort */
    }
  };

  // ==========================================================================
  // DESKTOP SWEEP
  // ==========================================================================
  const sweepScanBtn = el<HTMLButtonElement>("sweep-scan");
  const sweepRunBtn = el<HTMLButtonElement>("sweep-run");
  const sweepList = el<HTMLDivElement>("sweep-list");
  let sweepReport: SweepReport | null = null;
  let sweepBusy = false;
  const selectedSweepPaths = new Set<string>();

  const sweepReason = (item: SweepItem): string => {
    let reason: string;
    if (item.is_dir) {
      reason = t("reasonFolder", { target: item.target });
    } else {
      switch (item.kind) {
        case "shortcut":
          reason = t("reasonShortcut");
          break;
        case "doc":
          reason = t("reasonDoc");
          break;
        case "img":
          reason = item.target.includes("Screenshots") ? t("reasonScreenshot") : t("reasonImage");
          break;
        case "vid":
          reason = t("reasonVideo");
          break;
        case "archive":
          reason = t("reasonArchive");
          break;
        default:
          reason = t("reasonJunk");
      }
    }
    if (item.new_name) reason += ` · ${t("reasonRename")} → ${item.new_name}`;
    return reason;
  };

  const setSweepButtons = () => {
    sweepScanBtn.disabled = sweepBusy;
    sweepRunBtn.disabled = sweepBusy || !sweepReport || selectedSweepPaths.size === 0;
    const count = selectedSweepPaths.size;
    sweepRunBtn.textContent = count > 0 ? `${t("sweepRun")} (${count})` : t("sweepRun");
  };

  const renderSweep = (report: SweepReport, resetSelection: boolean) => {
    if (resetSelection) {
      selectedSweepPaths.clear();
      report.items.forEach((item) => selectedSweepPaths.add(item.path));
    } else {
      const available = new Set(report.items.map((item) => item.path));
      Array.from(selectedSweepPaths).forEach((p) => {
        if (!available.has(p)) selectedSweepPaths.delete(p);
      });
    }

    if (report.items.length === 0) {
      setSummary("sweep", { key: "sweepClean" });
      sweepList.innerHTML = emptyHtml(ICONS.checkCircle, "");
      setSweepButtons();
      return;
    }

    setSummary("sweep", {
      key: "summaryLine",
      params: () => ({
        items: countLabel(report.items.length, "item"),
        size: fmtBytes(report.total_bytes),
      }),
    });

    sweepList.innerHTML = report.items
      .map((item) => {
        const meta = SWEEP_ICONS[item.kind] ?? SWEEP_ICONS.junk;
        const checked = selectedSweepPaths.has(item.path) ? "checked" : "";
        return `<label class="row sweep-row" title="${esc(item.path)}">
  <input type="checkbox" data-sweep-path="${esc(item.path)}" ${checked} />
  <div class="item-icon ${meta.cls}">${meta.icon}</div>
  <div class="row-main">
    <div class="row-title">${esc(item.name)}</div>
    <div class="row-sub">${esc(sweepReason(item))}</div>
  </div>
  <div class="row-side">${fmtBytes(item.size)}</div>
</label>`;
      })
      .join("");

    sweepList.querySelectorAll<HTMLInputElement>("input[data-sweep-path]").forEach((cb) => {
      cb.addEventListener("change", () => {
        const p = cb.dataset.sweepPath;
        if (!p) return;
        if (cb.checked) {
          selectedSweepPaths.add(p);
        } else {
          selectedSweepPaths.delete(p);
        }
        setSweepButtons();
      });
    });

    setSweepButtons();
  };

  const loadSweep = async (silent = false) => {
    if (sweepBusy) return;
    sweepBusy = true;
    setSweepButtons();
    if (!silent) showMsg("sweep-msg", { key: "sweepScanning" });
    try {
      const report = await invoke<SweepReport>("scan_desktop");
      sweepReport = report;
      renderSweep(report, true);
      if (!silent) {
        if (report.items.length > 0) {
          showMsg("sweep-msg", {
            key: "sweepFound",
            params: () => ({ items: countLabel(report.items.length, "item") }),
          });
        } else {
          showMsg("sweep-msg", null);
        }
      }
    } catch (err) {
      showMsg("sweep-msg", { key: "sweepScanFailed", params: { err: String(err) }, tone: "error" });
    } finally {
      sweepBusy = false;
      setSweepButtons();
    }
  };

  const runSweep = async () => {
    if (sweepBusy) return;
    const selected = Array.from(selectedSweepPaths);
    if (selected.length === 0) return;
    sweepBusy = true;
    setSweepButtons();
    showMsg("sweep-msg", { key: "sweepSweeping" });
    try {
      const res = await invoke<SweepResult>("run_desktop_sweep", { selected });
      const report = await invoke<SweepReport>("scan_desktop");
      sweepReport = report;
      renderSweep(report, true);
      const makeParts = (): string[] => {
        const parts: string[] = [];
        if (res.junk_moved > 0) {
          parts.push(t("sweepToDelete", { files: countLabel(res.junk_moved, "file") }));
        }
        if (res.shortcuts_moved > 0) {
          parts.push(
            t("sweepShortcuts", { shortcuts: countLabel(res.shortcuts_moved, "shortcut") })
          );
        }
        if (res.sorted_moved > 0) {
          parts.push(t("sweepSortedFiles", { files: countLabel(res.sorted_moved, "file") }));
        }
        if (res.failed > 0) parts.push(t("sweepFailedItems", { n: res.failed }));
        return parts;
      };
      if (makeParts().length > 0) {
        showMsg("sweep-msg", {
          key: "sweepDone",
          params: () => ({ parts: makeParts().join(" · "), size: fmtBytes(res.freed_bytes) }),
          tone: res.failed > 0 ? "warn" : "ok",
        });
      } else {
        showMsg("sweep-msg", { key: "sweepNothing" });
      }
      void refreshFooter();
    } catch (err) {
      showMsg("sweep-msg", { key: "sweepFailed", params: { err: String(err) }, tone: "error" });
    } finally {
      sweepBusy = false;
      setSweepButtons();
    }
  };

  sweepScanBtn.addEventListener("click", () => void loadSweep());
  sweepRunBtn.addEventListener("click", () => void runSweep());

  // ==========================================================================
  // VPN AUDIT
  // ==========================================================================
  const vpnRunBtn = el<HTMLButtonElement>("vpn-run");
  const vpnList = el<HTMLDivElement>("vpn-list");
  let vpnBusy = false;
  let vpnLoaded = false;
  let vpnActionBusy = false;
  let lastVpnReport: VpnReport | null = null;

  const renderVpn = (report: VpnReport) => {
    lastVpnReport = report;
    setSummary("vpn", {
      key: report.findings.length > 0 ? "vpnFindingsMsg" : "vpnCleanMsg",
      params: () => ({
        findings: countLabel(report.findings.length, "finding"),
        time: report.scanned_at,
      }),
    });

    if (report.findings.length === 0) {
      vpnList.innerHTML = emptyHtml(ICONS.shield, t("vpnClean"));
      return;
    }

    vpnList.innerHTML = report.findings
      .map((finding) => {
        const isRegistry = finding.kind === "registry";
        const icon = isRegistry ? ICONS.registry : ICONS.folder;
        const iconClass = isRegistry ? "registry" : "folder";
        const sourceLabel = finding.source.startsWith("Registry")
          ? `${t("vpnSourceRegistry")}${finding.source.slice("Registry".length)}`
          : finding.source;
        const actionBtns = isRegistry
          ? `<button class="mini-btn danger" data-uninstall="${esc(finding.location)}">${esc(t("vpnUninstall"))}</button>`
          : `<button class="mini-btn" data-reveal="${esc(finding.location)}">${esc(t("vpnOpen"))}</button>
             <button class="mini-btn danger" data-delete="${esc(finding.location)}">${esc(t("vpnDelete"))}</button>`;
        return `<div class="row" title="${esc(finding.location)}">
  <div class="item-icon ${iconClass}">${icon}</div>
  <div class="row-main">
    <div class="row-title">${esc(finding.name)}</div>
    <div class="row-sub">${esc(finding.location)}</div>
  </div>
  <div class="row-side">
    <span class="badge">${esc(sourceLabel)}</span>
    <div class="row-actions">${actionBtns}</div>
  </div>
</div>`;
      })
      .join("");

    vpnList.querySelectorAll<HTMLButtonElement>("[data-reveal]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const target = btn.dataset.reveal;
        if (target) {
          void invoke("reveal_in_explorer", { path: target }).catch((err) =>
            console.error("[bento] reveal failed:", err)
          );
        }
      });
    });

    vpnList.querySelectorAll<HTMLButtonElement>("[data-delete]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const target = btn.dataset.delete;
        if (!target || vpnActionBusy) return;
        vpnActionBusy = true;
        btn.disabled = true;
        try {
          await invoke("delete_vpn_finding", { location: target });
          await runVpn();
          showMsg("vpn-msg", { key: "vpnMoved", params: { path: target }, tone: "ok" });
          void refreshFooter();
        } catch (err) {
          showMsg("vpn-msg", {
            key: "vpnDeleteFailed",
            params: { err: String(err) },
            tone: "error",
          });
          btn.disabled = false;
        } finally {
          vpnActionBusy = false;
        }
      });
    });

    vpnList.querySelectorAll<HTMLButtonElement>("[data-uninstall]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const target = btn.dataset.uninstall;
        if (!target || vpnActionBusy) return;
        vpnActionBusy = true;
        btn.disabled = true;
        try {
          await invoke("uninstall_vpn", { location: target });
          showMsg("vpn-msg", { key: "vpnUninstallStarted", tone: "ok" });
          window.setTimeout(() => void runVpn(), 1500);
        } catch (err) {
          showMsg("vpn-msg", {
            key: "vpnUninstallFailed",
            params: { err: String(err) },
            tone: "error",
          });
          btn.disabled = false;
        } finally {
          vpnActionBusy = false;
        }
      });
    });
  };

  const runVpn = async () => {
    if (vpnBusy) return;
    vpnBusy = true;
    vpnRunBtn.disabled = true;
    vpnRunBtn.textContent = t("vpnRunning");
    showMsg("vpn-msg", { key: "vpnScanningMsg" });
    try {
      const report = await invoke<VpnReport>("audit_vpn");
      vpnLoaded = true;
      renderVpn(report);
      if (report.findings.length > 0) {
        showMsg("vpn-msg", {
          key: "vpnFindingsMsg",
          params: () => ({
            findings: countLabel(report.findings.length, "finding"),
            time: report.scanned_at,
          }),
          tone: "warn",
        });
      } else {
        showMsg("vpn-msg", {
          key: "vpnCleanMsg",
          params: { time: report.scanned_at },
          tone: "ok",
        });
      }
    } catch (err) {
      showMsg("vpn-msg", { key: "vpnAuditFailed", params: { err: String(err) }, tone: "error" });
    } finally {
      vpnBusy = false;
      vpnRunBtn.disabled = false;
      vpnRunBtn.textContent = t("vpnRun");
    }
  };

  vpnRunBtn.addEventListener("click", () => void runVpn());

  // ==========================================================================
  // SMART CACHE
  // ==========================================================================
  const cacheScanBtn = el<HTMLButtonElement>("cache-scan");
  const cacheCleanBtn = el<HTMLButtonElement>("cache-clean");
  const cacheList = el<HTMLDivElement>("cache-list");
  let cacheReport: CacheReport | null = null;
  let cacheBusy = false;
  let cacheLoaded = false;
  let cacheConfirmPending = false;
  const selectedCacheIds = new Set<string>();

  // Running process -> cache category / human label.
  const PROCESS_CACHE: Record<string, string> = {
    "opera.exe": "opera",
    "chrome.exe": "chrome",
    "msedge.exe": "edge",
    "discord.exe": "discord",
    "discordptb.exe": "discord",
    "discordcanary.exe": "discord",
  };
  const PROCESS_LABEL: Record<string, string> = {
    "opera.exe": "appOpera",
    "chrome.exe": "appChrome",
    "msedge.exe": "appEdge",
    "discord.exe": "appDiscord",
    "discordptb.exe": "appDiscord",
    "discordcanary.exe": "appDiscord",
  };

  const runningLabels = (procs: string[]): string => {
    const seen = new Set<string>();
    const labels: string[] = [];
    for (const p of procs) {
      const key = PROCESS_LABEL[p] ?? p;
      if (seen.has(key)) continue;
      seen.add(key);
      labels.push(t(key));
    }
    return labels.join(", ");
  };

  const runningCacheIds = (procs: string[]): Set<string> => {
    const ids = new Set<string>();
    for (const p of procs) {
      const id = PROCESS_CACHE[p];
      if (id) ids.add(id);
    }
    return ids;
  };

  const updateCacheCleanLabel = () => {
    cacheCleanBtn.textContent = cacheConfirmPending ? t("cacheCleanAnyway") : t("cacheClean");
  };

  const updateCacheButtons = () => {
    cacheScanBtn.disabled = cacheBusy;
    const hasSelection = selectedCacheIds.size > 0;
    const hasBytes = !!cacheReport && cacheReport.total_bytes > 0;
    cacheCleanBtn.disabled = cacheBusy || !hasSelection || !hasBytes;
    updateCacheCleanLabel();
  };

  const renderCache = (report: CacheReport, preserveSelection: boolean) => {
    cacheConfirmPending = false;
    setSummary(
      "cache",
      report.total_files > 0
        ? {
            key: "summaryLine",
            params: () => ({
              items: countLabel(report.total_files, "file"),
              size: fmtBytes(report.total_bytes),
            }),
          }
        : { key: "cacheEmpty" }
    );

    if (!preserveSelection) {
      selectedCacheIds.clear();
      report.entries.forEach((entry) => {
        // Empty (0 B) caches are unchecked by default.
        if (entry.exists && entry.bytes > 0) selectedCacheIds.add(entry.id);
      });
    } else {
      const byId = new Map(report.entries.map((e) => [e.id, e]));
      Array.from(selectedCacheIds).forEach((id) => {
        const entry = byId.get(id);
        if (!entry || !entry.exists || entry.bytes <= 0) selectedCacheIds.delete(id);
      });
    }

    if (report.entries.length === 0) {
      cacheList.innerHTML = emptyHtml(ICONS.inbox, t("cacheNoLocations"));
      updateCacheButtons();
      return;
    }

    cacheList.innerHTML = report.entries
      .map((entry) => {
        const selectable = entry.exists && entry.bytes > 0;
        const checked = selectable && selectedCacheIds.has(entry.id) ? "checked" : "";
        const disabled = selectable ? "" : "disabled";
        const rowClass = selectable ? "row cache-row" : "row cache-row disabled";
        const icon = CACHE_ICONS[entry.id] ?? ICONS.cache;
        const label = entry.id === "temp" ? t("cacheTemp") : entry.label;
        const pathLabel = entry.exists ? entry.path : t("cacheNotFound");
        const sideMain = entry.exists ? fmtBytes(entry.bytes) : "—";
        const sideSub =
          entry.exists && entry.files > 0 ? t("cacheFilesCount", { n: entry.files }) : "";
        return `<label class="${rowClass}" title="${esc(entry.path)}">
  <input type="checkbox" data-cache-id="${esc(entry.id)}" ${checked} ${disabled} />
  <div class="item-icon cache">${icon}</div>
  <div class="row-main">
    <div class="row-title">${esc(label)}</div>
    <div class="row-sub">${esc(pathLabel)}</div>
  </div>
  <div class="row-side">
    <span>${sideMain}</span>
    <span class="row-side-sub">${sideSub}</span>
  </div>
</label>`;
      })
      .join("");

    cacheList.querySelectorAll<HTMLInputElement>("input[data-cache-id]").forEach((cb) => {
      cb.addEventListener("change", () => {
        const id = cb.dataset.cacheId;
        if (!id) return;
        if (cb.checked) {
          selectedCacheIds.add(id);
        } else {
          selectedCacheIds.delete(id);
        }
        cacheConfirmPending = false;
        updateCacheButtons();
      });
    });

    updateCacheButtons();
  };

  const loadCache = async (preserveSelection: boolean) => {
    if (cacheBusy) return;
    cacheBusy = true;
    cacheConfirmPending = false;
    updateCacheButtons();
    showMsg("cache-msg", { key: "cacheMeasuring" });
    try {
      const report = await invoke<CacheReport>("scan_cache");
      cacheReport = report;
      cacheLoaded = true;
      renderCache(report, preserveSelection);
      let running: string[] = [];
      try {
        running = await invoke<string[]>("check_running_apps");
      } catch (err) {
        console.error("[bento] running apps check failed:", err);
      }
      if (running.length > 0) {
        showMsg("cache-msg", {
          key: "cacheRunningScan",
          params: () => ({ apps: runningLabels(running) }),
          tone: "warn",
        });
      } else if (report.total_bytes > 0) {
        showMsg("cache-msg", { key: "cacheCanClean", params: { size: fmtBytes(report.total_bytes) } });
      } else {
        showMsg("cache-msg", { key: "cacheEmpty" });
      }
    } catch (err) {
      showMsg("cache-msg", { key: "cacheScanFailed", params: { err: String(err) }, tone: "error" });
    } finally {
      cacheBusy = false;
      updateCacheButtons();
    }
  };

  const cleanCache = async () => {
    if (cacheBusy) return;
    const ids = Array.from(selectedCacheIds);
    if (ids.length === 0) {
      showMsg("cache-msg", { key: "cacheSelectOne", tone: "warn" });
      return;
    }

    // Warn if a browser / Discord whose cache is selected is currently running.
    let running: string[] = [];
    try {
      running = await invoke<string[]>("check_running_apps");
    } catch (err) {
      console.error("[bento] running apps check failed:", err);
    }
    const affectedIds = runningCacheIds(running);
    const affectedProcesses = running.filter((p) => {
      const id = PROCESS_CACHE[p];
      return !!id && affectedIds.has(id) && ids.includes(id);
    });
    if (affectedProcesses.length > 0 && !cacheConfirmPending) {
      cacheConfirmPending = true;
      updateCacheButtons();
      showMsg("cache-msg", {
        key: "cacheRunningConfirm",
        params: { apps: runningLabels(affectedProcesses) },
        tone: "warn",
      });
      return;
    }

    cacheConfirmPending = false;
    cacheBusy = true;
    updateCacheButtons();
    showMsg("cache-msg", { key: "cacheCleaning" });
    try {
      const res = await invoke<CleanResult>("clean_cache", { targets: ids });
      cacheReport = {
        entries: res.entries,
        total_bytes: res.remaining_bytes,
        total_files: res.entries.reduce((sum, e) => sum + e.files, 0),
      };
      renderCache(cacheReport, true);
      showMsg("cache-msg", {
        key: "cacheResult",
        params: () => {
          const parts = [
            t("cacheFreed", { size: fmtBytes(res.freed_bytes) }),
            t("cacheRemoved", { items: countLabel(res.removed, "item") }),
          ];
          if (res.failed > 0) parts.push(t("cacheInUse", { n: res.failed }));
          return { parts: parts.join(" · ") };
        },
        tone: res.failed > 0 ? "warn" : res.freed_bytes > 0 || res.removed > 0 ? "ok" : undefined,
      });
      void refreshFooter();
    } catch (err) {
      showMsg("cache-msg", { key: "cacheCleanFailed", params: { err: String(err) }, tone: "error" });
    } finally {
      cacheBusy = false;
      updateCacheButtons();
    }
  };

  cacheScanBtn.addEventListener("click", () => void loadCache(true));
  cacheCleanBtn.addEventListener("click", () => void cleanCache());

  // ==========================================================================
  // LARGE FILES
  // ==========================================================================
  const largeScanBtn = el<HTMLButtonElement>("large-scan");
  const largeList = el<HTMLDivElement>("large-list");
  const largeScopeBtns = Array.from(
    document.querySelectorAll<HTMLButtonElement>("#large-scope .seg-btn")
  );
  let largeScope: "user" | "drive" = "user";
  let largeReport: LargeFilesReport | null = null;
  let largeBusy = false;
  let largeActionBusy = false;

  const setLargeButtons = () => {
    largeScanBtn.disabled = largeBusy;
    largeScanBtn.textContent = largeBusy ? t("largeScanning") : t("largeScan");
    largeScopeBtns.forEach((btn) => {
      btn.disabled = largeBusy;
    });
  };

  const resetLargeView = () => {
    largeReport = null;
    setSummary("large", { key: "summaryIdle" });
    largeList.innerHTML = emptyHtml(ICONS.box, t("largeInitial"));
  };

  const renderLarge = (report: LargeFilesReport) => {
    largeReport = report;
    setSummary(
      "large",
      report.items.length > 0
        ? {
            key: "summaryLine",
            params: () => ({
              items: countLabel(report.items.length, "file"),
              size: fmtBytes(report.total_bytes),
            }),
          }
        : { key: "largeNoneMsg" }
    );

    if (report.items.length === 0) {
      largeList.innerHTML = emptyHtml(ICONS.checkCircle, t("largeEmpty"));
      return;
    }

    largeList.innerHTML = report.items
      .map(
        (item) => `<div class="row large-row" title="${esc(item.path)}">
  <div class="item-icon archive">${ICONS.box}</div>
  <div class="row-main">
    <div class="row-title">${esc(item.name)}</div>
    <div class="row-sub">${esc(item.path)} · ${esc(t("largeModified", { date: item.modified }))}</div>
  </div>
  <div class="row-side">
    <span>${fmtBytes(item.size)}</span>
    <button class="mini-btn danger" data-large-move="${esc(item.path)}" title="${esc(t("largeMoveTitle"))}">${esc(t("largeMove"))}</button>
  </div>
</div>`
      )
      .join("");

    largeList.querySelectorAll<HTMLButtonElement>("[data-large-move]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const target = btn.dataset.largeMove;
        if (!target || largeActionBusy) return;
        largeActionBusy = true;
        btn.disabled = true;
        try {
          await invoke<string>("move_large_file", { path: target });
          if (largeReport) {
            const removed = largeReport.items.find((i) => i.path === target);
            const items = largeReport.items.filter((i) => i.path !== target);
            largeActionBusy = false;
            renderLarge({
              ...largeReport,
              items,
              total_bytes: Math.max(0, largeReport.total_bytes - (removed ? removed.size : 0)),
            });
          }
          const name = target.split(/[\\/]/).pop() ?? target;
          showMsg("large-msg", { key: "largeMovedMsg", params: { name }, tone: "ok" });
          void refreshFooter();
        } catch (err) {
          showMsg("large-msg", {
            key: "largeMoveFailed",
            params: { err: String(err) },
            tone: "error",
          });
          btn.disabled = false;
        } finally {
          largeActionBusy = false;
        }
      });
    });
  };

  const scanLarge = async () => {
    if (largeBusy) return;
    largeBusy = true;
    largeActionBusy = false;
    setLargeButtons();
    largeList.innerHTML = emptyHtml(ICONS.box, t("largeScanningList"));
    showMsg("large-msg", { key: "largeScanningMsg" });
    try {
      const report = await invoke<LargeFilesReport>("scan_large_files", { scope: largeScope });
      renderLarge(report);
      if (report.items.length > 0) {
        showMsg("large-msg", {
          key: report.truncated ? "largeFoundTruncated" : "largeFoundMsg",
          params: () => ({
            items: countLabel(report.items.length, "file"),
            size: fmtBytes(report.total_bytes),
            n: report.items.length,
          }),
        });
      } else {
        showMsg("large-msg", { key: "largeNoneMsg" });
      }
    } catch (err) {
      showMsg("large-msg", { key: "largeScanFailed", params: { err: String(err) }, tone: "error" });
      largeReport = null;
      largeList.innerHTML = emptyHtml(ICONS.box, t("largeInitial"));
    } finally {
      largeBusy = false;
      setLargeButtons();
    }
  };

  largeScopeBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      if (largeBusy) return;
      const scope = btn.dataset.scope === "drive" ? "drive" : "user";
      if (scope === largeScope) return;
      largeScope = scope;
      largeScopeBtns.forEach((b) => b.classList.toggle("active", b.dataset.scope === largeScope));
      largeActionBusy = false;
      resetLargeView();
      showMsg("large-msg", null);
    });
  });
  largeScanBtn.addEventListener("click", () => void scanLarge());

  // ==========================================================================
  // EXCLUSIONS MODAL
  // ==========================================================================
  const exclModal = el<HTMLDivElement>("excl-modal");
  const exclList = el<HTMLDivElement>("excl-list");
  const exclCount = el<HTMLSpanElement>("excl-count");
  let exclusionPaths: string[] = [];

  const renderExclusions = () => {
    if (exclCount) exclCount.textContent = String(exclusionPaths.length);
    if (!exclList) return;
    if (exclusionPaths.length === 0) {
      exclList.innerHTML = `<div class="excl-empty">${esc(t("exclEmpty"))}</div>`;
      return;
    }
    const closeSvg =
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6 6 18"/></svg>';
    exclList.innerHTML = exclusionPaths
      .map(
        (p) => `<div class="excl-row" title="${esc(p)}">
  <span class="excl-path">${esc(p)}</span>
  <button class="mini-btn danger" data-excl-remove="${esc(p)}" title="${esc(t("exclRemove"))}">${closeSvg}</button>
</div>`
      )
      .join("");
  };

  const refreshExclusions = async () => {
    try {
      exclusionPaths = await invoke<string[]>("get_exclusions");
      renderExclusions();
    } catch (err) {
      console.error("[bento] exclusions load failed:", err);
    }
  };

  const openExclusions = () => {
    exclModal.classList.remove("hidden");
    void refreshExclusions();
  };
  const closeExclusions = () => {
    exclModal.classList.add("hidden");
  };

  el("exclusions-btn").addEventListener("click", openExclusions);
  el("excl-close").addEventListener("click", closeExclusions);
  exclModal.addEventListener("click", (e) => {
    if (e.target === exclModal) closeExclusions();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeExclusions();
  });

  const addExclusion = async (kind: "folder" | "file") => {
    try {
      const picked = await invoke<string | null>("pick_exclusion", { kind });
      if (!picked) return;
      exclusionPaths = await invoke<string[]>("add_exclusion", { path: picked });
      renderExclusions();
    } catch (err) {
      console.error("[bento] add exclusion failed:", err);
    }
  };
  el("excl-add-folder").addEventListener("click", () => void addExclusion("folder"));
  el("excl-add-file").addEventListener("click", () => void addExclusion("file"));

  exclList.addEventListener("click", (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>("[data-excl-remove]");
    const path = btn?.dataset.exclRemove;
    if (!path) return;
    void (async () => {
      try {
        exclusionPaths = await invoke<string[]>("remove_exclusion", { path });
        renderExclusions();
      } catch (err) {
        console.error("[bento] remove exclusion failed:", err);
      }
    })();
  });

  // ==========================================================================
  // QUARANTINE LINK (bottom-right)
  // ==========================================================================
  el("quarantine-link").addEventListener("click", () => {
    void (async () => {
      try {
        await invoke("clean_quarantine");
      } catch (err) {
        console.error("[bento] quarantine clean failed:", err);
      }
      await refreshFooter();
    })();
  });

  // ==========================================================================
  // TABS
  // ==========================================================================
  const selectTab = (id: string) => {
    document.querySelectorAll<HTMLButtonElement>(".tab").forEach((tab) => {
      tab.classList.toggle("active", tab.dataset.tab === id);
    });
    document.querySelectorAll<HTMLElement>(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${id}`);
    });
    const footer = document.getElementById("quarantine-footer");
    const footerSlot = document.querySelector<HTMLElement>(
      `#tab-${id} [data-footer-slot]`
    );
    if (footer && footerSlot && footer.parentElement !== footerSlot) {
      footerSlot.appendChild(footer);
    }
    if (id === "vpn" && !vpnLoaded && !vpnBusy) {
      void runVpn();
    }
    if (id === "cache" && !cacheLoaded && !cacheBusy) {
      void loadCache(false);
    }
  };

  document.querySelectorAll<HTMLButtonElement>(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const id = tab.dataset.tab;
      if (id) selectTab(id);
    });
  });

  // Re-render dynamic content when the language changes.
  onLangChange(() => {
    renderFooter();
    renderExclusions();
    if (sweepReport) {
      renderSweep(sweepReport, false);
    } else if (sweepBusy) {
      sweepList.innerHTML = emptyHtml(ICONS.checkCircle, t("sweepScanning"));
    }
    if (lastVpnReport) renderVpn(lastVpnReport);
    if (vpnBusy) vpnRunBtn.textContent = t("vpnRunning");
    if (cacheReport) renderCache(cacheReport, true);
    updateCacheButtons();
    if (largeBusy) {
      setLargeButtons();
      largeList.innerHTML = emptyHtml(ICONS.box, t("largeScanningList"));
    } else if (largeReport) {
      renderLarge(largeReport);
    } else {
      resetLargeView();
    }
  });

  // Initial load for the default tab + footer status.
  setSummary("sweep", { key: "summaryScanning" });
  setSummary("vpn", { key: "summaryIdle" });
  setSummary("cache", { key: "summaryIdle" });
  setSummary("large", { key: "summaryIdle" });
  selectTab("sweep");
  void refreshExclusions();
  void loadSweep();
  void refreshFooter();
  window.setInterval(() => void refreshFooter(), 4000);
  window.addEventListener("focus", () => {
    void refreshFooter();
  });

  // The window is created hidden (`visible: false`); show it once the UI is ready.
  void invoke("show_main").catch((err) => console.error("[bento] show_main failed:", err));
}

// ============================================================================
// BOOTSTRAP
// ============================================================================
async function bootstrap(): Promise<void> {
  // The toast window must subscribe to backend events before any async work so an
  // early toast is never missed.
  if (label === "toast") {
    initToast();
    await initLanguage();
    return;
  }
  await initLanguage();
  if (label === "menu") {
    initMenu();
  } else if (label === "main") {
    initMain();
  }
}

void bootstrap();
