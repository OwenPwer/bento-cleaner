# Bento Cleaner

Background tray utility for Windows 10/11 that sorts incoming downloads, sweeps Desktop clutter, cleans app caches, and audits leftover VPN/proxy traces. Built with Rust, Tauri v2, and Vanilla TypeScript.

![Bento Cleaner Preview](docs/preview.png)

## Footprint & Specs

- **Binary size:** 15,4 MB (ento-cleaner.exe), NSIS installer: 3,6 MB
- **Stack:** Rust (
otify, sha2, image, zip, winreg, 	rash), Tauri v2, Vanilla TS/CSS
- **Install path:** %LOCALAPPDATA%\Bento\bento-cleaner\ (respects global whitelist in %LOCALAPPDATA%\Bento\_shared\exclusions.json)

## What it does

- **Downloads Autopilot:** Watches Downloads via 
otify, waits 1.2s for file stability, skips active partial downloads (.crdownload, .part, .bentopart), deduplicates via SHA-256, converts .webp/.avif to .png, unpacks small .zip archives (skips archives over 30 files, 500 MB unpacked, or containing .exe/.dll/.msi/.iso), and routes files into categorized folders. Suppresses toast notifications automatically when SHQueryUserNotificationState reports a fullscreen D3D game.
- **Desktop Sweep:** Scans the Desktop and moves shortcuts to _Shortcuts, documents/media into user folders, and leftover files into _To_Delete quarantine with single-step Undo.
- **Smart Cache:** Measures and cleans %TEMP%, browser caches (Chrome, Edge, Opera GX), Discord, pip, 
pm, and stale partial downloads older than 48 hours. Warns if target browsers are currently running.
- **VPN & Proxy Audit:** Scans HKCU/HKLM Uninstall registry keys and user directories for leftover third-party VPN/proxy clients while ignoring games and zapret/winws.
- **Large Files Scanner:** Finds files over 200 MB in the user profile or C:\ and moves selected items to _To_Delete.

## Installation

Download Bento Cleaner_0.1.1_x64-setup.exe or the standalone ento-cleaner.exe from [Releases](https://github.com).

## Build from source

```powershell
npm install
npm run tauri build
```