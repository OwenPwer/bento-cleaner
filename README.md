# Bento Cleaner

A lightweight, minimalist Windows cleanup utility and real-time Downloads autopilot built with **Rust** and **Tauri v2** in the **Soft Bento** design language.

Part of the **Bento Suite** ecosystem by **OwenPers**.

## Features

- **Downloads Autopilot:** Watches your `Downloads` folder in the background with zero CPU idle overhead. Automatically sorts files into clean English directories (`Pictures`, `Videos`, `Music`, `Documents/My_Docs`, `Downloads/Installers`), converts `.webp`/`.avif` to `.png`, extracts `.zip` archives, detects SHA-256 duplicates, and groups batch notifications.
- **Smart Folder Sorting & Auto-Rename:** Analyzes incoming folders by content and automatically renames generic template names (`New folder`, `Новая папка`, etc.) based on their contents.
- **Desktop Sweep:** Preview and organize Desktop clutter with checkboxes while keeping protected folders untouched.
- **Smart Cache Clean:** Cleans `%TEMP%` and caches for Opera GX, Chrome, Edge, Discord, `pip`, and `npm` with active process warnings.
- **VPN & Proxy Audit:** Detects third-party VPN clients across the Windows Registry and user directories with safe process termination and confirmation dialogs.
- **Large Files Scanner:** Quickly locates forgotten files over 200 MB while filtering out Windows system folders, `AppData`, and GPU shader caches.
- **Exclusions Whitelist (`_shared`):** User-configurable protected paths shared across the entire Bento Suite ecosystem (`%LOCALAPPDATA%\BentoSuite\_shared\exclusions.json`).
- **Smart Game Mode:** Automatically suppresses toast notifications when fullscreen or borderless fullscreen games are active.
- **Bilingual UI:** Instant `EN / RU` switcher and single-click system tray menu.

## Tech Stack

- **Backend:** Rust, Tauri v2, `notify`, `walkdir`, `winreg`, `image`, `trash`, `sha2`
- **Frontend:** Vanilla TypeScript, HTML5, CSS3 (Soft Bento UI)

## Build from Source

### Prerequisites
- [Node.js](https://nodejs.org) (LTS)
- [Rust](https://rust-lang.org) & Visual Studio C++ Build Tools

### Commands
```bash
npm install
npm run tauri build
```
The compiled standalone executable will be located at `src-tauri/target/release/bento-cleaner.exe`.

## License

MIT © [OwenPers](https://github.com/OwenPwer)
