# Rusk Manager

**A native Windows 11 Task Manager with built-in background threat protection, written 100% in Rust.**

Rusk Manager looks and behaves like the Task Manager that ships with Windows 11 — Processes, Performance, App history, Startup apps, Users, Details and Services — but it is built from scratch in Rust: the interface is drawn on the GPU with [GPUI](https://www.gpui.rs), and all data comes straight from Win32 / NT APIs. No web view, no Electron, one small `.exe`.

On top of that it watches the system for malware, quietly, in the background.

## Task Manager

- Processes grouped like Task Manager, heat-mapped CPU / Memory / Disk / Network, movable and resizable columns, native context menus, search.
- Performance: CPU, memory, disks, network and GPU graphs with the native layouts and colors.
- App history, Startup apps (enable / disable), Users, Details, Services.
- Dark and light themes following Windows, your accent color, the native icon.
- **Replace Task Manager** (Settings > Windows): Ctrl+Shift+Esc, the taskbar menu and Ctrl+Alt+Del open Rusk Manager.

## Security

- **Process audit**: system-process masquerading (wrong folder, wrong parent, duplicates), Unicode / digit / look-alike names, renamed Windows utilities, fake Microsoft metadata, suspicious launch chains and command lines (PowerShell, mshta, rundll32, regsvr32, certutil…), autostart + network correlation, miners and attack tools.
- **Evidence and scoring**: every finding lists its rules, evidence, MITRE ATT&CK techniques and limitations; severity, confidence and category are kept apart; flagged processes blink red at the top of the list.
- **Digital signatures**: embedded Authenticode and Windows catalogs, with the verified signer.
- **Autostart inventory** with a baseline: Run keys, Startup folders, services and drivers, scheduled tasks, Winlogon, IFEO, AppInit, WMI subscriptions, BITS jobs, COM hijacks, browser extensions, hosts / proxy, Defender exclusions, root certificates, local administrators and more.
- **File scanner** (Quick / Full / Custom): PE analysis, type vs extension, Mark of the Web, scripts, shortcuts, archives, byte rules and hash indicators.
- **Targeted memory scan**, **ransomware folder monitor**, **resource-abuse detector** (background CPU that drops when Task Manager appears), drivers and security posture, network connections, Sysmon / Defender event logs.
- **Quarantine** like an antivirus: AES-256 + HMAC per file in an administrators-only store with execution denied, alternate data streams and hard links included, autostart entries backed up and removed, full restore.
- **Background protection**: closing the window keeps Rusk Manager running at the lowest CPU / I/O priority with EcoQoS (about 1–2 % of one core, no disk use after the first scan), it starts with Windows while it replaces Task Manager, and **Windows notifications** report High / Critical threats; Critical ones can be quarantined automatically.
- Threat reference catalog: MITRE ATT&CK software and Malpedia IDs, searchable.

Rusk Manager detects and responds; it does not block files before they run. Keep Microsoft Defender on — the two work together.

## Build

Windows 10/11 x64, Rust stable with the MSVC toolchain:

```powershell
cargo build --release
```

The executable is `target\release\rusk-manager.exe`.

## Updates

Settings > Updates checks the GitHub releases of this repository (also every 6 hours while running in the background) and installs a new `rusk-manager.exe` in place.
