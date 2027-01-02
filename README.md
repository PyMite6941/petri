# Petri

**A safe launcher, download inspector and sandbox manager.** Petri does five things:

- **Checks downloads before you open them.** Drop a file on the window, or let
  Petri watch your Downloads folder, and it tells you in plain language whether
  the file is using one of the tricks that make downloads dangerous: zip bombs,
  path-traversal ("zip slip") archives, programs disguised as documents,
  archives nobody can look inside, and risky PDF or Office content. Nothing is
  opened or run — Petri only reads the bytes.
- **Runs programs in a sealed container.** Create a sandbox, choose what it is
  allowed to do, run a program inside Docker, and watch it. If it does something
  it should not be *able* to do, Petri freezes it instantly and lets you decide
  whether to release it or destroy it.

- **Opens files with the dangerous parts switched off.** Launch a document
  through Petri and it opens a copy without its macros, scripts or hidden
  internet links. Scripts, Windows or Linux, only run in a sandbox.
- **Explains commands before you run them.** Paste one in and Petri says whether
  it would delete your files, switch off your antivirus, or run something hidden.
- **Shows where links and QR codes really go**, and opens them in Tor Browser or a
  throwaway Windows. See [docs/LINKS.md](docs/LINKS.md).

Written in Rust with an [egui](https://github.com/emilk/egui) desktop UI.
Installs as a normal app on **Windows** and **Linux** — Start menu / app menu
entry, pinnable to the taskbar or dock.

> Known malware is recognised by the antivirus engine on your computer
> (Microsoft Defender or ClamAV), which Petri runs for you. Petri adds its own
> checks for tricks. **It does not replace your antivirus**, and a clean report
> never means "certainly safe".

**New here? Follow [docs/SETUP.md](docs/SETUP.md)**, or run `petri doctor` to see
what is missing.

---

## Install

**Windows** — download from the
[Releases page](https://github.com/PyMite6941/petri/releases):

| File | What it is |
|---|---|
| `Petri-<version>-windows-x64.msi` | Installer. Per-user, no admin prompt. Adds a Start-menu entry, puts Petri in the **Open with** list, and adds right-click **Launch with Petri** and **Inspect with Petri** on every file. |
| `Petri-<version>-windows-x64.zip` | Portable. Unzip into its own folder, run `petri.exe`. `petri.exe --register` adds it to **Open with**. |

To pin it: open Petri, right-click its taskbar icon → **Pin to taskbar** (or
right-click it in the Start menu). The installer stamps the shortcut with the
same app ID the window uses, so the pinned icon and the running window are one
button.

**Linux** — download the `.tar.gz`, unpack it, and run:

```bash
./packaging/linux/install.sh ./petri
```

That installs to `~/.local/bin`, adds Petri to your applications menu (and to
*Open With* for archives, programs and PDFs), with no root needed. Pin it from
your dock like any other app. `uninstall.sh` reverses it.

**From source**, on either platform: see [docs/INSTALL.md](docs/INSTALL.md).

**Sandboxes need Docker** (Docker Desktop on Windows/macOS, the docker service
on Linux). The download inspector works without it.

---

## The launcher

Open the **Launch** page, drop a file on it, or use *Open with → Petri*. Petri
checks the file, shows what it found, and lets you choose what to allow. It then
opens a copy without the blocked parts, after checking that they really are gone.
Your original is never changed.

What it removes, where scripts run, and what it cannot catch:
[docs/LAUNCHER.md](docs/LAUNCHER.md).

---

## The download inspector

What it catches, and how:

| Trick | What Petri does |
|---|---|
| **Compression bombs** — a small file that expands to gigabytes | Measures the real size by *decompressing* under a hard 4 GB budget, never by trusting the archive's own size fields. 100× expansion on a big entry is a warning; 500× is dangerous; running out of budget is dangerous. |
| **Overlapping-entry bombs** — many entries sharing the same compressed bytes | Maps where every entry's data sits in the file. Overlap is something no normal tool produces. |
| **Lying size fields** | An entry that decompresses to more than it declares is flagged. |
| **Recursive bombs** (archives in archives in archives) | Follows nested zip / gzip / tar up to 3 levels, sharing one budget across all of them. Deeper nesting is itself flagged. |
| **Path traversal / zip slip** — entries named `../../something` or `C:\...` | Flagged as dangerous. Petri's own extractor refuses such names rather than "repairing" them. |
| **Links and device files in tar archives** | Links that point outside the archive are dangerous; device files are a warning. |
| **Disguised programs** — `invoice.pdf.exe`, right-to-left override characters, a `.jpg` that is really a Windows program | Compares the name against the file's actual first bytes, inside archives too. |
| **Uninspectable content** — password-protected entries, 7z/RAR/xz | Warns: if Petri can't see inside, neither can your antivirus — that's why attackers use it. |
| **Active content** — PDF `/Launch` and JavaScript, Office macros (`vbaProject.bin`) | Flagged with what it means and what to do. |
| **Disk images** (`.iso`, `.img`, `.vhd`) | Warns: they're a common way to dodge the "downloaded from the internet" warning. |

Each result gets a verdict — **Clean**, **Caution** or **Dangerous** — and from
the result card you can:

- **Extract safely** (zip, tar, tar.gz, gz): into a *new* folder, never
  overwriting anything, skipping links and unsafe names, with every byte
  counted against the budget. If it's stopped part way, the half-extracted
  folder is deleted. On Windows the "downloaded from the internet" mark is
  copied onto every extracted file, so SmartScreen still warns before anything
  inside runs. Petri refuses to extract a file it judged dangerous.
- **Open in a sandbox** — copy the file into a sandbox's `files/` folder
  (`/work` inside the container).
- **Copy the SHA-256** to look the file up on a service like VirusTotal.
- **Delete** it.

The **Downloads watcher** (on by default) inspects each new file in your
Downloads folder once the browser finishes writing it, and flashes the taskbar
if something looks wrong.

Full detail, including the exact thresholds: [docs/DOWNLOAD-INSPECTOR.md](docs/DOWNLOAD-INSPECTOR.md).

### Command line

The same inspector is available from a terminal:

```text
petri launch <file>            open a file with macros and scripts taken out
petri check '<command>'        say what a command would do, without running it
petri link '<link>' [--follow] say where a link really goes, without opening it
petri qr <picture>             read the QR codes in a picture, and check them
petri doctor                   check that everything Petri uses is set up
petri inspect <file>...        check files or whole folders; exit code 0 clean, 1 caution, 2 dangerous, 3 unreadable
petri extract <file> [folder]  inspect, then extract safely
petri --open <file>...         open the window with these files already being inspected
petri --data-dir               where Petri keeps its data
```

---

## Sandboxes

Create a sandbox, grant only what the program needs, and run it inside a Docker
container. Verified on WSL2 (Docker 29.1.3), with a program running inside a
sandbox:

| Check | Result |
|---|---|
| Runs as | uid 1000 — not root |
| Write to its own `files/` mount | allowed, and the file appears on the host |
| Write to `/etc` | refused — read-only filesystem |
| Reach the network (when not granted) | refused — unreachable |
| See the host home directory | invisible — not in its mount namespace |

The enforcement is the Linux kernel's, not Petri's. There's no runtime check to
race or bypass, and it holds whether or not Petri is still running.

### How it works

**Containers are created with the sandbox, not when it runs.** Building a
sandbox creates the container; Run starts it.

| Petri | Docker |
|---|---|
| Build | `docker create` |
| Run | `docker start` |
| Stop | `docker stop -t 5` |
| Isolate | `docker pause` |
| Release | `docker unpause` |
| Destroy | `docker rm -f` + delete `files/` |

`docker pause` uses the freezer cgroup: every process in the container is
suspended mid-syscall. There's no window to race, which is why it's the isolate
primitive rather than disconnecting a network.

**Permissions become container flags.** `NetworkAccess` (with Network enabled)
removes `--network none`; `WriteFiles` removes `--read-only`. Always applied:
`--cap-drop ALL`, `--security-opt no-new-privileges`, `--memory 256m`,
`--pids-limit 128`, and a non-root `--user`. Permission changes take effect
when the container is next rebuilt (on restart).

**Isolation is a separate axis from the lifecycle.** A risk detected while
running forces isolation without disturbing the run state, and release
reverses it.

**Sandboxes survive a restart**, and **containers cannot outlive Petri** —
`Drop` removes the container on normal exit, early return, and panic. Logs live
in `logs/`, which deliberately survives destroy.

### Monitoring

A background thread samples `docker stats` once a second per running sandbox
(so the window never waits on Docker), and the samples become findings:

| Signal | Warning | Critical |
|---|---|---|
| CPU | ≥90% | **never** |
| Memory | ≥85% | **never** — the cgroup limit already caps it |
| Processes | ≥64 | ≥96 of the 128 limit, sustained — fork bomb |
| Network on a sandbox with none | — | **any traffic at all** |

**Info** is recorded, **Warning** is shown on the card and the sandbox keeps
running, **Critical** isolates automatically. Only evidence that a sandbox is
doing something it should not be *able* to do earns an isolation — a busy
compute task is not an attack, and a tool that isolates on every twitch gets
ignored.

---

## What is and isn't verified

| Claim | Status |
|---|---|
| Inspector catches every trick in the table above | **Tested** — 27 unit tests build each hostile file from scratch in memory; checked against a real 600 MB zip bomb in the running app |
| Safe copies of `.odt`, `.ods`, `.fodt` have no working macro | **Verified** in LibreOffice: the macro runs in the original and not in the copy |
| `.docm` cleaning | **Tested**, and the copy opens in LibreOffice; not yet opened in Microsoft Office |
| `.doc` / `.xls` / `.rtf` conversion | **Verified** with LibreOffice on Linux |
| ClamAV scanning | **Verified** with a stand-in signature, not the full database |
| Scripts in containers (`.sh`, `.py`, `.ps1`) | **Verified**: no network, read-only system |
| Defender scanning, Windows Sandbox, *Open with* from the `.msi` | **Written**; needs a run on a Windows desktop |
| Link checks, QR codes from files and the clipboard, following redirects | **Tested**, and run on Linux |
| Following links through Tor | **Tested** with a stand-in: site names go to Tor and are not looked up locally. A running Tor is recognised. Not yet run over the live Tor network |
| Opening links in Tor Browser or Windows Sandbox | **Written**; not yet run |
| Update panel (check, X, *Install*) | **Verified** on Linux against the real repository; not yet run on Windows |
| Safe extraction refuses traversal, enforces the budget, cleans up | **Tested** |
| Windows `.exe` runs, has its icon and version info, no console window | **Verified** on Windows 11 |
| Portable Windows zip builds | **Verified** |
| Windows `.msi` installer | **Verified** on Windows 11 — installs per-user with no admin prompt, Start-menu shortcut carries the taskbar ID, right-click *Inspect with Petri* works, uninstall removes everything |
| Linux build | **Compile-checked** for `x86_64-unknown-linux-gnu`, no warnings; not yet run on a Linux desktop |
| Linux install script / `.desktop` entry | **Written**, shell syntax checked; not yet run on a Linux desktop |
| `petri --open <file>` (the right-click entry's command) | **Verified** — opens straight to the result |
| Container containment | **Verified on WSL2**, not bare-metal Linux; not yet verified with Docker Desktop on native Windows |
| seccomp / AppArmor profiles | **Not written** — this is *contained*, not *hardened* |

It is a personal project by someone learning Rust, not audited software. Don't
put anything genuinely hostile in a sandbox. See [SECURITY.md](SECURITY.md).

---

## Where things live

| Platform | Data folder |
|---|---|
| Windows | `%LOCALAPPDATA%\Petri` |
| Linux | `$XDG_DATA_HOME/petri` (usually `~/.local/share/petri`) |
| macOS | `~/Library/Application Support/Petri` |

Set `PETRI_HOME` to use somewhere else. A checkout that already has a
`sandboxes/` folder in the working directory (from before this change) keeps
using it, so nothing goes missing on upgrade.

## Repo layout

| Path | What it is |
|---|---|
| `src/main.rs` | entry point: the window, or a command-line subcommand |
| `src/ui/` | `app.rs` (shell, sidebar, background results), `sandboxes.rs`, `downloads.rs`, `theme.rs` |
| `src/inspect/` | the download inspector: `zip.rs`, `tar.rs` (tar + gzip), `magic.rs` (file types, PDF), `names.rs` (name tricks), `extract.rs` (safe extraction), `service.rs` (worker + Downloads watcher), `tests.rs` |
| `src/launch/` | the launcher: safe copies, and where programs run |
| `src/antivirus/` | the antivirus engine, and the rules for scripts and commands |
| `src/links/` | links and QR codes: `mod.rs` (the checks), `qr.rs`, `open.rs` (Tor, following redirects) |
| `src/libreoffice.rs`, `src/associate.rs`, `src/setup.rs` | finding LibreOffice, *Open with* on Windows, `petri doctor` |
| `src/update.rs`, `src/ui/updates.rs` | the update panel: `git pull` for copies built from source |
| `src/sandbox/` | `PetriSandbox` lifecycle, config, persistence, risk response; the state machines |
| `src/processes/` | the Docker layer, the monitor rules, and the background `probe` thread |
| `src/icon_art.rs` | the icon, drawn in code — shared by the window, the `.exe` (via `build.rs`) and the installers |
| `src/paths.rs`, `src/platform.rs`, `src/settings.rs` | data folder, per-OS behaviour, saved preferences |
| `packaging/` | Windows installer (`Petri.wxs`, `build.ps1`) and Linux launcher + install scripts |
| `docs/` | install guide and the inspector's full rules |
| `MILESTONES.md` | milestones and the dated log |

## Build and test

```bash
cargo run          # the app
cargo test         # monitor rules, parsers, icon, inspector, launcher and command rules
```

Rust 2024, stable. Under **WSLg**, run as `LIBGL_ALWAYS_SOFTWARE=1 cargo run` —
WSLg advertises GPU support, Mesa tries Zink, finds no usable device, and the
event loop dies; llvmpipe avoids that path.

Packaging: [docs/INSTALL.md](docs/INSTALL.md).

---

## License, in one paragraph

Petri is **source-available, not open source**. You can download it for free,
run it, read it, modify it privately, and quote bits of it with credit. You may
**not** redistribute it — no mirrors, no re-uploads, no package registries, no
selling it, and no passing on builds or installers you made.
[github.com/PyMite6941/petri](https://github.com/PyMite6941/petri) — including
its Releases page — is the only authorized place to get it. GitHub forks are
fine; taking it somewhere else is not. If you copy code out of it, credit it
visibly and link back — the exact wording is in [NOTICE](NOTICE).

Full terms: [LICENSE](LICENSE). This is a custom license, so GitHub shows it as
"Other" — don't assume MIT.

## No contributors

**This project accepts no contributions and never will.** Pull requests get
closed unmerged, patches aren't accepted, and there are no maintainer slots.
Bug reports are welcome — describe the behavior, not the patch. Containment
escapes and inspector bypasses go through [SECURITY.md](SECURITY.md),
privately. The full policy is in [CONTRIBUTING.md](CONTRIBUTING.md).

---

Copyright (c) 2026 PyMite6941. All rights reserved.
