# Installing and packaging Petri

**Setting Petri up to use it? See [SETUP.md](SETUP.md).**

Most people want the [Releases page](https://github.com/PyMite6941/petri/releases)
— see the README's *Install* section. This page is for building it yourself.

Building Petri for your own use is fine. Passing a build or an installer you
made on to anyone else is not (`LICENSE` §3) — point them at the repository.

---

## Requirements

- **Rust**, stable, 2024 edition (`rustup` from <https://rustup.rs>).
  On Windows use the MSVC toolchain (the default).
- **Docker**, for sandboxes only. Docker Desktop on Windows and macOS; the
  `docker` package and a running daemon on Linux. Petri notices Docker starting
  or stopping by itself — no restart needed.
- **Linux desktop libraries** for the window: on Debian/Ubuntu,
  `sudo apt install libxkbcommon-dev libwayland-dev` (plus `libgtk-3-dev` if
  file dialogs don't open).

## Run from source

```bash
cargo run --release
```

Build output goes to `dist/`, not `target/` (see `.cargo/config.toml`), so the
binary is `dist/release/petri` (`petri.exe` on Windows).

A copy built this way can [update itself with `git pull`](SETUP.md#updating).

---

## Windows

### Portable zip and installer

```powershell
powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1
```

Writes to `dist\package\`:

- `Petri-<version>-windows-x64.zip` — portable.
- `Petri-<version>-windows-x64.msi` — installer, if the WiX Toolset is present.

`-SkipMsi` builds only the zip.

**For the `.msi`** you need the WiX Toolset v4 or later:

```powershell
dotnet tool install --global wix
```

WiX **v7** asks you to accept its Open Source Maintenance Fee EULA once before
it will build anything (`wix eula accept wix7`). Read it at
<https://wixtoolset.org/osmf/> first — whether it applies to you is your call,
which is why the build script never accepts it for you.

### What the installer does

- Installs for the current user only — no administrator prompt — into
  `%LOCALAPPDATA%\Programs\Petri`, with `LICENSE.txt` and `NOTICE.txt` beside
  the exe.
- Adds a **Start-menu shortcut**. Right-click it → *Pin to taskbar* / *Pin to
  Start*. The shortcut carries the AppUserModelID `PyMite6941.Petri`, which the
  app also sets on itself at startup, so a pinned icon and the running window
  share one taskbar button.
- Adds **Inspect with Petri** to the right-click menu of every file (on
  Windows 11 it's under *Show more options*). It runs `petri.exe --open "<file>"`.
- Adds Petri to **Open with** for documents, archives and scripts, and **Launch
  with Petri** to the same right-click menu. It never makes itself the default.
- Optional desktop shortcut: `msiexec /i Petri-<version>-windows-x64.msi DESKTOPSHORTCUT=1`.
- Upgrades in place when you install a newer version, and uninstalls from
  *Settings → Apps*. Your data in `%LOCALAPPDATA%\Petri` is kept.

### Without an installer

The release `petri.exe` is self-contained — copy it anywhere and run it. To
pin: start it, right-click its taskbar icon, *Pin to taskbar*.

Release builds are GUI programs, so no console window opens behind them. Run
from a terminal with a subcommand (`petri inspect file.zip`), they borrow the
terminal's console for output.

### The icon

There's no image file in the repo — `src/icon_art.rs` draws the icon in code.
`build.rs` renders it into a `.ico` and embeds it, with version details, in the
`.exe` (via `winresource`). If the Windows resource compiler isn't installed the
build still succeeds, with a warning and a generic icon.

---

## Linux

```bash
./packaging/linux/install.sh          # build from source, then install
./packaging/linux/install.sh ./petri  # install an existing binary
```

No root needed. It installs:

| What | Where |
|---|---|
| binary | `~/.local/bin/petri` |
| icon | `~/.local/share/icons/hicolor/256x256/apps/petri.png` (exported by `petri --export-icon`) |
| launcher | `~/.local/share/applications/petri.desktop` |
| *Open With* for documents | `~/.local/share/applications/petri-launch.desktop` |

After that Petri is in your applications menu; pin it from the dock. It's also
offered under *Open With* for archives, programs and PDFs, which opens it with
the file already being inspected. The window's app ID is `petri`, matching the
launcher's `StartupWMClass`, so the dock groups them.

`./packaging/linux/uninstall.sh` removes those files and leaves your data
in `~/.local/share/petri`.

**WSLg:** run with `LIBGL_ALWAYS_SOFTWARE=1` — see the README.

---

## macOS

Not packaged yet. `cargo run --release` builds and runs; Docker Desktop provides
the containers. Data goes to `~/Library/Application Support/Petri`. Nothing on
macOS has been tested.

---

## Releases (for the repository owner)

Pushing a tag `v*` runs `.github/workflows/release.yml`, which builds the
Windows zip + `.msi` and the Linux tarball and attaches them, with a
`SHA256SUMS.txt`, to a GitHub Release on this repository. That workflow accepts
the WiX EULA on the CI runner — decide whether that's right for you before the
first tag, or remove the WiX step and ship only the zip.

Before tagging, bump `version` in `Cargo.toml`; everything else reads it from
there.

## Where data lives

| Platform | Folder |
|---|---|
| Windows | `%LOCALAPPDATA%\Petri` |
| Linux | `$XDG_DATA_HOME/petri`, usually `~/.local/share/petri` |
| macOS | `~/Library/Application Support/Petri` |

Override with `PETRI_HOME`. `petri --data-dir` prints the folder in use. It
holds `sandboxes/` (each sandbox's `config.toml`, `files/` and `logs/`) and
`settings.toml`.
