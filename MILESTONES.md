# Petri — milestones & accountability log

You build the lab; I hold you to it. This file is the shared record. Each
session we work together, I'll check the boxes against what's actually in the
repo (not what you say you did) and log a dated line at the bottom.

The project moved from an early Python CLI prototype to a Rust + egui desktop
app. The milestones below are the Rust path; the old ones are dropped, since
nothing behind them was ever written. Petri is Rust only now — no Python goes
back in.

## Milestones

- [ ] **M1 — It compiles.** `cargo check` is clean. Today it fails with three
      errors, all in `sandbox.rs`:
      - line 16 — `permissions: vec![]` puts a value where a type belongs;
        rustc reads it as return-type notation and throws twice.
      - line 66 — `self.pernissions` is a typo for `permissions`.
      Expect more once those clear: `app.rs` iterates `&self.sandboxes` while
      calling `&mut self` methods on the items, and feeds a `Vec` to
      `text_edit_multiline`. Rustc stops at the first failing target.
- [ ] **M2 — The window does something.** Create a named sandbox from the UI and
      see it appear in the list. Start / isolate / destroy actually drive
      `PetriState` and the new state shows up on screen. Errors surface as text
      instead of being discarded with `let _ =`.
- [ ] **M3 — Storage is wired in.** `PetriStorage::create_sandbox` is actually
      called on create, the `sandboxes/sandbox-<id>/{files,logs}` tree appears on
      disk, and `destroy_sandbox` deletes it. Right now `PetriSandbox` invents
      the path itself and `PetriStorage` is never called (and takes a `u32`
      where the sandbox id is a `u64`).
- [ ] **M4 — Isolation means something.** `isolate_sandbox()` stops being two
      enum assignments. Minimum bar: the spawned child's working directory and
      file access are confined to the sandbox directory, path escapes are
      refused, and the permission set (`ReadFiles` / `WriteFiles` /
      `ExecutePrograms` / `NetworkAccess`) is enforced rather than just recorded.
      Until this lands, the README's containment claim is a design, not a fact.
- [ ] **M5 — First benign specimen.** A toy specimen — a "locker" that XORs
      decoy files the sandbox created — runs inside a sandbox and leaves its
      artifacts in `files/`, with the activity written to `logs/`.
- [ ] **M6 — Static breakdown.** Read a specimen without running it: entropy,
      extracted strings, and capability flags for the behaviors it simulates,
      with the matched tokens shown.
- [ ] **M7 — Static vs. dynamic.** Detonation produces a written report
      (JSON/markdown) summarizing what the specimen actually did, comparable to
      the static prediction. The agreement between the two is the payoff.
- [ ] **M8 — A specimen becomes a CTF.** Turn one specimen into a reversing
      challenge on the CTF site ("what does this do / find the marker"), closing
      the loop with the website work.

- [ ] **M9 — It installs like an app.** A Windows `.exe` with its own icon and
      no console window, a per-user `.msi` with a Start-menu shortcut that pins
      to the taskbar, and a Linux launcher. Data lives in the per-user data
      folder, not the working directory. *Status: exe, portable zip and
      `.msi` verified on Windows 11 (install, shortcut, taskbar ID, context
      menu, clean uninstall); Linux build compile-checked and install script syntax-checked, but
      neither run on a Linux desktop yet.*
- [ ] **M10 — Downloads are checked before they are opened.** The inspector
      catches zip bombs (ratio, overlap, lying sizes, nesting, budget), path
      traversal, disguised programs and uninspectable archives; safe extract
      refuses what it should and cleans up after itself; the Downloads watcher
      inspects new files on its own. *Status: implemented, 27 tests, verified
      against a real 600 MB bomb in the running app.*

## Accountability rules

- Green boxes require **working code in the repo**, verified, not intentions.
  M1 is verified by running `cargo check`, not by saying it should build.
- If a milestone slips, that's fine — but it gets named here, not quietly
  dropped. Momentum comes from seeing the streak.
- Containment (`README.md` → the design rule, `SECURITY.md`) is checked every
  time. A specimen that reaches past the sandbox fails review regardless of how
  cool it is.
- The README must keep telling the truth about what does and doesn't work. If
  M4 isn't done, the README says isolation isn't real.

## Log

- 2026-08-25 — Frame scaffolded in the original Python prototype (containment
  guardrail + stubbed analyzer + CLI + specimen contract). All milestones open.
- 2026-09-06 — Rewritten in Rust + egui: sandbox state machine, permissions
  enum, error type, storage layout, egui window. Does not compile yet (4
  errors). Repo set up for publication: custom source-available LICENSE,
  NOTICE, CONTRIBUTING (no contributors), SECURITY, AUTHORS, README rewritten
  to match the actual code. Milestones re-cut for the Rust path. The last
  Python file was deleted and `*.py` is gitignored. `ui_display.rs` wired into
  `ui/mod.rs` as the single home for error display (duplicate `uiDisplay.rs`
  deleted, impl lifted out of `app.rs`, `Display` added for
  `PetriPermissions`) — 4 errors down to 3. Next up: M1.
- 2026-09-10 — Backend refactor started: `SandboxConfig` field added and
  `Option<Child>` replaced by a `PetriProcess` enum (None / Host / Container).
  Half-applied — 7 errors, the config struct is not written yet. UI rebuilt as
  one card per sandbox (they run independently, so no master-detail): a
  multi-select permissions dropdown with removable chips, Run/Isolate/Destroy,
  and a per-card activity log. UI verified clean against the intended backend.
  README re-framed from "malware specimen lab" to defensive sandbox manager.
  Offline work plan written to `NEXT-STEPS.md`. M1 still open.
- 2026-09-26 — Containment is real. Docker is the boundary: containers are
  created with the sandbox, isolate is `docker pause`, and permissions became
  container flags. Verified on WSL2 - non-root, network unreachable, /etc
  read-only, host home invisible, writes confined to the mount. Isolation now
  reverses (release_sandbox + Continue). `Drop` stops a container outliving
  Petri. Config and logs persist; sandboxes restore on launch. Severity drives
  the response - only Critical isolates - over CPU, memory, pid-count and a
  rule that treats any traffic on a no-network sandbox as a containment
  failure. 15 unit tests plus an end-to-end pass against real Docker.
  README and SECURITY.md corrected: they claimed no isolation, which is no
  longer true. M1-M4 effectively closed; M5 (behavioural report) open.
- 2026-12-14 — Petri becomes an installable app and grows a second job.
  Windows support: the Docker layer no longer depends on unix-only APIs,
  docker is called without flashing console windows, the release exe is a GUI
  program with an icon drawn in code (`icon_art.rs`, shared with `build.rs`)
  and version info, and it sets an AppUserModelID so a pinned taskbar icon and
  the window are one button. Data moved to the per-user data folder
  (`PETRI_HOME` overrides; an existing `./sandboxes` keeps working). Packaging:
  WiX installer definition and build script, Linux `.desktop` + install
  scripts, CI on Windows and Linux, and a tag-triggered release workflow.
  New: the download inspector (`src/inspect/`) - zip/tar/gzip parsed by hand,
  sizes measured under a shared 4 GB budget, overlap and lying-size detection,
  nesting limit, name and content tricks, safe extraction that copies the
  mark-of-the-web on Windows, a Downloads watcher, and `petri inspect` /
  `petri extract` on the command line. The UI was rebuilt: sidebar, dark lab
  theme, status pills, modals for destructive actions, toasts, drag and drop,
  and docker polling moved to a background thread so the window no longer
  stalls. Renames now persist. 46 tests (was 15). M9 partly open, M10 done.
- 2026-12-21 — The installer is real. WiX EULA accepted, `build.ps1` produced
  the `.msi` first time, and it was installed and uninstalled on Windows 11:
  per-user with no admin prompt, files plus LICENSE/NOTICE in
  `%LOCALAPPDATA%\Programs\Petri`, Start-menu shortcut stamped with the
  `PyMite6941.Petri` taskbar ID, right-click *Inspect with Petri* registered,
  and uninstall left nothing behind. M9's Windows half is done; Linux still
  needs a run on a real desktop.
- 2026-12-29 — Petri opens files, and not just checks them. New launcher
  (`src/launch/`): opens a copy without macros, remote content, DDE or PDF
  scripts, and inspects the copy before opening it. Scripts only run in a
  sandbox: Docker, or Windows Sandbox for `.bat`, `.vbs` and `.exe`. Files are
  scanned with Defender or ClamAV, and scripts and commands are read by Petri's
  own rules, with base64 decoded. LibreOffice converts old formats. *Open with*
  on Windows, `petri doctor`, and `docs/SETUP.md`. Fixed: a `sandboxes/` folder
  beside a download could replace the user's settings. Not yet run on a Windows
  desktop: Windows Sandbox, and the new `.msi` entries.
