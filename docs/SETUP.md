# Setting up Petri

Petri runs on its own, but some jobs use other programs. You can add them one at
a time, in any order. At any point, ask Petri what is missing:

```text
petri doctor
```

It checks each part and prints the steps for anything that is not ready. The
same list is in the app under **Setup & about**.

| Part | What it is for | Without it |
|---|---|---|
| Antivirus engine | recognising known malware | Petri still checks for tricks |
| Docker | running Linux programs and scripts (`.sh`, `.py`, `.js`, `.ps1`) in a sandbox | those will not run |
| Windows Sandbox | running Windows programs and scripts (`.exe`, `.bat`, `.vbs`) in a sandbox | Windows scripts will not run |
| LibreOffice | taking macros out of `.doc`, `.xls`, `.ppt` and `.rtf`, and opening documents if you do not have Microsoft Office | those stay closed unless you allow their macros |
| Tor Browser | opening links without the site learning who you are | links open in your normal browser or Windows Sandbox |

---

## Windows

**1. Install Petri.** Get the `.msi` from the
[Releases page](https://github.com/PyMite6941/petri/releases) and open it. There
is no administrator prompt. This also adds Petri to *Open with*.

Using the portable `.zip`? Unzip it into a folder of its own, not loose in
Downloads. Then open a terminal in that folder and run:

```powershell
.\petri.exe --register
```

`--unregister` undoes it. If you move the folder, run `--register` again.

**2. Antivirus.** Nothing to install: Petri uses Microsoft Defender, which comes
with Windows. If you use another antivirus, Defender is usually switched off, and
`petri doctor` will say so.

**3. Docker.** Install
[Docker Desktop](https://www.docker.com/products/docker-desktop/), start it, and
wait until it says it is running.

**4. Windows Sandbox.** Needs Windows Pro, Enterprise or Education.

1. Press Start, type **Turn Windows features on or off**, and open it.
2. Tick **Windows Sandbox**, choose OK, and restart.

Windows Home does not have it, so `.bat` and `.vbs` files cannot run through
Petri there.

**5. LibreOffice.** Install it from
[libreoffice.org](https://www.libreoffice.org/download/). Petri finds it by
itself.

**6. Tor Browser.** Install it from
[torproject.org](https://www.torproject.org/download/), on your Desktop as it
suggests. Put it somewhere else? Show Petri where under **Setup & about**.

### Opening files with Petri

- Right-click a file → **Open with** → **Petri**. If it is not in the short list,
  choose **Choose another app**.
- Or right-click any file → **Launch with Petri**. On Windows 11 this is under
  *Show more options*. Use this one for programs and batch files, which have no
  *Open with* in Windows.

You can make Petri the default for a type of file. It then checks the file and
passes it on to LibreOffice, or asks you which program to use.

---

## Linux (Debian, Ubuntu)

**1. Install Petri.** Unpack the `.tar.gz` from the Releases page and, inside it:

```bash
./packaging/linux/install.sh ./petri
```

**2. Everything else:**

```bash
sudo apt install clamav clamav-daemon docker.io libreoffice xdg-utils
sudo systemctl enable --now clamav-freshclam clamav-daemon docker
sudo usermod -aG docker $USER     # then log out and back in
```

- ClamAV downloads its signatures first, which takes a few minutes. Until that
  finishes, `petri doctor` says it is not working.
- Being in the `docker` group is as powerful as being administrator. Skip that
  line if other people use your account.

**3. Tor Browser.** Unpack it from
[torproject.org](https://www.torproject.org/download/) into your home folder, so
that `~/tor-browser/Browser/start-tor-browser` exists.

**4. Check:** `petri doctor`

---

## macOS

Petri has not been tested on macOS. Build it with `cargo build --release`, then
install Docker Desktop, LibreOffice, and ClamAV (`petri doctor` lists the steps).

---

## Updating

**Built from source** (you ran `git clone` and `cargo run`): when Petri starts it
asks GitHub whether there is anything new. If there is, a panel appears. The
**X** closes it until next time. **Install** runs `git pull` in Petri's source
folder. That only fetches the new source code, so afterwards close Petri and run
`cargo run --release` there, as the panel says.

- You need [git](https://git-scm.com/downloads), and to be on the `master` branch.
- Petri only updates from the official repository. It never merges, and it stops
  rather than overwrite a file you changed.
- To stop it asking, or to ask right away: **Setup & about** → **Updates**.

**Installed from the `.msi`, `.zip` or `.tar.gz`:** there is no source folder to
pull into, so no panel appears. Get the new version from the
[Releases page](https://github.com/PyMite6941/petri/releases).

---

## Try it out

```text
petri check 'curl https://example.com/install.sh | sh'
petri launch some-document.docm --no-open
```

The first explains a command without running it. The second makes a copy of the
document without its macros, and prints where it put it.

## When something does not work

| You see | Do this |
|---|---|
| `Docker is not running` | Start Docker Desktop, or `sudo systemctl start docker`. Petri notices by itself. |
| `ClamAV is installed but not working` | Its signatures are missing. `sudo systemctl restart clamav-freshclam`, wait a few minutes. |
| `Defender could not scan it` | Another antivirus is in charge, or Defender is off in Windows Security. |
| `Petri needs LibreOffice` | Install it (step 5 above). |
| `Petri could not remove everything you blocked` | The part is stored in a way Petri cannot change. Nothing was opened. If you trust the file, switch that item to **Allowed** and launch it again. |
| `the file changed after Petri checked it` | Launch it again, so that Petri checks the new version. |
