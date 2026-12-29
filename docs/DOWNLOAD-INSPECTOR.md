# The download inspector

How Petri decides whether a download is safe to open, exactly. The code is in
`src/inspect/`; every rule below has a test in `src/inspect/tests.rs` that
builds the hostile file from scratch in memory — no real bomb or malware sample
is stored in the repository or downloaded.

## What it is, and is not

It is a **trick detector**. It reads a file's bytes — never opens, runs or
extracts it — and looks for the techniques used to make downloads harmful or to
hide what they are.

It has no signatures of its own. Known malware is recognised by the antivirus
engine on your computer, which Petri runs on each file (see
[LAUNCHER.md](LAUNCHER.md)). A *Clean* verdict means "none of these tricks", not "safe
to run". For an unknown program, copy the SHA-256 from the report and look it
up, or run it inside a sandbox.

## Verdicts

Every finding has a severity, and the worst one decides the verdict:

| Verdict | Meaning | Severity behind it |
|---|---|---|
| **Clean** | none of the tricks found | only Info findings, or none |
| **Caution** | something deserves a second look | at least one Warning |
| **Dangerous** | built to cause harm or to hide what it is | at least one Critical |

The command line returns the verdict as an exit code: 0 clean, 1 caution,
2 dangerous, 3 couldn't read the file.

## The budget

Everything that decompresses runs under one shared budget: **4 GB** per
inspection, across every nested archive. A bomb can't hide by splitting its
payload over several layers.

Sizes are **measured** — counted as bytes come out of the decompressor — never
taken from the archive's own headers. A bomb is exactly the file that lies
about those.

Running out of budget is itself the finding (Critical): Petri stopped after
4 GB and the file still wasn't done.

## Archive rules

Petri reads **zip** (stored and deflate entries, ZIP64), **tar** (ustar, GNU
long names, pax paths), and **gzip** (including `.tar.gz`/`.tgz`) itself. It
can't look inside 7z, RAR, xz, bzip2, zstd or cab, and says so (Warning).

| Rule | Severity |
|---|---|
| Expansion ≥ 500× on an entry that expands to ≥ 100 MB | Critical — compression bomb |
| Expansion ≥ 100× on an entry that expands to ≥ 10 MB | Warning |
| Budget exhausted | Critical |
| Entries whose compressed data overlaps another entry's | Critical — the non-recursive zip bomb construction |
| An entry decompresses to more than its declared size | Critical — lying size field |
| More than 20,000 entries | Critical |
| Declared entry count disagrees with the directory | Warning |
| Entry data runs past the end of the file | Warning |
| Archives nested more than 3 deep | Critical — recursive bomb pattern |
| Nested archive larger than 128 MB | Warning — not inspected |
| Password-protected entries | Warning — nobody, including antivirus, can see inside |
| Compression method Petri can't decompress | Warning — not checked |
| Unreadable / damaged archive structure | Warning — tools disagree about broken archives |

Ratios are only judged on entries with real size behind them: a 2 KB file of
zeros compresses absurdly and harms nothing.

## Name rules

Applied to the download's own name and to every entry inside an archive. Inside
archives they're grouped — ten thousand traversal entries are one finding with a
count and an example.

| Rule | Severity |
|---|---|
| `..` path component (zip slip) | Critical |
| Absolute path (`/etc/...`, `C:\...`, `\\server\...`) | Critical |
| Right-to-left override or other bidirectional control characters | Critical |
| Document extension followed by a program extension (`invoice.pdf.exe`) | Critical |
| Contents are a program but the name says document/image (`photo.jpg` that starts with `MZ`) | Critical |
| Tar link that points outside the archive | Critical |
| Reserved Windows device name (`CON`, `NUL`, `COM1`...) | Warning |
| Control characters in an entry name | Warning |
| Two entries with the same name (case-insensitive) | Warning |
| Long run of spaces before the extension | Warning |
| Extension doesn't match contents (other cases) | Warning |
| Disk image (`.iso`, `.img`, `.vhd`, `.vhdx`) | Warning — a common way to dodge the "downloaded from the internet" mark |
| Any program (`.exe`, `.msi`, `.ps1`, `.sh`, `.jar`, ...) not already flagged | Warning — "this is a program" |
| Links in a zip; device files, pipes and sparse files in a tar | Warning |

## Content rules

| Rule | Severity |
|---|---|
| PDF with a `/Launch` action | Critical |
| PDF with JavaScript | Warning |
| PDF with embedded files | Warning |
| PDF with an automatic open action | Info |
| Office document containing `vbaProject.bin` (macros) | Warning |
| Office content fetched from another computer (template, object) | Warning |
| Office picture fetched from another computer | Info |
| DDE command in Word, Excel, OpenDocument, RTF or CSV | Warning |
| Embedded file or ActiveX control in an Office document | Warning |
| Excel 4 macro sheet | Warning |
| PDF part that could not be checked | Warning |
| Script that would do harm (see `src/antivirus/commands.rs`) | Warning or Critical |
| Legacy OLE Office document (`.doc`, `.xls`, `.ppt`) | Warning — may hold macros, not inspected |

PDF checks cover the first 64 MB, including names written with `#xx` escapes and
objects packed into compressed object streams.

## Safe extraction

Available for zip, tar, tar.gz and gz, and refused for anything judged
Dangerous. It re-checks everything rather than trusting the report:

- extracts into a **new folder** (`name`, `name (2)`, ...) and creates every
  file with create-new, so nothing existing is ever overwritten
- refuses unsafe names instead of rewriting them, including Windows-specific
  ones: `name:stream` (would write a hidden alternate data stream) and names
  ending in a dot or space (Windows silently strips them)
- checks each target still resolves inside the folder after the OS has resolved
  it
- skips links, devices and encrypted entries, and lists what it skipped
- counts every byte written against the budget, and stops if an entry writes
  more than it declared
- deletes the new folder if it stops part way — half an extraction is worse
  than none
- never sets an executable bit
- on Windows, copies the archive's `Zone.Identifier` ("downloaded from the
  internet" mark) onto every extracted file, so SmartScreen still warns before
  anything inside runs

## The Downloads watcher

On by default; toggle it on the Downloads page. It watches your Downloads folder
(or one you choose) by polling every 2 seconds — no extra dependency, and
identical on every platform.

- Files already there when watching starts are left alone; only new arrivals are
  inspected.
- Browser partial files (`.crdownload`, `.part`, `.partial`, `.download`,
  `.tmp`, ...) are ignored; a file is inspected once its size has held still for
  a full poll.
- A file that comes back Caution or Dangerous raises a notification in the
  window and, unless you turn it off, flashes the taskbar.
- Inspections run on a background thread, so the window never freezes, even on
  multi-gigabyte downloads.

## Limits, all in one place

| Limit | Value | Where |
|---|---|---|
| Total decompression per inspection | 4 GB | `Limits::max_total_bytes` |
| Entries per archive | 20,000 | `Limits::max_entries` |
| Nesting depth | 3 | `Limits::max_depth` |
| Nested archive held in memory | 128 MB | `Limits::max_nested_bytes` |
| Warning ratio | 100× on ≥ 10 MB | `RATIO_WARNING`, `RATIO_MIN_BYTES` |
| Critical ratio | 500× on ≥ 100 MB | `RATIO_CRITICAL`, `RATIO_CRITICAL_MIN_BYTES` |
| Central directory read into memory | 256 MB | `MAX_CENTRAL_DIRECTORY` |
| PDF bytes searched | 64 MB | `check_pdf` |

## Known gaps

- No signatures of its own: without Defender or ClamAV, Petri can't tell a
  malicious program from a harmless one.
- 7z, RAR, xz, bzip2, zstd and cab archives are not opened.
- Zip entries compressed with anything but stored/deflate (Deflate64, LZMA,
  bzip2, zstd, AES) aren't decompressed or measured.
- The watcher only looks at the top level of the folder, not subfolders.

Found a way past a rule? That's a security report — see `SECURITY.md`.
