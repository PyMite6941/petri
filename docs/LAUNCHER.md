# The launcher and the antivirus

How Petri opens files with parts of them switched off, and what it can and
cannot catch. The code is in `src/launch/`, `src/antivirus/` and `src/inspect/`.

## Opening a document

Petri does not change your Office settings. It writes a **copy with the blocked
parts taken out**, next to the original, and opens that:
`report.docm` → `report (safe copy).docx`.

1. Check that the file is still the one in the report (same SHA-256).
2. Write the copy.
3. Run the inspector on the copy. If anything blocked is still there, delete the
   copy and open nothing.
4. Open it.

| Switch | Files | How it is removed |
|---|---|---|
| Office macros | Word, Excel, PowerPoint, OpenDocument | macro parts and every reference to them are left out |
| | `.doc` `.xls` `.ppt` `.fodt` | LibreOffice converts it to the modern format first |
| Content loaded from the internet | Office, OpenDocument, RTF | the link leads to a file that does not exist |
| Commands to other programs (DDE) | `.docx`, `.xlsx`, OpenDocument, RTF | the field's instruction is emptied; its text stays |
| PDF scripts, launches, actions on open | PDF | the feature's name is misspelt in place, so readers ignore it |

Everything is blocked by default except PDF actions on open, which most PDFs use
to pick a page. The defaults are on the Launch page. Exceptions made while
launching are for that launch only.

Refused rather than half-cleaned: Excel 4 macro sheets, password-protected
documents, PDFs with scripts in compressed parts, and files whose contents do
not match their name.

## Running a program or script

| File | Where it runs |
|---|---|
| `.sh` `.py` `.js` `.rb` `.pl` `.ps1` `.jar`, Linux programs | a Docker container |
| `.bat` `.cmd` `.vbs` `.wsf` `.hta` `.ps1`, `.exe`, `.msi` | Windows Sandbox |

**Scripts only run in a sandbox.** There is no option to run one directly.
Installed-style programs can be run directly after you tick that you trust them.

Windows Sandbox gets one read-only folder holding a copy of the file, with no
network unless you allow it, and no clipboard, printer, camera or microphone.

## Recognising malware

- **Known malware** comes from a real engine: Microsoft Defender on Windows,
  ClamAV elsewhere. Petri has no signatures of its own. The report always says
  whether an engine checked the file.
- **Scripts and commands** are read by Petri's own rules in
  `src/antivirus/commands.rs`: deleting everything, removing backups, switching
  off protection, remote control, stealing passwords, running things from the
  internet, and starting again at login. Filler characters are removed and
  base64 is decoded, several layers deep.

## What Petri does not do

- **It does not watch the whole computer.** It checks files you give it and new
  downloads. Keep Defender or another antivirus switched on.
- **It does not see commands you type elsewhere.** Paste them into the Commands
  page, or run `petri check`.
- **It cannot understand every script.** One that builds its commands while
  running can get past the rules. That is why scripts run in a sandbox even when
  nothing was found.
- Files embedded in a document and ActiveX controls are reported, not removed.
- DDE commands spelt out with nested `QUOTE` fields are not recognised.
- Converting old formats means LibreOffice reads the original on your computer.
  Its macros do not run, but keep LibreOffice up to date.
- A sandbox is not a guarantee. See [SECURITY.md](../SECURITY.md).
