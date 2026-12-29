// `petri doctor`: is everything Petri uses in place, and if not, what to do.

use crate::antivirus;
use crate::launch::windows_sandbox;
use crate::platform;
use crate::processes::processes::PetriProcess;

pub struct Check {
    pub name:&'static str,
    pub ok:bool,
    pub detail:String,
    // the steps that put it right, one per line
    pub fix:&'static [&'static str],
}

const DOCKER_WINDOWS:&[&str] = &[
    "1. Install Docker Desktop from https://www.docker.com/products/docker-desktop/",
    "2. Start Docker Desktop and wait until it says it is running.",
];
const DOCKER_MAC:&[&str] = DOCKER_WINDOWS;
const DOCKER_LINUX:&[&str] = &[
    "1. sudo apt install docker.io            (Debian, Ubuntu)",
    "2. sudo systemctl enable --now docker",
    "3. sudo usermod -aG docker $USER         (then log out and back in)",
    "   Being in the docker group is as powerful as being administrator.",
];
const CLAM_MAC:&[&str] = &[
    "1. brew install clamav",
    "2. Copy freshclam.conf.sample to freshclam.conf in $(brew --prefix)/etc/clamav, and delete its Example line.",
    "3. freshclam                             (downloads the signatures)",
];
const CLAM_LINUX:&[&str] = &[
    "1. sudo apt install clamav clamav-daemon (Debian, Ubuntu)",
    "2. sudo systemctl enable --now clamav-freshclam",
    "3. sudo systemctl enable --now clamav-daemon   (makes scans fast; wait a few minutes for the first download)",
];
const DEFENDER:&[&str] = &["Open Windows Security > Virus & threat protection, and turn Microsoft Defender on."];
const WINDOWS_SANDBOX:&[&str] = &[
    "Needs Windows Pro, Enterprise or Education. Windows Home does not have it.",
    "1. Press Start, type \"Turn Windows features on or off\", and open it.",
    "2. Tick Windows Sandbox, choose OK, and restart.",
];
const LIBREOFFICE:&[&str] = &["Install it, free, from https://www.libreoffice.org/download/ (or: sudo apt install libreoffice)"];
const TOR:&[&str] = &[
    "1. Get Tor Browser, free, from https://www.torproject.org/download/",
    "2. Install it on your Desktop, or show Petri where it is under Setup & about.",
];
const OPENER:&[&str] = &["sudo apt install xdg-utils"];
const DATA:&[&str] = &["Set PETRI_HOME to a folder you can write to."];

fn pick(windows:&'static [&'static str],mac:&'static [&'static str],linux:&'static [&'static str]) -> &'static [&'static str] {
    if cfg!(windows) { windows } else if cfg!(target_os = "macos") { mac } else { linux }
}

pub fn checks() -> Vec<Check> {
    let mut checks = Vec::new();

    let folder = crate::paths::data_dir();
    let probe = folder.join(".petri-write-test");
    let writable = std::fs::create_dir_all(folder).and_then(|_| std::fs::write(&probe,b"")).is_ok();
    let _ = std::fs::remove_file(&probe);
    checks.push(Check { name: "Data folder", ok: writable, detail: folder.display().to_string(), fix: DATA });

    let engine = antivirus::find_engine();
    let working = engine.as_ref().map(antivirus::try_engine);
    checks.push(Check {
        name: "Antivirus engine",
        ok: working == Some(Ok(())),
        detail: match (&engine,&working) {
            (Some(engine),Some(Err(error))) => format!("{} is installed but not working: {}",engine.label(),error),
            (Some(engine),_) => format!("{} works, and will check every file",engine.label()),
            _ => "none found. Petri still checks for tricks, but cannot recognise known malware".into(),
        },
        fix: pick(DEFENDER,CLAM_MAC,CLAM_LINUX),
    });

    let docker = PetriProcess::docker_available();
    checks.push(Check {
        name: "Docker",
        ok: docker,
        detail: if docker { "running. Linux programs and scripts can run in a sandbox" } else { "not running. Needed to run Linux programs and scripts" }.into(),
        fix: pick(DOCKER_WINDOWS,DOCKER_MAC,DOCKER_LINUX),
    });

    let office = crate::libreoffice::find();
    checks.push(Check {
        name: "LibreOffice",
        ok: office.is_some(),
        detail: match &office {
            Some(office) => office.location(),
            None => "not found. Needed to take macros out of .doc, .xls and .ppt files, and to open documents if you do not have Microsoft Office".into(),
        },
        fix: LIBREOFFICE,
    });

    let tor = crate::links::open::tor_browser(crate::settings::Settings::load().tor_browser.as_deref());
    checks.push(Check {
        name: "Tor Browser",
        ok: tor.is_some(),
        detail: match &tor {
            Some(path) => path.display().to_string(),
            None => "not found. Needed to open links without the site learning who you are".into(),
        },
        fix: TOR,
    });

    if cfg!(windows) {
        let found = windows_sandbox::program().is_some();
        checks.push(Check {
            name: "Windows Sandbox",
            ok: found,
            detail: if found { "ready. Windows programs and scripts can run in a sandbox" } else { "not turned on. Needed to run .bat, .vbs and .exe files safely" }.into(),
            fix: WINDOWS_SANDBOX,
        });
    }
    if cfg!(all(unix,not(target_os = "macos"))) {
        let found = platform::command("xdg-open").arg("--version").output().is_ok();
        checks.push(Check { name: "File opener", ok: found, detail: if found { "xdg-open" } else { "xdg-open is missing. Needed to open files" }.into(), fix: OPENER });
    }
    checks
}

pub fn to_text(checks:&[Check]) -> String {
    let mut out = String::new();
    for check in checks {
        out.push_str(&format!("[{}] {}: {}\n",if check.ok { "ok" } else { "--" },check.name,check.detail));
        if !check.ok {
            for line in check.fix {
                out.push_str(&format!("       {}\n",line));
            }
        }
    }
    out.push_str(if checks.iter().all(|c| c.ok) { "\nEverything is ready.\n" } else { "\nPetri works without the missing parts, but cannot do what they are needed for.\n" });
    out
}
