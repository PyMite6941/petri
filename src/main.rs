// A release build on Windows is a GUI program: no console window opens behind
// it when launched from the Start menu or a pinned taskbar icon. Debug builds
// keep the console, so `cargo run` still shows panics and prints.
#![cfg_attr(all(windows,not(debug_assertions)),windows_subsystem = "windows")]

use petri::inspect::{self,Limits,Source,Verdict};
use petri::inspect::Feature;
use petri::launch::{self,Policy,Plan};
use petri::settings::Settings;
use petri::{antivirus,associate,libreoffice,links,setup};
use petri::{icon,paths,platform};
use petri::ui::app::PetriApp;
use std::path::PathBuf;
use std::process::ExitCode;

const HELP:&str = "\
Petri - sandbox manager and download inspector

USAGE
  petri                          open the app
  petri --open <file>...         open the app and inspect these files
  petri --launch <file>          open the app ready to launch this file or program
  petri launch <file> [options]  open a file with macros and scripts taken out
  petri inspect <file>...        check files, or every file in a folder, for
                                 malware, zip bombs and other tricks
  petri check '<command>'        say what a command would do, without running it
  petri link <link> [--follow]   say where a link really goes, without opening it.
                                 --follow asks the sites on the way, through Tor
                                 (--follow-direct: without Tor)
  petri qr <picture>             read the QR codes in a picture, and check them
  petri doctor                   check that everything Petri uses is set up
  petri --register               Windows: add Petri to 'Open with' (--unregister undoes it)
  petri extract <file> [folder]  safely extract a zip / tar / tar.gz / gz
  petri --data-dir               print where Petri keeps its data
  petri --export-icon <file>     write the icon as .png or .ico (for packaging)
  petri --version

LAUNCH OPTIONS
  --allow <list>   let these run, e.g. --allow macros,pdf-scripts
                   (macros, remote-content, dde, pdf-scripts, pdf-launch, pdf-auto-actions)
  --no-open        make the safe copy and print where it is, but open nothing
  --direct         run a program outside any sandbox - only if you trust it.
                   Scripts always need a sandbox.

EXIT CODES (inspect, check, link, qr)
  0 nothing found   1 be careful   2 dangerous   3 could not read a file

Set PETRI_HOME to keep data somewhere other than the default folder.
";

fn main() -> ExitCode {
    let args:Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return run_gui(Vec::new(),None);
    }
    // the window, with files already queued for inspection. this is what the
    // installer's "Inspect with Petri" right-click entry runs.
    if args[0] == "--open" {
        return run_gui(args[1..].iter().map(PathBuf::from).collect(),None);
    }
    if args[0] == "--launch" {
        return run_gui(Vec::new(),args.get(1).map(PathBuf::from));
    }

    // anything on the command line is a terminal session, so borrow the
    // terminal's console for output (Windows release builds have none)
    platform::attach_parent_console();

    match args[0].as_str() {
        "inspect" | "scan" => cli_inspect(&args[1..]),
        "check" => cli_check(&args[1..]),
        "link" => cli_link(&args[1..]),
        "qr" => cli_qr(&args[1..]),
        "doctor" => {
            let checks = setup::checks();
            print!("{}",setup::to_text(&checks));
            ExitCode::from(if checks.iter().all(|c| c.ok) { 0 } else { 1 })
        }
        "--register" | "--unregister" => {
            let adding = args[0] == "--register";
            match if adding { associate::register() } else { associate::unregister() } {
                Ok(()) => {
                    println!("{}",if adding { "Petri is now in the \"Open with\" list and the right-click menu." } else { "Petri is no longer in the \"Open with\" list or the right-click menu." });
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("petri: {}",error);
                    ExitCode::from(1)
                }
            }
        }
        "launch" => cli_launch(&args[1..]),
        "extract" => cli_extract(&args[1..]),
        "--data-dir" => {
            println!("{}",paths::data_dir().display());
            ExitCode::SUCCESS
        }
        "--export-icon" => match args.get(1) {
            Some(path) => match icon::export(&PathBuf::from(path)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("petri: {}",error);
                    ExitCode::from(1)
                }
            },
            None => {
                eprintln!("petri: --export-icon needs a path ending in .png or .ico");
                ExitCode::from(1)
            }
        },
        "--version" | "-V" => {
            println!("petri {}",env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "--help" | "-h" | "help" => {
            print!("{}",HELP);
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("petri: unknown command '{}'\n\n{}",other,HELP);
            ExitCode::from(1)
        }
    }
}

fn run_gui(open:Vec<PathBuf>,launch:Option<PathBuf>) -> ExitCode {
    platform::set_app_user_model_id();

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Petri")
            // matches the .desktop file on Linux, so the taskbar icon groups
            .with_app_id("petri")
            .with_icon(icon::window_icon())
            .with_inner_size([1120.0,760.0])
            .with_min_inner_size([760.0,520.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    let result = eframe::run_native(
        "Petri",
        options,
        Box::new(move |creation_context| Ok(Box::new(PetriApp::new(&creation_context.egui_ctx,open,launch)))),
    );
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("petri: could not open the window: {}",error);
            ExitCode::from(1)
        }
    }
}

fn cli_inspect(files:&[String]) -> ExitCode {
    if files.is_empty() {
        eprintln!("petri: inspect needs at least one file");
        return ExitCode::from(3);
    }
    let limits = Limits::default();
    let mut worst = 0u8;
    let mut paths = Vec::new();
    for file in files {
        let path = PathBuf::from(file);
        if path.is_dir() { inspect::files_under(&path,&mut paths) } else { paths.push(path) }
    }
    let many = paths.len() > files.len();
    let engine = antivirus::find_engine();
    let (mut clean,total) = (0,paths.len());
    for (file,result) in antivirus::inspect_all(&paths,&limits,Source::Manual,engine.as_ref()) {
        match result {
            // in a big folder, only the files worth reading about
            Ok(report) if many && report.verdict() == Verdict::Clean => clean += 1,
            Ok(report) => {
                print!("{}",report.to_text());
                println!();
                let code = match report.verdict() {
                    Verdict::Clean => 0,
                    Verdict::Caution => 1,
                    Verdict::Dangerous => 2,
                };
                worst = worst.max(code);
            }
            Err(error) => {
                eprintln!("{}: {}\n",file.display(),error);
                worst = worst.max(3);
            }
        }
    }
    if many {
        println!("{} files checked, {} clean",total,clean);
        if engine.is_none() {
            println!("no antivirus engine was used - run petri doctor to see why");
        }
    }
    ExitCode::from(worst)
}

fn cli_check(words:&[String]) -> ExitCode {
    let command = words.join(" ");
    if command.trim().is_empty() {
        eprintln!("petri: check needs a command, in quotes");
        return ExitCode::from(3);
    }
    let findings = antivirus::commands::check(&command);
    if findings.is_empty() {
        println!("Nothing harmful recognised. That is not a promise that it is safe.");
    }
    for finding in &findings {
        println!("[{}] {} ({})\n    {}",finding.severity.label(),finding.title,finding.location.as_deref().unwrap_or(""),finding.detail);
    }
    ExitCode::from(findings.iter().map(|f| f.severity.exit_code()).max().unwrap_or(0))
}

// prints what was found, and gives the exit code for it
fn print_checked(checked:&links::Checked) -> u8 {
    if let Some(site) = &checked.site {
        println!("belongs to: {}",site);
    }
    if checked.findings.is_empty() {
        println!("No tricks recognised. That is not a promise that the site is honest.");
    }
    for finding in &checked.findings {
        println!("[{}] {}\n    {}",finding.severity.label(),finding.title,finding.detail);
    }
    checked.findings.iter().map(|f| f.severity.exit_code()).max().unwrap_or(0)
}

fn cli_link(args:&[String]) -> ExitCode {
    let mut route = None;
    let mut link = None;
    for arg in args {
        match arg.as_str() {
            "--follow" => route = Some(links::open::Route::Tor),
            "--follow-direct" => route = Some(links::open::Route::Direct),
            other if link.is_none() && !other.starts_with("--") => link = Some(other),
            other => {
                eprintln!("petri: link does not understand '{}'. Put the link in quotes",other);
                return ExitCode::from(3);
            }
        }
    }
    let Some(link) = link else {
        eprintln!("petri: link needs a link, in quotes");
        return ExitCode::from(3);
    };
    let checked = links::check(link);
    let mut worst = print_checked(&checked);
    if let (Some(route),Some(url)) = (route,&checked.url) {
        println!();
        match links::open::follow(url,route) {
            Ok(trail) => {
                for (index,step) in trail.steps.iter().enumerate() {
                    println!("{}. {}",index + 1,step);
                }
                if trail.steps.len() > 1 {
                    worst = worst.max(print_checked(&trail.end));
                }
                if let Some(why) = trail.stopped {
                    println!("stopped: {}",why);
                    worst = worst.max(1);
                }
            }
            Err(error) => {
                eprintln!("petri: not followed: {}",error);
                worst = worst.max(3);
            }
        }
    }
    ExitCode::from(worst)
}

fn cli_qr(args:&[String]) -> ExitCode {
    let [picture] = args else {
        eprintln!("petri: qr needs one picture");
        return ExitCode::from(3);
    };
    match links::qr::read_file(&PathBuf::from(picture)) {
        Ok(codes) => {
            let mut worst = 0;
            for code in &codes {
                // control characters could rewrite what the terminal shows
                println!("{}",code.text.escape_debug());
                worst = worst.max(print_checked(&code.checked));
                println!();
            }
            ExitCode::from(worst)
        }
        Err(error) => {
            eprintln!("petri: {}",error);
            ExitCode::from(3)
        }
    }
}

fn cli_launch(args:&[String]) -> ExitCode {
    let mut policy = Policy::new(&Settings::load().allowed_features);
    let (mut open,mut direct) = (true,false);
    let mut file = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--no-open" => open = false,
            "--direct" => direct = true,
            "--allow" => {
                for key in args.next().map(String::as_str).unwrap_or("").split(',') {
                    let Some(feature) = Feature::from_key(key.trim()) else {
                        eprintln!("petri: --allow does not know '{}'",key);
                        return ExitCode::from(1);
                    };
                    policy.set(feature,true);
                }
            }
            other if other.starts_with("--") => {
                eprintln!("petri: launch has no option '{}'",other);
                return ExitCode::from(1);
            }
            other if file.is_none() => file = Some(PathBuf::from(other)),
            _ => {
                eprintln!("petri: launch takes one file at a time");
                return ExitCode::from(1);
            }
        }
    }
    let Some(file) = file else {
        eprintln!("petri: launch needs a file");
        return ExitCode::from(1);
    };

    let limits = Limits::default();
    let report = match antivirus::inspect_file(&file,&limits,Source::Launch) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("petri: {}: {}",file.display(),error);
            return ExitCode::from(3);
        }
    };
    print!("{}",report.to_text());

    let is_program = launch::plan(&report,&policy) == Plan::Program;
    if is_program && !direct {
        eprintln!("\npetri: this is a program. Use `petri --launch` to run it in a sandbox, or add --direct to run it as it is (scripts cannot use --direct).");
        return ExitCode::from(2);
    }
    let ready = if is_program {
        launch::prepare_program(&report,&limits).map(|path| launch::Ready { path, removed: Vec::new() })
    } else {
        launch::prepare(&report,&policy,&limits)
    };
    let ready = match ready {
        Ok(ready) => ready,
        Err(error) => {
            eprintln!("\npetri: not opened: {}",error);
            return ExitCode::from(2);
        }
    };
    for feature in &ready.removed {
        println!("\nremoved: {}",feature.label());
    }
    if !open {
        println!("\nready to open: {}",ready.path.display());
        return ExitCode::SUCCESS;
    }
    println!("\nopening {}",ready.path.display());
    let opened = if is_program { platform::run_program(&ready.path) } else { libreoffice::open(&ready.path) };
    match opened {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("petri: could not open it: {}",error);
            ExitCode::from(1)
        }
    }
}

fn cli_extract(args:&[String]) -> ExitCode {
    let Some(file) = args.first() else {
        eprintln!("petri: extract needs a file");
        return ExitCode::from(1);
    };
    let path = PathBuf::from(file);
    let destination = args
        .get(1)
        .map(PathBuf::from)
        .or_else(|| path.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let limits = Limits::default();

    let report = match antivirus::inspect_file(&path,&limits,Source::Manual) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("petri: {}: {}",file,error);
            return ExitCode::from(3);
        }
    };
    print!("{}",report.to_text());
    match inspect::extract::extract(&report,&destination,&limits) {
        Ok(outcome) => {
            println!(
                "\nextracted {} files ({}) into {}",
                outcome.files,
                inspect::human_bytes(outcome.bytes),
                outcome.folder.display(),
            );
            for skipped in &outcome.skipped {
                println!("  skipped {}",skipped);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("\npetri: not extracted: {}",error);
            ExitCode::from(2)
        }
    }
}
