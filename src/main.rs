// A release build on Windows is a GUI program: no console window opens behind
// it when launched from the Start menu or a pinned taskbar icon. Debug builds
// keep the console, so `cargo run` still shows panics and prints.
#![cfg_attr(all(windows,not(debug_assertions)),windows_subsystem = "windows")]

use petri::inspect::{self,Limits,Source,Verdict};
use petri::{icon,paths,platform};
use petri::ui::app::PetriApp;
use std::path::PathBuf;
use std::process::ExitCode;

const HELP:&str = "\
Petri - sandbox manager and download inspector

USAGE
  petri                          open the app
  petri --open <file>...         open the app and inspect these files
  petri inspect <file>...        check downloads for zip bombs and other tricks
  petri extract <file> [folder]  safely extract a zip / tar / tar.gz / gz
  petri --data-dir               print where Petri keeps its data
  petri --export-icon <file>     write the icon as .png or .ico (for packaging)
  petri --version

EXIT CODES (inspect)
  0 nothing found   1 be careful   2 dangerous   3 could not read a file

Set PETRI_HOME to keep data somewhere other than the default folder.
";

fn main() -> ExitCode {
    let args:Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return run_gui(Vec::new());
    }
    // the window, with files already queued for inspection. this is what the
    // installer's "Inspect with Petri" right-click entry runs.
    if args[0] == "--open" {
        return run_gui(args[1..].iter().map(PathBuf::from).collect());
    }

    // anything on the command line is a terminal session, so borrow the
    // terminal's console for output (Windows release builds have none)
    platform::attach_parent_console();

    match args[0].as_str() {
        "inspect" | "scan" => cli_inspect(&args[1..]),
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

fn run_gui(open:Vec<PathBuf>) -> ExitCode {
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
        Box::new(move |creation_context| Ok(Box::new(PetriApp::new(&creation_context.egui_ctx,open)))),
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
    for file in files {
        match inspect::inspect_path(&PathBuf::from(file),&limits,Source::Manual) {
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
                eprintln!("{}: {}\n",file,error);
                worst = worst.max(3);
            }
        }
    }
    ExitCode::from(worst)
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

    let report = match inspect::inspect_path(&path,&limits,Source::Manual) {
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
