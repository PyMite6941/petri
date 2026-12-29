// The antivirus side of Petri, in two halves:
//
//   - a real engine. Recognising known malware takes millions of signatures,
//     updated daily, by people whose job it is. Petri does not pretend to have
//     those. It asks the engine already on the computer: Microsoft Defender on
//     Windows, ClamAV elsewhere.
//   - Petri's own reading of scripts and commands (commands.rs), which looks
//     at what they would do, so it can catch ones nobody has seen before.
//
// If no engine is available, the report says so rather than looking clean.

pub mod commands;

use crate::inspect::{self,Finding,Limits,Report,Source};
use crate::platform;
use crate::processes::monitor::Severity;
use std::collections::HashMap;
use std::io;
use std::path::{Path,PathBuf};

const CLAM_MAX:u64 = 2000 * 1024 * 1024;
const CLAM_SERVICE_MAX:u64 = 25 * 1024 * 1024;

#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Engine {
    Defender(PathBuf),
    // clamdscan talks to a running service, so it answers at once
    ClamService,
    // clamscan loads every signature each time, which takes several seconds
    ClamAv,
}

impl Engine {
    pub fn label(&self) -> &'static str {
        match self {
            Engine::Defender(_) => "Microsoft Defender",
            Engine::ClamService | Engine::ClamAv => "ClamAV",
        }
    }
}

fn succeeds(program:&str,args:&[&str]) -> bool {
    platform::command(program).args(args).output().is_ok_and(|output| output.status.success())
}

// looked up each time, so installing one needs no restart
pub fn find_engine() -> Option<Engine> {
    if cfg!(windows) {
        let folder = std::env::var_os("ProgramFiles").map(PathBuf::from)?;
        let tool = folder.join("Windows Defender").join("MpCmdRun.exe");
        return tool.is_file().then_some(Engine::Defender(tool));
    }
    if succeeds("clamdscan",&["--ping","1"]) {
        return Some(Engine::ClamService);
    }
    succeeds("clamscan",&["--version"]).then_some(Engine::ClamAv)
}

// Does the engine really work? One that is installed but has never downloaded
// its signatures looks fine until it is asked to scan something.
pub fn try_engine(engine:&Engine) -> Result<(),String> {
    let file = std::env::temp_dir().join(format!("petri-engine-check-{}.txt",std::process::id()));
    std::fs::write(&file,b"Petri is checking that the antivirus works.\n").map_err(|e| e.to_string())?;
    let result = run_engine(engine,std::slice::from_ref(&file)).map(|_| ());
    let _ = std::fs::remove_file(&file);
    result
}

// The malware found, by file. Err when the engine could not do its job, which
// must never be mistaken for finding nothing.
fn run_engine(engine:&Engine,files:&[PathBuf]) -> Result<HashMap<PathBuf,String>,String> {
    let mut found = HashMap::new();
    match engine {
        Engine::Defender(tool) => {
            for file in files {
                // without -DisableRemediation, Defender would delete the file
                // before the user saw why
                let output = platform::command(&tool.to_string_lossy())
                    .args(["-Scan","-ScanType","3","-DisableRemediation","-File"])
                    .arg(file)
                    .output()
                    .map_err(|e| e.to_string())?;
                let text = String::from_utf8_lossy(&output.stdout);
                match (output.status.code(),defender_threat(&text)) {
                    (_,Some(threat)) => {
                        found.insert(file.clone(),threat);
                    }
                    (Some(0),None) => {}
                    _ => return Err("Defender could not scan it. It may be switched off, or another antivirus may be in charge.".into()),
                }
            }
        }
        Engine::ClamService | Engine::ClamAv => {
            // ClamAV passes anything over a size limit as clean without saying
            // so. The limit can be raised for clamscan but not the service.
            let size = |file:&PathBuf| std::fs::metadata(file).map(|m| m.len()).unwrap_or(0);
            if files.iter().any(|file| size(file) > CLAM_MAX) {
                return Err("ClamAV cannot scan files over 2 GB.".into());
            }
            let (large,small):(Vec<PathBuf>,Vec<PathBuf>) = files.iter().cloned().partition(|file| size(file) > CLAM_SERVICE_MAX);
            let service = *engine == Engine::ClamService;
            // in batches, because a command line can only be so long
            let batches = small.chunks(500).map(|b| (b,service)).chain(large.chunks(500).map(|b| (b,false)));
            for (batch,service) in batches {
                let mut command = platform::command(if service { "clamdscan" } else { "clamscan" });
                command.args(["--no-summary","--infected","--stdout"]);
                if !service {
                    command.args(["--max-filesize=2000M","--max-scansize=2000M"]);
                }
                if service {
                    // the service runs as another user, who may not be able to
                    // read the file, so hand it over already open
                    command.arg("--fdpass");
                }
                let output = command.args(batch).output().map_err(|e| e.to_string())?;
                let text = String::from_utf8_lossy(&output.stdout);
                let threats = clam_threats(&text);
                // a line break in a file name garbles the answer. never let
                // that hide a detection.
                if output.status.code() == Some(1) && (threats.is_empty() || threats.iter().any(|(file,_)| !batch.contains(file))) {
                    if let [only] = batch {
                        found.insert(only.clone(),threats.first().map(|t| t.1.clone()).unwrap_or_else(|| "unnamed".into()));
                        continue;
                    }
                    return Err("ClamAV found malware in this folder, in a file with a deliberately confusing name.".into());
                }
                found.extend(threats);
                // 0 is clean, 1 is infected, anything else is a failure
                if !matches!(output.status.code(),Some(0 | 1)) {
                    let error = String::from_utf8_lossy(&output.stderr);
                    let reason = error.lines().chain(text.lines()).find(|l| l.contains("ERROR")).unwrap_or("no reason given");
                    return Err(reason.trim().to_string());
                }
            }
        }
    }
    Ok(found)
}

// "Threat                  : Virus:DOS/EICAR_Test_File"
fn defender_threat(output:&str) -> Option<String> {
    output.lines().find_map(|line| {
        let (label,value) = line.split_once(':')?;
        (label.trim() == "Threat").then(|| value.trim().to_string())
    })
}

// "/home/me/file.exe: Win.Test.EICAR_HDB-1 FOUND"
fn clam_threats(output:&str) -> Vec<(PathBuf,String)> {
    output
        .lines()
        .filter_map(|line| {
            let (file,threat) = line.strip_suffix(" FOUND")?.rsplit_once(": ")?;
            Some((PathBuf::from(file),threat.to_string()))
        })
        .collect()
}

// the inspector's report on each file, with the engine's answer added
pub fn inspect_all(files:&[PathBuf],limits:&Limits,source:Source,engine:Option<&Engine>) -> Vec<(PathBuf,io::Result<Report>)> {
    let absolute:Vec<PathBuf> = files.iter().map(|f| std::path::absolute(f).unwrap_or_else(|_| f.clone())).collect();
    let answer = engine.map(|engine| (engine,run_engine(engine,&absolute)));
    files
        .iter()
        .zip(&absolute)
        .map(|(file,absolute)| {
            let report = inspect::inspect_path(file,limits,source).map(|mut report| {
                if let Some((engine,answer)) = &answer {
                    apply(&mut report,engine,answer,absolute);
                }
                report
            });
            (file.clone(),report)
        })
        .collect()
}

pub fn inspect_file(path:&Path,limits:&Limits,source:Source) -> io::Result<Report> {
    let engine = find_engine();
    inspect_all(&[path.to_path_buf()],limits,source,engine.as_ref()).remove(0).1
}

fn apply(report:&mut Report,engine:&Engine,answer:&Result<HashMap<PathBuf,String>,String>,absolute:&Path) {
    match answer {
        Ok(found) => {
            report.scanned_by = Some(engine.label());
            if let Some(threat) = found.get(absolute) {
                report.findings.insert(0,Finding::new(
                    Severity::Critical,
                    format!("Known malware: {}",threat),
                    format!("{} recognises this file. Delete it.",engine.label()),
                ));
            }
        }
        Err(error) => report.findings.push(Finding::new(
            Severity::Info,
            format!("{} could not check this file",engine.label()),
            error.clone(),
        )),
    }
}

// The harmless file every antivirus agrees to detect, so people can see that
// theirs works. Split so that this source file is not detected itself.
pub fn is_test_file(head:&[u8]) -> bool {
    let marker = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$","EICAR-STANDARD-ANTIVIRUS-TEST-FILE"].concat();
    head.starts_with(marker.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_clamav_says() {
        let output = "/tmp/a: b.exe: Win.Test.EICAR_HDB-1 FOUND\n/tmp/ok.txt: OK\n";
        assert_eq!(clam_threats(output),vec![(PathBuf::from("/tmp/a: b.exe"),"Win.Test.EICAR_HDB-1".to_string())]);
    }

    #[test]
    fn reads_what_defender_says() {
        let output = "Scan starting...\r\nScan finished.\r\nScanning C:\\x found 1 threats.\r\n\r\n<===LIST OF DETECTED THREATS==>\r\nThreat                  : Virus:DOS/EICAR_Test_File\r\nResources               : 1 total\r\n";
        assert_eq!(defender_threat(output).unwrap(),"Virus:DOS/EICAR_Test_File");
        assert_eq!(defender_threat("Scanning C:\\x found no threats."),None);
    }

    #[test]
    fn a_failed_scan_is_reported_and_never_counts_as_scanned() {
        let path = std::env::temp_dir().join(format!("petri-av-{}.txt",std::process::id()));
        std::fs::write(&path,b"hello").unwrap();
        let mut report = inspect::inspect_path(&path,&Limits::default(),Source::Manual).unwrap();
        apply(&mut report,&Engine::ClamAv,&Err("no database".into()),&path);
        assert_eq!(report.scanned_by,None);
        assert!(report.findings[0].title.contains("could not check"));
        let found = HashMap::from([(path.clone(),"Evil".to_string())]);
        apply(&mut report,&Engine::ClamAv,&Ok(found),&path);
        assert_eq!(report.verdict(),inspect::Verdict::Dangerous);
    }
}
