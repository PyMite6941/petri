// Runs inspections off the UI thread, and watches the Downloads folder.
//
// Hashing and decompressing a multi-gigabyte download takes seconds; doing it
// on the UI thread would freeze the window. One worker thread takes jobs in
// order; the watcher thread only notices new files and queues them.

use super::{Limits,Report,Source};
use crate::antivirus::inspect_file;
use std::collections::HashMap;
use std::path::{Path,PathBuf};
use std::sync::atomic::{AtomicUsize,Ordering};
use std::sync::mpsc::{self,Receiver,Sender};
use std::sync::{Arc,Mutex};
use std::thread;
use std::time::{Duration,SystemTime};

pub enum Outcome {
    Done(Report),
    Failed { path:PathBuf, error:String },
}

type Waker = Arc<dyn Fn() + Send + Sync>;

pub struct InspectService {
    jobs:Sender<(PathBuf,Source)>,
    results:Receiver<Outcome>,
    pending:Arc<AtomicUsize>,
    watch:Arc<Mutex<Option<PathBuf>>>,
}

impl InspectService {
    // `wake` is called whenever a result is ready, so the UI can redraw
    pub fn start(limits:Limits,wake:impl Fn() + Send + Sync + 'static) -> Self {
        let wake:Waker = Arc::new(wake);
        let (job_sender,job_receiver) = mpsc::channel::<(PathBuf,Source)>();
        let (result_sender,results) = mpsc::channel();
        let pending = Arc::new(AtomicUsize::new(0));

        {
            let pending = pending.clone();
            let wake = wake.clone();
            thread::Builder::new()
                .name("petri-inspector".into())
                .spawn(move || {
                    for (path,source) in job_receiver {
                        let outcome = match inspect_file(&path,&limits,source) {
                            Ok(report) => Outcome::Done(report),
                            Err(error) => Outcome::Failed { path, error: error.to_string() },
                        };
                        pending.fetch_sub(1,Ordering::SeqCst);
                        if result_sender.send(outcome).is_err() {
                            return;
                        }
                        wake();
                    }
                })
                .expect("spawn inspector thread");
        }

        let watch = Arc::new(Mutex::new(None));
        spawn_watcher(watch.clone(),job_sender.clone(),pending.clone(),wake);

        Self { jobs: job_sender, results, pending, watch }
    }

    pub fn inspect(&self,path:PathBuf) {
        self.pending.fetch_add(1,Ordering::SeqCst);
        let _ = self.jobs.send((path,Source::Manual));
    }

    // the same, for a file someone is waiting to open
    pub fn inspect_to_launch(&self,path:PathBuf) {
        self.pending.fetch_add(1,Ordering::SeqCst);
        let _ = self.jobs.send((path,Source::Launch));
    }

    pub fn pending(&self) -> usize {
        self.pending.load(Ordering::SeqCst)
    }

    pub fn poll(&self) -> Vec<Outcome> {
        self.results.try_iter().collect()
    }

    // None turns the watcher off
    pub fn set_watch_folder(&self,folder:Option<PathBuf>) {
        if let Ok(mut watch) = self.watch.lock() {
            *watch = folder;
        }
    }
}

// browsers write here first and rename when the download completes - scanning
// a half-written file would only produce nonsense
fn is_partial(path:&Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    const PARTIAL:[&str;7] = [".crdownload",".part",".partial",".download",".tmp",".opdownload",".!ut"];
    name.starts_with('.') || name.starts_with("~$") || PARTIAL.iter().any(|suffix| name.ends_with(suffix))
}

#[derive(Clone,Copy,PartialEq,Eq)]
struct Seen {
    size:u64,
    modified:Option<SystemTime>,
}

fn snapshot(folder:&Path) -> HashMap<PathBuf,Seen> {
    let mut files = HashMap::new();
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(metadata) = entry.metadata() {
                if metadata.is_file() && !is_partial(&path) {
                    files.insert(path,Seen { size: metadata.len(), modified: metadata.modified().ok() });
                }
            }
        }
    }
    files
}

// Polls rather than using OS file notifications: no extra dependency, works
// the same on every platform, and a two-second delay is nothing next to how
// long a download takes. A file is queued once its size has held still for
// one full poll, so it is not inspected while still being written.
fn spawn_watcher(
    watch:Arc<Mutex<Option<PathBuf>>>,
    jobs:Sender<(PathBuf,Source)>,
    pending:Arc<AtomicUsize>,
    wake:Waker,
) {
    const POLL:Duration = Duration::from_secs(2);
    let _ = thread::Builder::new().name("petri-downloads-watcher".into()).spawn(move || {
        let mut folder:Option<PathBuf> = None;
        // what was there already, or already handled
        let mut known:HashMap<PathBuf,Seen> = HashMap::new();
        // new files waiting for their size to settle
        let mut settling:HashMap<PathBuf,Seen> = HashMap::new();

        // runs for the life of the app; the OS reclaims it on exit
        loop {
            let wanted = watch.lock().ok().and_then(|w| w.clone());
            if wanted != folder {
                // a new folder: everything already in it counts as old news.
                // the watcher is for what arrives from now on.
                folder = wanted;
                known = folder.as_deref().map(snapshot).unwrap_or_default();
                settling.clear();
            }

            if let Some(folder) = &folder {
                let now = snapshot(folder);
                for (path,seen) in &now {
                    if known.get(path) == Some(seen) {
                        continue;
                    }
                    match settling.get(path) {
                        Some(previous) if previous == seen && seen.size > 0 => {
                            settling.remove(path);
                            known.insert(path.clone(),*seen);
                            pending.fetch_add(1,Ordering::SeqCst);
                            if jobs.send((path.clone(),Source::Watcher)).is_err() {
                                return;
                            }
                            wake();
                        }
                        _ => {
                            settling.insert(path.clone(),*seen);
                        }
                    }
                }
                // forget deleted files so a re-download is noticed
                known.retain(|path,_| now.contains_key(path));
                settling.retain(|path,_| now.contains_key(path));
            }
            thread::sleep(POLL);
        }
    });
}
