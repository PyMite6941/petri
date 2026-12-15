// Asks docker about running containers from a background thread.
//
// `docker stats --no-stream` takes a second or more to answer. Calling it from
// the UI every second, once per sandbox, froze the window for most of every
// second. The thread does the waiting; the UI only reads finished answers.

use super::monitor::ContainerStats;
use super::processes::PetriProcess;
use crate::platform;
use std::sync::atomic::{AtomicBool,Ordering};
use std::sync::mpsc::{self,Receiver};
use std::sync::{Arc,Mutex};
use std::thread;
use std::time::{Duration,Instant};

const INTERVAL:Duration = Duration::from_secs(1);
// how often to look for a docker daemon that was not running
const DAEMON_RETRY:Duration = Duration::from_secs(5);

#[derive(Debug,Clone)]
pub struct Probe {
    pub sandbox_id:u64,
    // docker's own word for the container state: running, paused, exited...
    // None when docker could not find the container at all
    pub status:Option<String>,
    pub stats:Option<ContainerStats>,
    // when the question was asked. an answer older than the sandbox's last
    // start describes the previous run and must be ignored.
    pub taken_at:Instant,
}

pub enum Message {
    Probe(Probe),
    Docker(bool),
}

pub struct Prober {
    watched:Arc<Mutex<Vec<u64>>>,
    messages:Receiver<Message>,
    recheck_docker:Arc<AtomicBool>,
}

fn inspect_status(sandbox_id:u64) -> Option<String> {
    let output = platform::command("docker")
        .args(["inspect","-f","{{.State.Status}}",&PetriProcess::container_name(sandbox_id)])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

impl Prober {
    pub fn start(wake:impl Fn() + Send + 'static) -> Self {
        let watched = Arc::new(Mutex::new(Vec::<u64>::new()));
        let recheck_docker = Arc::new(AtomicBool::new(true));
        let (sender,messages) = mpsc::channel();

        let thread_watched = watched.clone();
        let thread_recheck = recheck_docker.clone();
        let _ = thread::Builder::new().name("petri-docker-probe".into()).spawn(move || {
            let mut docker_up = false;
            let mut last_daemon_check:Option<Instant> = None;
            loop {
                let due = last_daemon_check.is_none_or(|at| at.elapsed() >= DAEMON_RETRY);
                if thread_recheck.swap(false,Ordering::SeqCst) || (!docker_up && due) {
                    last_daemon_check = Some(Instant::now());
                    let now_up = PetriProcess::docker_available();
                    if sender.send(Message::Docker(now_up)).is_err() {
                        return;
                    }
                    if now_up != docker_up {
                        wake();
                    }
                    docker_up = now_up;
                }

                let ids = thread_watched.lock().map(|w| w.clone()).unwrap_or_default();
                if docker_up {
                    for sandbox_id in ids {
                        let taken_at = Instant::now();
                        let status = inspect_status(sandbox_id);
                        let stats = if status.as_deref() == Some("running") {
                            ContainerStats::sample(&PetriProcess::container_name(sandbox_id))
                        } else {
                            None
                        };
                        let probe = Probe { sandbox_id, status, stats, taken_at };
                        if sender.send(Message::Probe(probe)).is_err() {
                            return;
                        }
                        wake();
                    }
                }
                thread::sleep(INTERVAL);
            }
        });

        Self { watched, messages, recheck_docker }
    }

    // the sandboxes worth asking about: the ones whose container exists
    pub fn watch(&self,ids:Vec<u64>) {
        if let Ok(mut watched) = self.watched.lock() {
            *watched = ids;
        }
    }

    pub fn recheck_docker(&self) {
        self.recheck_docker.store(true,Ordering::SeqCst);
    }

    pub fn poll(&self) -> Vec<Message> {
        self.messages.try_iter().collect()
    }
}
