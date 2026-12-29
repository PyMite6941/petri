// The window: a sidebar, and one page at a time. Sandbox cards live in
// sandboxes.rs, the download inspector in downloads.rs; this file owns the
// state they share and the per-frame plumbing.

use super::commands::CommandPage;
use super::launch::LaunchDialog;
use super::links::LinkPage;
use super::theme;
use super::updates::Updates;
use eframe::egui::{self,Color32,RichText,vec2};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration,Instant};
use crate::inspect::service::{InspectService,Outcome};
use crate::inspect::{Limits,Report,Verdict};
use crate::processes::monitor::{Monitor,Severity};
use crate::processes::probe::{Message,Prober};
use crate::processes::processes::PetriProcess;
use crate::sandbox::sandbox::{PetriSandbox,SandboxConfig};
use crate::sandbox::state::{PetriPermissions,PetriState,SandboxError};
use crate::settings::Settings;

// keep a card's log from growing forever
pub(super) const MAX_LOG_LINES:usize = 200;
// container image used when the create form leaves Image blank
pub(super) const DEFAULT_IMAGE:&str = "alpine";
const TOAST_LIFETIME:Duration = Duration::from_secs(5);
// the report list is a history, not an archive
const MAX_REPORTS:usize = 50;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(super) enum Page {
    Sandboxes,
    Downloads,
    Launch,
    Commands,
    Links,
    About,
}

pub(super) struct Toast {
    pub text:String,
    pub colour:Color32,
    pub born:Instant,
}

// the "new sandbox" form
#[derive(Default)]
pub(super) struct CreateForm {
    pub open:bool,
    pub name:String,
    pub program:String,
    pub image:String,
    pub network:bool,
    pub permissions:Vec<PetriPermissions>,
    // a download to copy into files/ once the sandbox is built
    pub seed_file:Option<PathBuf>,
    // that file is a program the sandbox starts directly
    pub seed_executable:bool,
}

impl CreateForm {
    pub fn reset(&mut self) {
        *self = CreateForm { image: DEFAULT_IMAGE.to_string(), ..Default::default() };
    }
}

pub(super) enum ExtractState {
    Running,
    Done { folder:PathBuf, files:usize, skipped:usize },
    Failed(String),
}

pub(super) struct ReportEntry {
    pub id:u64,
    pub report:Report,
    pub received:Instant,
    pub extract:Option<ExtractState>,
    pub expanded:bool,
}

pub struct PetriApp {
    pub(super) page:Page,
    pub(super) sandboxes:Vec<PetriSandbox>,
    pub(super) next_id:u64,
    pub(super) logs:HashMap<u64,Vec<String>>,
    pub(super) form:CreateForm,
    // id -> in-progress rename text, present only while renaming
    pub(super) renaming:HashMap<u64,String>,
    // the sandbox waiting on a "really destroy?" answer
    pub(super) confirm_destroy:Option<u64>,
    pub(super) docker_ok:bool,
    pub(super) monitor:Monitor,
    pub(super) prober:Prober,
    // docker's latest word on each container
    pub(super) statuses:HashMap<u64,String>,
    // when each sandbox last started; older probes describe an earlier run
    pub(super) started_at:HashMap<u64,Instant>,
    pub(super) last_severity:HashMap<u64,Severity>,

    pub(super) inspector:InspectService,
    pub(super) limits:Limits,
    pub(super) reports:Vec<ReportEntry>,
    pub(super) next_report_id:u64,
    pub(super) extractions:Vec<(u64,Receiver<Result<crate::inspect::extract::Outcome,String>>)>,
    pub(super) confirm_delete:Option<u64>,
    // the open launch window, if there is one
    pub(super) launching:Option<LaunchDialog>,
    pub(super) command:CommandPage,
    pub(super) links:LinkPage,
    // the answers from the last setup check, and the one still running
    pub(super) setup:Option<Vec<crate::setup::Check>>,
    pub(super) setup_job:Option<Receiver<Vec<crate::setup::Check>>>,
    pub(super) updates:Updates,
    pub(super) settings:Settings,
    // reports the user has not looked at yet, for the sidebar badge
    pub(super) unseen_alerts:usize,

    pub(super) toasts:Vec<Toast>,
    pub(super) logo:Option<egui::TextureHandle>,
}

impl PetriApp {
    // `open`: files to inspect straight away (petri --open, or right-click)
    // `launch`: one file to inspect and then offer to open
    pub fn new(ctx:&egui::Context,open:Vec<PathBuf>,launch:Option<PathBuf>) -> Self {
        theme::apply(ctx);

        let limits = Limits::default();
        let repaint = ctx.clone();
        let inspector = InspectService::start(limits,move || repaint.request_repaint());
        let repaint = ctx.clone();
        let prober = Prober::start(move || repaint.request_repaint());

        let settings = Settings::load();
        if settings.watch_downloads {
            inspector.set_watch_folder(settings.effective_watch_folder());
        }

        let rgba = crate::icon_art::render_icon(64);
        let logo = ctx.load_texture(
            "petri-logo",
            egui::ColorImage::from_rgba_unmultiplied([64,64],&rgba),
            egui::TextureOptions::LINEAR,
        );

        let mut form = CreateForm::default();
        form.reset();

        let mut app = Self {
            page: Page::Sandboxes,
            sandboxes: Vec::new(),
            next_id: 1,
            logs: HashMap::new(),
            form,
            renaming: HashMap::new(),
            confirm_destroy: None,
            // optimistic until the probe thread answers, which takes a moment;
            // a false alarm on every launch would teach people to ignore it
            docker_ok: true,
            monitor: Monitor::new(),
            prober,
            statuses: HashMap::new(),
            started_at: HashMap::new(),
            last_severity: HashMap::new(),
            inspector,
            limits,
            reports: Vec::new(),
            next_report_id: 1,
            extractions: Vec::new(),
            confirm_delete: None,
            launching: None,
            command: CommandPage::default(),
            links: LinkPage::default(),
            setup: None,
            setup_job: None,
            updates: Updates::default(),
            settings,
            unseen_alerts: 0,
            toasts: Vec::new(),
            logo: Some(logo),
        };
        app.restore_sandboxes();
        if app.settings.check_for_updates {
            app.updates.check(ctx);
        }
        if !open.is_empty() {
            app.page = Page::Downloads;
            for path in open {
                app.inspector.inspect(path);
            }
        }
        if let Some(path) = launch {
            app.page = Page::Launch;
            app.inspector.inspect_to_launch(path);
        }
        app
    }

    pub(super) fn toast(&mut self,text:impl Into<String>,colour:Color32) {
        self.toasts.push(Toast { text: text.into(), colour, born: Instant::now() });
    }

    pub(super) fn log(&mut self,id:u64,line:String) {
        // mirror every line into logs/events.log so history outlives the app.
        // best effort - a sandbox with no directory yet has nowhere to write.
        if let Some(sandbox) = self.sandboxes.iter().find(|s| s.id() == id) {
            let _ = sandbox.append_event(&line);
        }
        let entries = self.logs.entry(id).or_default();
        entries.push(line);
        if entries.len() > MAX_LOG_LINES {
            entries.remove(0);
        }
    }

    // one place to turn a backend Result into a log line and, on failure, a toast
    pub(super) fn report(&mut self,id:u64,action:&str,result:Result<(),SandboxError>) {
        match result {
            Ok(()) => self.log(id,format!("{} ok",action)),
            Err(error) => {
                self.log(id,format!("{} failed: {}",action,error));
                self.toast(format!("{} failed: {}",action,error),theme::DANGER);
            }
        }
    }

    // read sandboxes back off disk on launch. a sandbox that was running
    // before is gone, so everything comes back as a built, idle sandbox.
    fn restore_sandboxes(&mut self) {
        let Ok(mut ids) = PetriSandbox::parse_sandboxes() else {
            // no sandboxes directory yet is the normal first-run case
            return;
        };
        ids.sort();

        for id in ids {
            // load_config reads through a sandbox, and the directory is
            // derived from the id, so build a throwaway to read with first
            let probe = PetriSandbox::new_sandbox(id,String::new(),blank_config());
            let Ok(config) = probe.load_config() else { continue };
            let mut sandbox = PetriSandbox::new_sandbox(id,config.name.clone(),config);
            // the directory exists; this rebuilds the container and moves the
            // sandbox from ReadyToCreate to Created
            let rebuilt = sandbox.create_sandbox().map(|_| ());
            self.sandboxes.push(sandbox);
            match rebuilt {
                Ok(()) => self.log(id,"restored from disk".to_string()),
                Err(error) => self.log(id,format!("restored, but the container could not be rebuilt: {}",error)),
            }
        }
        // never hand out an id that already owns a directory
        self.next_id = self.sandboxes.iter().map(|s| s.id()).max().unwrap_or(0) + 1;
    }

    // ------------------------------------------------- background results

    fn drain_probes(&mut self) {
        for message in self.prober.poll() {
            match message {
                Message::Docker(up) => {
                    if up && !self.docker_ok {
                        self.toast("Docker is running - sandboxes are available",theme::OK);
                    }
                    self.docker_ok = up;
                }
                Message::Probe(probe) => self.apply_probe(probe),
            }
        }

        // only containers that exist are worth asking about
        let watched = self
            .sandboxes
            .iter()
            .filter(|s| matches!(s.process,PetriProcess::Container { .. }))
            .map(|s| s.id())
            .collect();
        self.prober.watch(watched);
    }

    fn apply_probe(&mut self,probe:crate::processes::probe::Probe) {
        let id = probe.sandbox_id;
        let Some(index) = self.sandboxes.iter().position(|s| s.id() == id) else { return };
        match &probe.status {
            Some(status) => self.statuses.insert(id,status.clone()),
            None => self.statuses.remove(&id),
        };

        if self.sandboxes[index].state() != PetriState::Running {
            return;
        }
        // a probe taken before the latest start describes the previous run
        if self.started_at.get(&id).is_some_and(|started| probe.taken_at < *started) {
            return;
        }

        let alive = matches!(probe.status.as_deref(),Some("running") | Some("paused") | Some("restarting"));
        if !alive {
            let result = self.sandboxes[index].mark_ran();
            for line in PetriProcess::last_output(id) {
                self.log(id,format!("output: {}",line));
            }
            self.report(id,"program finished",result);
            return;
        }

        let name = PetriProcess::container_name(id);
        let networked = self.sandboxes[index].config.network_enabled;
        if let Some(event) = self.monitor.check_sample(&name,probe.stats,networked) {
            let message = event.message.clone();
            let severity = event.severity;
            let isolating = severity.requires_isolation();
            let result = self.sandboxes[index].handle_risk(event);
            self.log(id,format!("{} {}",severity.label(),message));
            // only a critical finding stops the sandbox, so only then is
            // there an isolation attempt to report
            if isolating {
                let sandbox_name = self.sandboxes[index].name().to_string();
                self.toast(format!("{} isolated: {}",sandbox_name,message),theme::DANGER);
                self.report(id,"isolate on risk",result);
            } else if let Err(error) = result {
                self.log(id,format!("risk handling failed: {}",error));
            }
            self.last_severity.insert(id,severity);
        }
    }

    fn drain_inspections(&mut self,ctx:&egui::Context) {
        for outcome in self.inspector.poll() {
            match outcome {
                Outcome::Done(report) => {
                    let verdict = report.verdict();
                    let watched = report.source == crate::inspect::Source::Watcher;
                    if watched && verdict != Verdict::Clean {
                        self.unseen_alerts += 1;
                        let colour = if verdict == Verdict::Dangerous { theme::DANGER } else { theme::WARN };
                        self.toast(format!("{}: {}",report.file_name,verdict.headline()),colour);
                        if self.settings.alert_on_findings {
                            let urgency = if verdict == Verdict::Dangerous {
                                egui::UserAttentionType::Critical
                            } else {
                                egui::UserAttentionType::Informational
                            };
                            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(urgency));
                        }
                    }
                    let id = self.next_report_id;
                    self.next_report_id += 1;
                    if report.source == crate::inspect::Source::Launch {
                        self.launching = Some(LaunchDialog::new(report.clone(),&self.settings));
                    }
                    // newest first; the most worrying one starts expanded
                    let expanded = verdict != Verdict::Clean;
                    self.reports.insert(0,ReportEntry { id, report, received: Instant::now(), extract: None, expanded });
                    self.reports.truncate(MAX_REPORTS);
                }
                Outcome::Failed { path,error } => {
                    self.toast(format!("Could not inspect {}: {}",path.display(),error),theme::DANGER);
                }
            }
        }

        let mut finished = Vec::new();
        for (index,(report_id,receiver)) in self.extractions.iter().enumerate() {
            if let Ok(result) = receiver.try_recv() {
                finished.push((index,*report_id,result));
            }
        }
        for (index,report_id,result) in finished.into_iter().rev() {
            self.extractions.remove(index);
            let state = match result {
                Ok(outcome) => {
                    self.toast(format!("Extracted {} files",outcome.files),theme::OK);
                    ExtractState::Done { folder: outcome.folder, files: outcome.files, skipped: outcome.skipped.len() }
                }
                Err(error) => {
                    self.toast(format!("Extraction stopped: {}",error),theme::DANGER);
                    ExtractState::Failed(error)
                }
            };
            if let Some(entry) = self.reports.iter_mut().find(|e| e.id == report_id) {
                entry.extract = Some(state);
            }
        }
    }

    // files dropped anywhere on the window go to the inspector
    fn take_dropped_files(&mut self,ctx:&egui::Context) {
        let mut dropped:Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !dropped.is_empty() {
            // one file dropped on the Launch page is to be launched. a pile of
            // files is not something to open all at once, so it gets checked.
            if self.page == Page::Launch && dropped.len() == 1 {
                for path in dropped {
                    self.inspector.inspect_to_launch(path);
                }
                return;
            }
            if self.page == Page::Links && dropped.len() == 1 && crate::links::qr::is_picture(&dropped[0]) {
                self.links.scan(ctx,dropped.remove(0));
                return;
            }
            self.page = Page::Downloads;
            for path in dropped {
                self.inspector.inspect(path);
            }
        }
    }

    // ------------------------------------------------------------- chrome

    fn sidebar(&mut self,ctx:&egui::Context) {
        egui::SidePanel::left("nav")
            .resizable(false)
            .exact_width(212.0)
            .frame(egui::Frame::new().fill(theme::SIDEBAR).inner_margin(egui::Margin::same(14)))
            .show(ctx,|ui| {
                ui.horizontal(|ui| {
                    if let Some(logo) = &self.logo {
                        ui.add(egui::Image::new(egui::load::SizedTexture::from_handle(logo)).fit_to_exact_size(vec2(32.0,32.0)));
                    }
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new("Petri").size(20.0).strong().color(theme::TEXT));
                        ui.label(theme::small_muted("sandbox & downloads"));
                    });
                });
                ui.add_space(18.0);

                let sandbox_count = self.sandboxes.iter().filter(|s| s.state() != PetriState::Destroyed).count();
                let running = self.sandboxes.iter().filter(|s| s.state() == PetriState::Running).count();
                let sandbox_badge = if running > 0 { format!("{} running",running) } else { sandbox_count.to_string() };
                let alerts = self.unseen_alerts;
                self.nav_item(ui,Page::Sandboxes,"🔬  Sandboxes",Some((sandbox_badge,theme::MUTED)));
                let alert_badge = (alerts > 0).then(|| (alerts.to_string(),theme::DANGER));
                self.nav_item(ui,Page::Downloads,"🛡  Downloads",alert_badge);
                self.nav_item(ui,Page::Launch,"▶  Launch",None);
                self.nav_item(ui,Page::Commands,"⌨  Commands",None);
                self.nav_item(ui,Page::Links,"🔗  Links & QR codes",None);
                self.nav_item(ui,Page::About,"ℹ  Setup & about",None);

                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min),|ui| {
                    ui.add_space(2.0);
                    ui.label(theme::small_muted(format!("v{}",env!("CARGO_PKG_VERSION"))));
                    ui.horizontal(|ui| {
                        if self.settings.watch_downloads {
                            theme::dot(ui,theme::OK);
                            ui.label(theme::small_muted("Watching downloads"));
                        } else {
                            theme::dot(ui,theme::MUTED);
                            ui.label(theme::small_muted("Download watcher off"));
                        }
                    });
                    ui.horizontal(|ui| {
                        if self.docker_ok {
                            theme::dot(ui,theme::OK);
                            ui.label(theme::small_muted("Docker connected"));
                        } else {
                            theme::dot(ui,theme::WARN);
                            ui.label(theme::small_muted("Docker not running"));
                        }
                    });
                });
            });
    }

    fn nav_item(&mut self,ui:&mut egui::Ui,page:Page,label:&str,badge:Option<(String,Color32)>) {
        let selected = self.page == page;
        // drawn by hand so the label sits on the left like a real sidebar,
        // with the badge on the right
        let (rect,response) = ui.allocate_exact_size(vec2(ui.available_width(),38.0),egui::Sense::click());
        let fill = if selected {
            theme::ACCENT_DIM.gamma_multiply(0.7)
        } else if response.hovered() {
            theme::CARD_RAISED
        } else {
            Color32::TRANSPARENT
        };
        let painter = ui.painter();
        painter.rect_filled(rect,egui::CornerRadius::same(8),fill);
        if selected {
            let bar = egui::Rect::from_min_size(rect.left_top() + vec2(0.0,9.0),vec2(3.0,20.0));
            painter.rect_filled(bar,egui::CornerRadius::same(2),theme::ACCENT);
        }
        let colour = if selected { Color32::WHITE } else { theme::TEXT };
        painter.text(rect.left_center() + vec2(14.0,0.0),egui::Align2::LEFT_CENTER,label,egui::FontId::proportional(15.0),colour);
        if let Some((badge,badge_colour)) = badge {
            painter.text(rect.right_center() - vec2(12.0,0.0),egui::Align2::RIGHT_CENTER,badge,egui::FontId::proportional(12.5),badge_colour);
        }
        let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
        if response.clicked() {
            self.page = page;
            if page == Page::Downloads {
                self.unseen_alerts = 0;
            }
        }
    }

    fn toasts(&mut self,ctx:&egui::Context) {
        self.toasts.retain(|t| t.born.elapsed() < TOAST_LIFETIME);
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::new("toasts"))
            .anchor(egui::Align2::RIGHT_BOTTOM,vec2(-16.0,-16.0))
            .order(egui::Order::Foreground)
            .show(ctx,|ui| {
                ui.set_max_width(380.0);
                for toast in self.toasts.iter().rev().take(4) {
                    egui::Frame::new()
                        .fill(theme::CARD_RAISED)
                        .stroke(egui::Stroke::new(1.0_f32,toast.colour.gamma_multiply(0.6)))
                        .corner_radius(egui::CornerRadius::same(10))
                        .inner_margin(egui::Margin::symmetric(14,10))
                        .shadow(egui::epaint::Shadow { offset: [0,4], blur: 16, spread: 0, color: Color32::from_black_alpha(120) })
                        .show(ui,|ui| {
                            ui.horizontal(|ui| {
                                theme::dot(ui,toast.colour);
                                ui.add(egui::Label::new(RichText::new(&toast.text).color(theme::TEXT)).wrap());
                            });
                        });
                    ui.add_space(6.0);
                }
            });
        // keep fading toasts on schedule even when nothing else happens
        ctx.request_repaint_after(Duration::from_millis(500));
    }

    fn about_page(&mut self,ui:&mut egui::Ui) {
        theme::page_header(ui,"About Petri","What it does, where it keeps things, and what it does not promise.");
        self.setup_card(ui);
        ui.add_space(10.0);
        self.tor_card(ui);
        ui.add_space(10.0);
        self.updates_card(ui);
        ui.add_space(10.0);

        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Five jobs").strong());
            ui.label("🔬  Sandboxes run a program inside a locked-down Docker container - no network unless granted, read-only system, no root - and freeze it automatically if it does something it should not be able to do.");
            ui.label("🛡  The download inspector checks files before you open them: zip bombs, path-traversal tricks, programs disguised as documents, archives nobody can look inside, and risky PDF or Office content.");
            ui.label("▶  The launcher opens files with macros and scripts switched off, by opening a copy that no longer has them. Programs go to a sandbox instead.");
            ui.label("⌨  The command checker explains what a command would do before you paste it into a terminal.");
            ui.label("🔗  The link checker says where a link or QR code really goes, and can open it in Tor Browser or a throwaway Windows.");
            ui.add_space(4.0);
            ui.label(theme::muted("Known malware is recognised by the antivirus engine on your computer, which Petri runs for you. Petri's own checks look for tricks. Neither can catch everything, so a clean report is not a promise that a file is safe."));
        });
        ui.add_space(10.0);

        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Your data").strong());
            let data = crate::paths::data_dir().clone();
            ui.horizontal(|ui| {
                ui.label(theme::muted("Data folder"));
                if ui.small_button("Open").clicked() {
                    let _ = std::fs::create_dir_all(&data);
                    let _ = crate::platform::reveal(&data);
                }
                ui.add(egui::Label::new(RichText::new(data.display().to_string()).monospace()).truncate())
                    .on_hover_text(data.display().to_string());
            });
            ui.label(theme::small_muted("Sandboxes, their logs and your settings live here. Set PETRI_HOME to move it."));
        });
        ui.add_space(10.0);

        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Credits").strong());
            // LICENSE section 2: compiled builds must credit Petri visibly
            ui.label("Petri (c) 2026 PyMite6941");
            ui.hyperlink_to("github.com/PyMite6941/petri","https://github.com/PyMite6941/petri");
            ui.label(theme::small_muted("Source-available under the Petri Source-Available License v1.0. Free to download and use; not free to redistribute. The GitHub repository is the only official source of Petri builds."));
            ui.label(theme::small_muted("Built with egui/eframe, flate2 and sha2 - see NOTICE for third-party licences."));
        });
    }
}

// an empty config, used only to build the throwaway sandbox load_config reads
// through. immediately replaced by the config read off disk.
fn blank_config() -> SandboxConfig {
    SandboxConfig {
        name: String::new(),
        program: String::new(),
        image: String::new(),
        network_enabled: false,
        permissions: Vec::new(),
    }
}

impl eframe::App for PetriApp {
    fn update(&mut self,ctx:&egui::Context,_frame:&mut eframe::Frame) {
        self.drain_probes();
        self.drain_inspections(ctx);
        self.drain_launch();
        self.take_dropped_files(ctx);
        // the probe thread wakes the UI when it has news, but a slow tick
        // keeps relative times and spinners honest
        ctx.request_repaint_after(Duration::from_secs(1));

        self.sidebar(ctx);

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::symmetric(28,20)))
            .show(ctx,|ui| {
                // measured outside the scroll area: a vertical scroll area
                // grows sideways to fit anything too wide, and remembers it,
                // so a width taken from inside can only ever ratchet up
                let width = ui.available_width().min(1000.0);
                egui::ScrollArea::vertical().auto_shrink([false,false]).show(ui,|ui| {
                    ui.set_max_width(width);
                    match self.page {
                        Page::Sandboxes => self.sandboxes_page(ui),
                        Page::Downloads => self.downloads_page(ui),
                        Page::Launch => self.launch_page(ui),
                        Page::Commands => self.commands_page(ui),
                        Page::Links => self.links_page(ui),
                        Page::About => self.about_page(ui),
                    }
                });
            });

        self.update_panel(ctx);
        self.create_modal(ctx);
        self.launch_modal(ctx);
        self.destroy_modal(ctx);
        self.delete_modal(ctx);
        self.drop_overlay(ctx);
        self.toasts(ctx);
    }
}
