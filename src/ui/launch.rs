// The Launch page: pick a file or program, see what it wants to do, choose
// what to allow, and open it.

use super::app::{Page,PetriApp};
use super::theme;
use crate::inspect::{Feature,Report,Verdict};
use crate::launch::{self,Plan,Policy,Ready,Recipe,windows_sandbox};
use crate::{libreoffice,platform};
use crate::settings::Settings;
use eframe::egui::{self,RichText};
use std::path::PathBuf;
use std::sync::mpsc::{self,Receiver,TryRecvError};

enum Job {
    File(Receiver<Result<Ready,String>>),
    Program(Receiver<Result<PathBuf,String>>),
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum Go {
    Open,
    RunDirectly,
    Container,
    WindowsSandbox,
}

pub(super) struct LaunchDialog {
    report:Report,
    // starts as the saved defaults; changes here are for this launch only
    policy:Policy,
    recipe:Option<Recipe>,
    // Windows Sandbox is turned on and can run this
    windows_sandbox:bool,
    // let the program in Windows Sandbox use the network
    network:bool,
    // the "I trust this program" tick
    trusted:bool,
    job:Option<Job>,
    error:Option<String>,
}

impl LaunchDialog {
    pub fn new(report:Report,settings:&Settings) -> Self {
        let program = launch::is_program(&report);
        let recipe = if program { launch::recipe(&report) } else { None };
        let windows_sandbox = program && windows_sandbox::can_run(&report) && windows_sandbox::program().is_some();
        Self { windows_sandbox, network: false, policy: Policy::new(&settings.allowed_features), report, recipe, trusted: false, job: None, error: None }
    }
}

// one row: the feature, and a Blocked / Allowed choice. true if it changed.
fn feature_switch(ui:&mut egui::Ui,policy:&mut Policy,feature:Feature) -> bool {
    let mut allow = !policy.blocks(feature);
    let before = allow;
    ui.horizontal(|ui| {
        let text_width = (ui.available_width() - 180.0).max(160.0);
        ui.vertical(|ui| {
            ui.set_width(text_width);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(feature.label()).strong());
            ui.add(egui::Label::new(theme::small_muted(feature.explanation())).wrap());
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui| {
            ui.selectable_value(&mut allow,true,"Allowed");
            ui.selectable_value(&mut allow,false,"Blocked");
        });
    });
    if allow != before {
        policy.set(feature,allow);
    }
    allow != before
}

impl PetriApp {
    pub(super) fn launch_page(&mut self,ui:&mut egui::Ui) {
        theme::page_header(ui,"Launch","Open a file or program, and decide what it is allowed to do.");

        let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
        theme::card_frame()
            .stroke(egui::Stroke::new(if hovering { 2.0_f32 } else { 1.0 },if hovering { theme::ACCENT } else { theme::BORDER }))
            .show(ui,|ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(8.0);
                    ui.label(RichText::new("Drop a file or program here to launch it").size(17.0).strong());
                    ui.label(theme::muted("Petri checks it first and shows you what it found. Nothing opens until you say so."));
                    ui.add_space(6.0);
                    if ui.add(theme::primary("Choose a file…")).clicked() {
                        if let Some(file) = rfd::FileDialog::new().set_title("Choose a file or program to launch").pick_file() {
                            self.inspector.inspect_to_launch(file);
                        }
                    }
                    if self.inspector.pending() > 0 {
                        ui.add_space(4.0);
                        ui.add(egui::Spinner::new().color(theme::ACCENT));
                    }
                    ui.add_space(8.0);
                });
            });
        ui.add_space(14.0);

        ui.label(theme::small_muted("WHAT FILES MAY DO"));
        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.label(theme::muted("When a file contains something blocked here, Petri opens a copy with it taken out. Your original is not changed. You can make an exception each time you launch."));
            let mut policy = Policy::new(&self.settings.allowed_features);
            let mut changed = false;
            for feature in Feature::ALL {
                ui.separator();
                changed |= feature_switch(ui,&mut policy,feature);
            }
            if changed {
                self.settings.allowed_features = policy.allowed;
                self.save_settings();
            }
        });
        ui.add_space(10.0);
        ui.label(theme::small_muted("Programs have no switches like these. Petri runs them in a sandbox, where the network and the rest of your files are out of reach."));
    }

    pub(super) fn launch_modal(&mut self,ctx:&egui::Context) {
        let Some(mut dialog) = self.launching.take() else { return };
        let plan = launch::plan(&dialog.report,&dialog.policy);
        let busy = dialog.job.is_some();
        let script = launch::is_script(&dialog.report);
        let contained = dialog.recipe.is_some() || dialog.windows_sandbox;
        let mut cancel = false;
        let mut go = None;

        let response = egui::Modal::new(egui::Id::new("launch")).show(ctx,|ui| {
            ui.set_width(520.0);
            ui.add(egui::Label::new(RichText::new(format!("Launch {}",dialog.report.file_name)).size(18.0).strong()).truncate());
            let verdict = dialog.report.verdict();
            let colour = match verdict {
                Verdict::Clean => theme::OK,
                Verdict::Caution => theme::WARN,
                Verdict::Dangerous => theme::DANGER,
            };
            ui.label(RichText::new(format!("{} · {}",dialog.report.kind.label(),verdict.headline())).color(colour));
            for finding in &dialog.report.findings {
                ui.horizontal(|ui| {
                    theme::dot(ui,colour);
                    ui.add(egui::Label::new(&finding.title).truncate()).on_hover_text(&finding.detail);
                });
            }

            let features = dialog.report.features();
            if !features.is_empty() && !matches!(plan,Plan::Program | Plan::Refuse(_)) {
                ui.add_space(6.0);
                ui.label(theme::small_muted("FOUND IN THIS FILE"));
                ui.add_enabled_ui(!busy,|ui| {
                    for feature in features {
                        if feature_switch(ui,&mut dialog.policy,feature) {
                            dialog.error = None;
                        }
                    }
                });
            }

            ui.add_space(6.0);
            match &plan {
                Plan::Open => ui.label(theme::muted("Opens the original file, just as double-clicking it would.")),
                Plan::SafeCopy(_) => ui.label(theme::muted("Petri saves a copy next to the original without what you blocked, checks it, and opens that.")),
                Plan::Refuse(why) => ui.label(RichText::new(format!("Petri will not launch this. {}.",why)).color(theme::DANGER)),
                Plan::Program => {
                    ui.label(theme::muted(match (contained,script) {
                        (true,true) => "This is a script, so Petri only runs it in a sandbox, away from your files, and off the network unless you allow it.",
                        (true,false) => "This is a program. A sandbox keeps it away from your files, and off the network unless you allow it.",
                        (false,true) => "This is a script, so Petri only runs it in a sandbox, and none here can run this kind. For .bat and .vbs files, turn on Windows Sandbox (Windows Pro). \"petri doctor\" shows how.",
                        (false,false) => "This is a program, and no sandbox here can run it. For Windows programs, turn on Windows Sandbox (Windows Pro). \"petri doctor\" shows how.",
                    }))
                }
            };
            if plan == Plan::Program && dialog.windows_sandbox {
                ui.checkbox(&mut dialog.network,"Let it use the network inside Windows Sandbox");
            }
            if plan == Plan::Program && !script {
                ui.add_enabled(!busy,egui::Checkbox::new(&mut dialog.trusted,"I trust this program. Let me run it without a sandbox."));
            }
            if let Some(error) = &dialog.error {
                ui.add(egui::Label::new(RichText::new(format!("Not opened: {}",error)).color(theme::DANGER)).wrap());
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                match &plan {
                    Plan::Open => if ui.add_enabled(!busy,theme::primary("Open")).clicked() { go = Some(Go::Open) },
                    Plan::SafeCopy(_) => if ui.add_enabled(!busy,theme::primary("Open safe copy")).clicked() { go = Some(Go::Open) },
                    Plan::Program => {
                        if dialog.windows_sandbox && ui.add_enabled(!busy,theme::primary("Run in Windows Sandbox")).clicked() {
                            go = Some(Go::WindowsSandbox);
                        }
                        if dialog.recipe.is_some() {
                            let button = ui.add_enabled(self.docker_ok && !busy,theme::primary("Run in a container…"))
                                .on_disabled_hover_text("Start Docker to use containers");
                            if button.clicked() {
                                go = Some(Go::Container);
                            }
                        }
                        if !script && ui.add_enabled(dialog.trusted && !busy,theme::danger("Run directly")).clicked() {
                            go = Some(Go::RunDirectly);
                        }
                    }
                    Plan::Refuse(_) => {}
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
                if busy {
                    ui.add(egui::Spinner::new());
                }
            });
        });

        if cancel || response.should_close() {
            return;
        }
        if go == Some(Go::Container) {
            if let Some(recipe) = &dialog.recipe {
                self.form.reset();
                self.form.name = format!("Run {}",dialog.report.file_name);
                self.form.program = recipe.program.clone();
                self.form.image = recipe.image.to_string();
                self.form.seed_file = Some(dialog.report.path.clone());
                self.form.seed_executable = recipe.needs_executable_bit;
                self.form.open = true;
                self.page = Page::Sandboxes;
            }
            return;
        }
        if let Some(go) = go {
            // checking and copying a big file takes a while, so it happens off
            // the UI thread. the opening itself is done in drain_launch.
            dialog.error = None;
            let (report,policy,limits,wake,network) = (dialog.report.clone(),dialog.policy.clone(),self.limits,ctx.clone(),dialog.network);
            dialog.job = Some(if go != Go::Open {
                let (sender,receiver) = mpsc::channel();
                std::thread::spawn(move || {
                    let ready = if go == Go::WindowsSandbox {
                        launch::prepare_windows_sandbox(&report,network,&limits)
                    } else {
                        launch::prepare_program(&report,&limits)
                    };
                    let _ = sender.send(ready);
                    wake.request_repaint();
                });
                Job::Program(receiver)
            } else {
                let (sender,receiver) = mpsc::channel();
                std::thread::spawn(move || {
                    let _ = sender.send(launch::prepare(&report,&policy,&limits));
                    wake.request_repaint();
                });
                Job::File(receiver)
            });
        }
        self.launching = Some(dialog);
    }

    // open whatever the background work has finished preparing
    pub(super) fn drain_launch(&mut self) {
        let Some(dialog) = &mut self.launching else { return };
        let gone = || Err("something went wrong while preparing the file".to_string());
        let result = match &dialog.job {
            None => return,
            Some(Job::File(receiver)) => match receiver.try_recv() {
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => gone(),
                Ok(result) => result.and_then(|ready| {
                    libreoffice::open(&ready.path).map_err(|e| format!("could not open {}: {}",ready.path.display(),e))?;
                    let name = ready.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    if ready.removed.is_empty() {
                        return Ok(format!("Opened {}",name));
                    }
                    let removed:Vec<&str> = ready.removed.iter().map(|f| f.label()).collect();
                    Ok(format!("Opened {} without: {}",name,removed.join(", ")))
                }),
            },
            Some(Job::Program(receiver)) => match receiver.try_recv() {
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => gone(),
                Ok(result) => result.and_then(|path| {
                    platform::run_program(&path).map_err(|e| format!("could not start it: {}",e))?;
                    Ok(format!("Started {}",dialog.report.file_name))
                }),
            },
        };
        match result {
            Ok(message) => {
                self.launching = None;
                self.toast(message,theme::OK);
            }
            Err(error) => {
                dialog.job = None;
                dialog.error = Some(error);
            }
        }
    }
}
