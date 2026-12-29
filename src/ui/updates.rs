// The panel that offers a new version, and its settings on the about page.
// Talking to GitHub takes a while, so it always happens in the background.

use super::app::PetriApp;
use super::theme;
use crate::update::{self,Available,Status};
use eframe::egui::{self,RichText,vec2};
use std::sync::mpsc::{self,Receiver};

#[derive(Default)]
pub(super) struct Updates {
    // the panel is on screen. the X clears it
    open:bool,
    state:State,
    job:Option<Receiver<Answer>>,
}

#[derive(Default)]
enum State {
    #[default]
    NotChecked,
    Checked(Status),
    Installing,
    Installed,
    Failed(String),
}

enum Answer {
    Checked(Status),
    Installed(Result<(),String>),
}

impl Updates {
    fn start(&mut self,ctx:&egui::Context,work:impl FnOnce() -> Answer + Send + 'static) {
        let (sender,receiver) = mpsc::channel();
        let wake = ctx.clone();
        std::thread::spawn(move || {
            let _ = sender.send(work());
            wake.request_repaint();
        });
        self.job = Some(receiver);
    }

    pub fn check(&mut self,ctx:&egui::Context) {
        self.start(ctx,|| Answer::Checked(update::check()));
    }

    fn install(&mut self,ctx:&egui::Context) {
        self.state = State::Installing;
        self.start(ctx,|| Answer::Installed(update::install()));
    }

    fn drain(&mut self) {
        let Some(Ok(answer)) = self.job.as_ref().map(|job| job.try_recv()) else { return };
        self.job = None;
        self.state = match answer {
            Answer::Checked(status) => {
                // only news is worth interrupting for
                self.open = matches!(status,Status::Available(_));
                State::Checked(status)
            }
            // show the result even if the panel was closed while waiting
            Answer::Installed(result) => {
                self.open = true;
                match result {
                    Ok(()) => State::Installed,
                    Err(error) => State::Failed(error),
                }
            }
        };
    }
}

fn plural(available:&Available) -> String {
    if available.commits == 1 { "1 new change".into() } else { format!("{} new changes",available.commits) }
}

fn build_steps(ui:&mut egui::Ui) {
    ui.label("The new source code is here. To start using it, close Petri and run this in its source folder:");
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(RichText::new(update::BUILD_COMMAND).monospace()).selectable(true));
        if ui.small_button("Copy").clicked() {
            ui.ctx().copy_text(update::BUILD_COMMAND.into());
        }
    });
    if let Some(folder) = update::source_folder() {
        ui.label(theme::small_muted(folder.display().to_string()));
    }
}

impl PetriApp {
    pub(super) fn update_panel(&mut self,ctx:&egui::Context) {
        self.updates.drain();
        if !self.updates.open {
            return;
        }
        // `open` is what draws the X
        let mut open = true;
        let (mut install,mut later) = (false,false);
        egui::Window::new("Petri update")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::RIGHT_TOP,vec2(-16.0,16.0))
            .show(ctx,|ui| {
                ui.set_width(340.0);
                match &self.updates.state {
                    State::Checked(Status::Available(available)) => {
                        ui.label(RichText::new(format!("An update is available: {}",plural(available))).strong());
                        for change in &available.changes {
                            ui.add(egui::Label::new(theme::muted(format!("•  {}",change))).truncate()).on_hover_text(change);
                        }
                        if available.commits > available.changes.len() {
                            ui.label(theme::small_muted(format!("and {} more",available.commits - available.changes.len())));
                        }
                        ui.horizontal(|ui| {
                            install = ui.add(egui::Button::new(RichText::new("Install").strong()).fill(theme::ACCENT_DIM)).on_hover_text("Runs git pull in Petri's source folder").clicked();
                            later = ui.button("Not now").clicked();
                        });
                    }
                    State::Installing => {
                        ui.horizontal(|ui| {
                            ui.add(egui::Spinner::new());
                            ui.label("Running git pull...");
                        });
                    }
                    State::Installed => build_steps(ui),
                    State::Failed(error) => {
                        ui.label(RichText::new("The update was not installed").strong().color(theme::DANGER));
                        egui::ScrollArea::vertical().max_height(200.0).show(ui,|ui| {
                            ui.add(egui::Label::new(RichText::new(error).monospace().size(12.0)).selectable(true).wrap());
                        });
                        install = ui.button("Try again").clicked();
                    }
                    State::NotChecked | State::Checked(_) => {}
                }
            });
        if install {
            self.updates.install(ctx);
        }
        self.updates.open = open && !later;
    }

    pub(super) fn updates_card(&mut self,ui:&mut egui::Ui) {
        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Updates").strong());
                if self.updates.job.is_some() {
                    ui.add(egui::Spinner::new());
                } else if !matches!(self.updates.state,State::Installed) && ui.small_button("Check now").clicked() {
                    self.updates.check(ui.ctx());
                }
            });
            let mut show = false;
            match &self.updates.state {
                State::NotChecked => {}
                State::Checked(Status::Current) => { ui.label("Petri is up to date."); }
                State::Checked(Status::Available(available)) => {
                    ui.horizontal(|ui| {
                        ui.label(plural(available));
                        show = ui.small_button("Show").clicked();
                    });
                }
                State::Checked(Status::Unavailable(why)) => {
                    ui.label(theme::muted(why));
                    ui.hyperlink_to("Releases page",update::RELEASES);
                }
                State::Installing => { ui.label("Running git pull..."); }
                State::Installed => build_steps(ui),
                State::Failed(_) => {
                    ui.horizontal(|ui| {
                        ui.label("The update was not installed.");
                        show = ui.small_button("Show").clicked();
                    });
                }
            }
            self.updates.open |= show;
            if ui.checkbox(&mut self.settings.check_for_updates,"Ask GitHub for updates when Petri starts").changed()
                && let Err(error) = self.settings.save()
            {
                self.toast(format!("Could not save settings: {}",error),theme::DANGER);
            }
        });
    }
}
