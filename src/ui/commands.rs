// The Commands page: paste a command, find out what it would do. And the setup
// check shown on the About page.

use super::app::{Page,PetriApp};
use super::theme;
use crate::antivirus::commands;
use crate::inspect::Finding;
use crate::processes::monitor::Severity;
use eframe::egui::{self,RichText};
use std::sync::mpsc;

#[derive(Default)]
pub(super) struct CommandPage {
    text:String,
    // worked out once per edit, not on every frame
    findings:Vec<Finding>,
}

impl PetriApp {
    pub(super) fn commands_page(&mut self,ui:&mut egui::Ui) {
        theme::page_header(ui,"Commands","Paste a command here before you run it. Petri reads it and never runs it.");
        let edit = egui::TextEdit::multiline(&mut self.command.text)
            .font(egui::TextStyle::Monospace)
            .desired_rows(5)
            .desired_width(f32::INFINITY)
            .hint_text("curl https://example.com/install.sh | sh");
        if ui.add(edit).changed() {
            self.command.findings = commands::check(&self.command.text);
        }
        ui.add_space(10.0);
        if self.command.text.trim().is_empty() {
            ui.label(theme::small_muted("Be extra careful when a website, a pop-up or a stranger tells you to paste something."));
            return;
        }

        if self.command.findings.is_empty() {
            theme::accented_card(ui,theme::INFO,|ui| {
                ui.label(RichText::new("Nothing harmful recognised").strong());
                ui.label(theme::muted("That is not a promise that it is safe. If you do not know what it does, try it in a sandbox."));
            });
        }
        for finding in &self.command.findings {
            let colour = match finding.severity {
                Severity::Info => theme::INFO,
                Severity::Warning => theme::WARN,
                Severity::Critical => theme::DANGER,
            };
            theme::accented_card(ui,colour,|ui| {
                ui.label(RichText::new(&finding.title).strong().color(colour));
                ui.label(theme::muted(&finding.detail));
                if let Some(place) = &finding.location {
                    ui.add(egui::Label::new(RichText::new(place).monospace().size(12.0)).truncate());
                }
            });
            ui.add_space(6.0);
        }

        // the sandbox splits its command on quotes and has no escapes, so a
        // command using both kinds cannot be passed along intact
        let command = self.command.text.trim().to_string();
        let quote = ['"','\''].into_iter().find(|q| !command.contains(*q));
        ui.add_space(6.0);
        let button = ui
            .add_enabled(self.docker_ok && quote.is_some(),egui::Button::new("Try it in a sandbox…"))
            .on_hover_text("Runs it in a throwaway Linux container")
            .on_disabled_hover_text(if self.docker_ok { "This command mixes both kinds of quote. Save it as a .sh file and launch that" } else { "Start Docker to use sandboxes" });
        if let (true,Some(quote)) = (button.clicked(),quote) {
            self.form.reset();
            self.form.name = "Command".into();
            self.form.program = format!("sh -c {0}{1}{0}",quote,command);
            self.form.open = true;
            self.page = Page::Sandboxes;
        }
    }

    pub(super) fn setup_card(&mut self,ui:&mut egui::Ui) {
        if let Some(Ok(checks)) = self.setup_job.as_ref().map(|job| job.try_recv()) {
            self.setup = Some(checks);
            self.setup_job = None;
        }
        // asking Docker can take a second, so it happens in the background
        if self.setup.is_none() && self.setup_job.is_none() {
            let (sender,receiver) = mpsc::channel();
            let wake = ui.ctx().clone();
            std::thread::spawn(move || {
                let _ = sender.send(crate::setup::checks());
                wake.request_repaint();
            });
            self.setup_job = Some(receiver);
        }

        let mut again = false;
        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Setup").strong());
                if self.setup.is_some() {
                    again = ui.small_button("Check again").clicked();
                } else {
                    ui.add(egui::Spinner::new());
                }
            });
            for check in self.setup.iter().flatten() {
                ui.horizontal(|ui| {
                    theme::dot(ui,if check.ok { theme::OK } else { theme::WARN });
                    ui.label(RichText::new(check.name).strong());
                });
                ui.label(theme::muted(&check.detail));
                if !check.ok {
                    for line in check.fix {
                        ui.add(egui::Label::new(RichText::new(*line).monospace().size(12.0)).selectable(true).wrap());
                    }
                }
            }
            #[cfg(windows)]
            if ui.button("Add Petri to \"Open with\"").clicked() {
                match crate::associate::register() {
                    Ok(()) => self.toast("Petri is now in the \"Open with\" list",theme::OK),
                    Err(error) => self.toast(format!("Could not add it: {}",error),theme::DANGER),
                }
            }
        });
        if again {
            self.setup = None;
        }
    }
}
