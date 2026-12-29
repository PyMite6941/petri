// The Downloads page: drop a file (or let the watcher find it), read a
// plain-language verdict, and act on it - extract safely, move it into a
// sandbox, or delete it.

use super::app::{ExtractState,Page,PetriApp};
use super::sandboxes::copy_into;
use super::theme;
use eframe::egui::{self,Color32,RichText};
use crate::inspect::{Report,Verdict,human_bytes};
use crate::processes::monitor::Severity;
use crate::sandbox::state::PetriState;

fn verdict_style(verdict:Verdict) -> (&'static str,Color32,&'static str) {
    match verdict {
        Verdict::Clean => ("Clean",theme::OK,"✔"),
        Verdict::Caution => ("Caution",theme::WARN,"⚠"),
        Verdict::Dangerous => ("Dangerous",theme::DANGER,"⛔"),
    }
}

fn severity_colour(severity:Severity) -> Color32 {
    match severity {
        Severity::Info => theme::INFO,
        Severity::Warning => theme::WARN,
        Severity::Critical => theme::DANGER,
    }
}

fn ago(seconds:u64) -> String {
    match seconds {
        0..=9 => "just now".into(),
        10..=59 => format!("{}s ago",seconds),
        60..=3599 => format!("{}m ago",seconds / 60),
        _ => format!("{}h ago",seconds / 3600),
    }
}

impl PetriApp {
    pub(super) fn downloads_page(&mut self,ui:&mut egui::Ui) {
        theme::page_header(ui,"Downloads","Check a file before you open it - zip bombs, disguised programs, and other tricks.");

        // ---- drop zone
        let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
        let stroke = if hovering { theme::ACCENT } else { theme::BORDER };
        egui::Frame::new()
            .fill(if hovering { theme::ACCENT_DIM.gamma_multiply(0.25) } else { theme::CARD })
            .stroke(egui::Stroke::new(if hovering { 2.0_f32 } else { 1.0 },stroke))
            .corner_radius(egui::CornerRadius::same(14))
            .inner_margin(egui::Margin::same(22))
            .show(ui,|ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("🛡").size(36.0).color(theme::ACCENT));
                    ui.label(RichText::new("Drop files here to inspect them").size(17.0).strong());
                    ui.label(theme::muted("Nothing is opened or run - Petri only reads the bytes."));
                    ui.add_space(6.0);
                    if ui.add(theme::primary("Choose files…")).clicked() {
                        let mut dialog = rfd::FileDialog::new().set_title("Choose files to inspect");
                        if let Some(folder) = self.settings.effective_watch_folder() {
                            dialog = dialog.set_directory(folder);
                        }
                        if let Some(files) = dialog.pick_files() {
                            for file in files {
                                self.inspector.inspect(file);
                            }
                        }
                    }
                });
            });
        ui.add_space(10.0);

        // ---- watcher
        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let mut watching = self.settings.watch_downloads;
                let label = if watching { "✔ Watching" } else { "Watch" };
                if ui.toggle_value(&mut watching,label).changed() {
                    self.settings.watch_downloads = watching;
                    self.apply_watch_settings();
                }
                let folder = self.settings.effective_watch_folder();
                // leave room for the controls on the right, or the truncated
                // path claims the whole row and pushes them off the card
                let text_width = (ui.available_width() - 270.0).max(120.0);
                ui.vertical(|ui| {
                    ui.set_max_width(text_width);
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new("Automatically inspect new downloads").strong());
                    match &folder {
                        Some(folder) => ui.add(egui::Label::new(theme::small_muted(folder.display().to_string())).truncate()),
                        None => ui.label(RichText::new("No Downloads folder found - choose one").size(12.0).color(theme::WARN)),
                    };
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui| {
                    if ui.button("Change folder…").clicked() {
                        if let Some(chosen) = rfd::FileDialog::new().set_title("Folder to watch").pick_folder() {
                            self.settings.watch_folder = Some(chosen);
                            self.settings.watch_downloads = true;
                            self.apply_watch_settings();
                        }
                    }
                    let mut alert = self.settings.alert_on_findings;
                    if ui.checkbox(&mut alert,"Flash taskbar").on_hover_text("Get Petri's attention when a new download looks risky").changed() {
                        self.settings.alert_on_findings = alert;
                        self.save_settings();
                    }
                });
            });
        });
        ui.add_space(14.0);

        // ---- results
        let pending = self.inspector.pending();
        if pending > 0 {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().color(theme::ACCENT));
                ui.label(format!("Inspecting {} file{}…",pending,if pending == 1 { "" } else { "s" }));
            });
            ui.add_space(6.0);
        }

        if self.reports.is_empty() {
            if pending == 0 {
                ui.label(theme::muted("No files inspected yet. Results show up here, newest first."));
            }
            return;
        }

        ui.horizontal(|ui| {
            ui.label(theme::small_muted(format!("RESULTS ({})",self.reports.len())));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui| {
                if ui.small_button("Clear all").clicked() {
                    self.reports.clear();
                }
            });
        });

        let mut dismiss = None;
        for index in 0..self.reports.len() {
            let id = self.reports[index].id;
            ui.push_id(id,|ui| {
                if self.report_card(ui,index) {
                    dismiss = Some(index);
                }
            });
            ui.add_space(10.0);
        }
        if let Some(index) = dismiss {
            self.reports.remove(index);
        }
    }

    fn apply_watch_settings(&mut self) {
        let folder = if self.settings.watch_downloads { self.settings.effective_watch_folder() } else { None };
        self.inspector.set_watch_folder(folder);
        self.save_settings();
    }

    pub(super) fn save_settings(&mut self) {
        if let Err(error) = self.settings.save() {
            self.toast(format!("Could not save settings: {}",error),theme::DANGER);
        }
    }

    // returns true when the card asked to be dismissed
    fn report_card(&mut self,ui:&mut egui::Ui,index:usize) -> bool {
        let mut dismiss = false;
        let report:Report = self.reports[index].report.clone();
        let entry_id = self.reports[index].id;
        let verdict = report.verdict();
        let (label,colour,symbol) = verdict_style(verdict);
        let age = ago(self.reports[index].received.elapsed().as_secs());

        theme::accented_card(ui,colour,|ui| {
            // ---- header
            ui.horizontal(|ui| {
                ui.label(RichText::new(symbol).size(22.0).color(colour));
                let text_width = (ui.available_width() - 130.0).max(120.0);
                ui.vertical(|ui| {
                    ui.set_max_width(text_width);
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.add(egui::Label::new(RichText::new(&report.file_name).size(16.0).strong().color(theme::TEXT)).truncate());
                    let source = if report.source == crate::inspect::Source::Watcher { "found by the watcher" } else { "inspected" };
                    ui.label(theme::small_muted(format!("{} · {} · {} {}",report.kind.label(),human_bytes(report.size),source,age)));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min),|ui| {
                    let close = egui::Button::new(RichText::new("×").color(theme::MUTED)).frame(false);
                    if ui.add(close).on_hover_text("Dismiss").clicked() {
                        dismiss = true;
                    }
                    theme::pill(ui,label,colour);
                });
            });

            ui.label(RichText::new(verdict.headline()).strong().color(colour));
            ui.label(theme::muted(verdict.explanation()));

            // ---- findings
            if !report.findings.is_empty() {
                ui.add_space(4.0);
                for finding in &report.findings {
                    egui::Frame::new()
                        .fill(theme::CARD_RAISED)
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::symmetric(12,8))
                        .show(ui,|ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                theme::dot(ui,severity_colour(finding.severity));
                                ui.label(RichText::new(&finding.title).strong());
                                if let Some(location) = &finding.location {
                                    ui.add(egui::Label::new(RichText::new(location).monospace().size(12.0).color(theme::MUTED)).truncate());
                                }
                            });
                            ui.label(RichText::new(&finding.detail).size(13.0).color(theme::MUTED));
                        });
                }
            }

            // ---- details
            let expanded = self.reports[index].expanded;
            let toggle = egui::CollapsingHeader::new(theme::small_muted("DETAILS"))
                .id_salt(("details",entry_id))
                .open(Some(expanded))
                .show(ui,|ui| {
                    // outside the grid: a grid column grows to fit its widest
                    // cell, so a long path there would widen the whole page
                    ui.horizontal(|ui| {
                        ui.label(theme::muted("Location"));
                        let path = report.path.display().to_string();
                        ui.add(egui::Label::new(RichText::new(&path).monospace().size(12.5)).truncate()).on_hover_text(path);
                    });
                    ui.horizontal(|ui| {
                        ui.label(theme::muted("Antivirus"));
                        ui.label(report.scanned_by.unwrap_or("no engine checked it - see Setup & about"));
                    });
                    egui::Grid::new("facts").num_columns(2).spacing([18.0,6.0]).show(ui,|ui| {

                        ui.label(theme::muted("SHA-256"));
                        ui.horizontal(|ui| {
                            ui.monospace(format!("{}…{}",&report.sha256[..16],&report.sha256[report.sha256.len() - 8..]));
                            if ui.small_button("Copy").on_hover_text("Paste it into VirusTotal or similar to see if the file is known").clicked() {
                                ui.ctx().copy_text(report.sha256.clone());
                            }
                        });
                        ui.end_row();

                        if let Some(archive) = &report.archive {
                            ui.label(theme::muted("Contents"));
                            let more = if archive.budget_exhausted { "more than " } else { "" };
                            ui.label(format!(
                                "{} entr{}, expands to {}{}",
                                archive.entries,
                                if archive.entries == 1 { "y" } else { "ies" },
                                more,
                                human_bytes(archive.expanded_bytes),
                            ));
                            ui.end_row();
                            if archive.nested_archives > 0 || archive.executables > 0 {
                                ui.label(theme::muted("Inside"));
                                ui.label(format!("{} nested archive(s), {} program(s)",archive.nested_archives,archive.executables));
                                ui.end_row();
                            }
                            if !archive.sample_names.is_empty() {
                                ui.label(theme::muted("First entries"));
                                ui.vertical(|ui| {
                                    for name in &archive.sample_names {
                                        ui.label(RichText::new(name).monospace().size(12.0));
                                    }
                                });
                                ui.end_row();
                            }
                        }
                    });
                });
            if toggle.header_response.clicked() {
                self.reports[index].expanded = !expanded;
            }

            // ---- extraction status
            match &self.reports[index].extract {
                Some(ExtractState::Running) => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new());
                        ui.label("Extracting safely…");
                    });
                }
                Some(ExtractState::Done { folder,files,skipped }) => {
                    let folder = folder.clone();
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("✔ Extracted {} files",files)).color(theme::OK));
                        if *skipped > 0 {
                            ui.label(theme::small_muted(format!("({} skipped: links, unsafe names or encrypted)",skipped)));
                        }
                        if ui.small_button("Open folder").clicked() {
                            let _ = crate::platform::reveal(&folder);
                        }
                    });
                }
                Some(ExtractState::Failed(error)) => {
                    ui.label(RichText::new(format!("Extraction stopped: {}",error)).color(theme::DANGER));
                }
                None => {}
            }

            // ---- actions
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                let exists = report.path.exists();
                if report.kind.is_extractable() {
                    let busy = matches!(self.reports[index].extract,Some(ExtractState::Running));
                    let button = ui.add_enabled(report.can_extract() && !busy && exists,theme::primary("📦  Extract safely…"));
                    let button = if report.can_extract() {
                        button.on_hover_text("Unpack with size limits, no links, no path tricks, into a new folder")
                    } else {
                        button.on_disabled_hover_text("Petri will not extract a file it judged dangerous")
                    };
                    if button.clicked() {
                        self.start_extract(index);
                    }
                }

                if ui.add_enabled(exists,egui::Button::new("▶  Launch…")).on_hover_text("Open it, with macros and scripts switched off").clicked() {
                    self.launching = Some(super::launch::LaunchDialog::new(report.clone(),&self.settings));
                }

                let ready_sandboxes:Vec<(u64,String)> = self
                    .sandboxes
                    .iter()
                    .filter(|s| s.directory().join("files").is_dir() && s.state() != PetriState::Destroyed)
                    .map(|s| (s.id(),s.name().to_string()))
                    .collect();
                ui.add_enabled_ui(exists,|ui| {
                    ui.menu_button("🔬  Open in a sandbox",|ui| {
                        ui.label(theme::small_muted("Copies the file into the sandbox's files/ folder"));
                        if ui.add_enabled(self.docker_ok,egui::Button::new("+ New sandbox with this file")).clicked() {
                            self.form.reset();
                            self.form.name = format!("Check {}",report.file_name);
                            self.form.seed_file = Some(report.path.clone());
                            self.form.open = true;
                            ui.close();
                        }
                        if !ready_sandboxes.is_empty() {
                            ui.separator();
                        }
                        for (sandbox_id,name) in &ready_sandboxes {
                            if ui.button(name).clicked() {
                                self.copy_to_sandbox(*sandbox_id,&report);
                                ui.close();
                            }
                        }
                    });
                });

                if ui.button("📂  Show").on_hover_text("Show the file in its folder").clicked() {
                    if let Err(error) = crate::platform::reveal(&report.path) {
                        self.toast(format!("Could not open the folder: {}",error),theme::DANGER);
                    }
                }
                if ui.button("📋  Copy report").clicked() {
                    ui.ctx().copy_text(report.to_text());
                    self.toast("Report copied",theme::INFO);
                }
                if ui.button("⟳  Re-check").clicked() {
                    self.inspector.inspect(report.path.clone());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui| {
                    if exists && ui.add(theme::danger("🗑  Delete file")).clicked() {
                        self.confirm_delete = Some(entry_id);
                    }
                    if !exists {
                        ui.label(theme::small_muted("file no longer exists"));
                    }
                });
            });
        });

        dismiss
    }

    fn start_extract(&mut self,index:usize) {
        let report = self.reports[index].report.clone();
        let default_parent = report.path.parent().map(|p| p.to_path_buf());
        let mut dialog = rfd::FileDialog::new().set_title("Extract into which folder? (a new subfolder is created)");
        if let Some(parent) = &default_parent {
            dialog = dialog.set_directory(parent);
        }
        let Some(parent) = dialog.pick_folder() else { return };

        let limits = self.limits;
        let (sender,receiver) = std::sync::mpsc::channel();
        let id = self.reports[index].id;
        self.reports[index].extract = Some(ExtractState::Running);
        std::thread::spawn(move || {
            let _ = sender.send(crate::inspect::extract::extract(&report,&parent,&limits));
        });
        self.extractions.push((id,receiver));
    }

    fn copy_to_sandbox(&mut self,sandbox_id:u64,report:&Report) {
        let Some(sandbox) = self.sandboxes.iter().find(|s| s.id() == sandbox_id) else { return };
        let files = sandbox.directory().join("files");
        let sandbox_name = sandbox.name().to_string();
        match copy_into(&report.path,&files) {
            Ok(name) => {
                self.log(sandbox_id,format!("copied {} into files/ (/work in the container)",name));
                self.toast(format!("Copied into {} - it is at /work/{} inside the container",sandbox_name,name),theme::OK);
                self.page = Page::Sandboxes;
            }
            Err(error) => self.toast(format!("Could not copy: {}",error),theme::DANGER),
        }
    }

    pub(super) fn delete_modal(&mut self,ctx:&egui::Context) {
        let Some(id) = self.confirm_delete else { return };
        let Some(index) = self.reports.iter().position(|e| e.id == id) else {
            self.confirm_delete = None;
            return;
        };
        let path = self.reports[index].report.path.clone();
        let name = self.reports[index].report.file_name.clone();
        let mut confirmed = false;
        let mut cancel = false;
        let response = egui::Modal::new(egui::Id::new("confirm_delete")).show(ctx,|ui| {
            ui.set_width(420.0);
            ui.label(RichText::new("Delete this file?").size(18.0).strong());
            ui.label(RichText::new(&name).monospace());
            ui.label(theme::muted("It is deleted permanently, not moved to the recycle bin."));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add(theme::danger("Delete")).clicked() {
                    confirmed = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if confirmed {
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    self.toast(format!("Deleted {}",name),theme::OK);
                    self.reports.remove(index);
                }
                Err(error) => self.toast(format!("Could not delete: {}",error),theme::DANGER),
            }
            self.confirm_delete = None;
        } else if cancel || response.should_close() {
            self.confirm_delete = None;
        }
    }

    // a full-window hint while files are dragged over Petri
    pub(super) fn drop_overlay(&mut self,ctx:&egui::Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if !hovering || self.page == Page::Downloads {
            return;
        }
        let screen = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground,egui::Id::new("drop_overlay")));
        painter.rect_filled(screen,0,Color32::from_black_alpha(170));
        painter.text(
            screen.center(),
            egui::Align2::CENTER_CENTER,
            "Drop to inspect",
            egui::FontId::proportional(28.0),
            Color32::WHITE,
        );
    }
}
