// The Sandboxes page: one card per sandbox, since sandboxes run independently
// and none should have to be closed for another to be used.

use super::app::{DEFAULT_IMAGE,PetriApp};
use super::theme;
use eframe::egui::{self,Color32,RichText};
use std::time::Instant;
use crate::processes::monitor::Severity;
use crate::processes::processes::PetriProcess;
use crate::sandbox::sandbox::{PetriSandbox,SandboxConfig};
use crate::sandbox::state::{Isolated,PetriPermissions,PetriState};

// every permission the picker offers
const ALL_PERMISSIONS:[PetriPermissions;4] = [
    PetriPermissions::ReadFiles,
    PetriPermissions::WriteFiles,
    PetriPermissions::ExecutePrograms,
    PetriPermissions::NetworkAccess,
];

pub(super) fn permission_label(permission:PetriPermissions) -> &'static str {
    match permission {
        PetriPermissions::ReadFiles => "Read files",
        PetriPermissions::WriteFiles => "Write files",
        PetriPermissions::ExecutePrograms => "Execute programs",
        PetriPermissions::NetworkAccess => "Network access",
    }
}

fn permission_hint(permission:PetriPermissions) -> &'static str {
    match permission {
        PetriPermissions::ReadFiles => "Read what is in the sandbox's own files/ folder",
        PetriPermissions::WriteFiles => "Let the container write outside files/ (otherwise the system is read-only)",
        PetriPermissions::ExecutePrograms => "Run programs inside the container",
        PetriPermissions::NetworkAccess => "Reach the network - only takes effect if Network is also enabled",
    }
}

// what a lifecycle state looks like on a card
fn state_style(state:PetriState) -> (&'static str,Color32) {
    match state {
        PetriState::ReadyToCreate => ("Not built",theme::MUTED),
        PetriState::Created => ("Ready",theme::INFO),
        PetriState::Starting => ("Starting",theme::ACCENT),
        PetriState::Running => ("Running",theme::OK),
        PetriState::Stopping => ("Stopping",theme::WARN),
        PetriState::Stopped => ("Stopped",theme::MUTED),
        PetriState::Ran => ("Finished",theme::INFO),
        PetriState::Destroyed => ("Destroyed",theme::MUTED),
        PetriState::Isolated => ("Isolated",theme::DANGER),
    }
}

fn severity_colour(severity:Severity) -> Color32 {
    match severity {
        Severity::Info => theme::INFO,
        Severity::Warning => theme::WARN,
        Severity::Critical => theme::DANGER,
    }
}

// multi-select dropdown plus removable chips. returns what the user asked to
// add / remove, so the caller owns the mutation.
fn permission_picker(
    ui:&mut egui::Ui,
    salt:impl std::hash::Hash,
    granted:&[PetriPermissions],
) -> (Option<PetriPermissions>,Option<PetriPermissions>) {
    let mut to_add = None;
    let mut to_remove = None;

    let summary = match granted.len() {
        0 => "Choose permissions".to_string(),
        1 => "1 permission".to_string(),
        count => format!("{} permissions",count),
    };

    ui.horizontal_wrapped(|ui| {
        egui::ComboBox::from_id_salt(salt).selected_text(summary).width(170.0).show_ui(ui,|ui| {
            for permission in ALL_PERMISSIONS {
                let mut selected = granted.contains(&permission);
                if ui
                    .checkbox(&mut selected,permission_label(permission))
                    .on_hover_text(permission_hint(permission))
                    .changed()
                {
                    if selected {
                        to_add = Some(permission);
                    } else {
                        to_remove = Some(permission);
                    }
                }
            }
        });

        if granted.is_empty() {
            ui.label(theme::small_muted("none granted - the strictest setting"));
        }
        for permission in granted {
            let permission = *permission;
            egui::Frame::new()
                .fill(theme::ACCENT_DIM.gamma_multiply(0.35))
                .corner_radius(egui::CornerRadius::same(255))
                .inner_margin(egui::Margin::symmetric(10,3))
                .show(ui,|ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.label(RichText::new(permission_label(permission)).size(12.5));
                        let close = egui::Button::new(RichText::new("×").size(11.0)).frame(false);
                        if ui.add(close).on_hover_text("Revoke").clicked() {
                            to_remove = Some(permission);
                        }
                    });
                });
        }
    });

    (to_add,to_remove)
}

impl PetriApp {
    pub(super) fn sandboxes_page(&mut self,ui:&mut egui::Ui) {
        ui.horizontal(|ui| {
            let text_width = (ui.available_width() - 190.0).max(200.0);
            ui.vertical(|ui| {
                ui.set_max_width(text_width);
                theme::page_header(ui,"Sandboxes","Run programs in locked-down containers and watch what they do.");
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui| {
                let button = ui.add_enabled(self.docker_ok,theme::primary("+  New sandbox"));
                let button = button.on_disabled_hover_text("Start Docker to create sandboxes");
                if button.clicked() {
                    self.form.reset();
                    self.form.open = true;
                }
            });
        });

        if !self.docker_ok {
            theme::accented_card(ui,theme::WARN,|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("⚠").size(22.0).color(theme::WARN));
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Docker isn't running").strong());
                        ui.label(theme::muted(
                            "Sandboxes run inside Docker containers. Start Docker Desktop (Windows, macOS) or the docker service (Linux) - Petri notices on its own within a few seconds. The download inspector works without it.",
                        ));
                        ui.horizontal(|ui| {
                            if ui.button("Check again").clicked() {
                                self.prober.recheck_docker();
                            }
                            ui.hyperlink_to("Get Docker","https://docs.docker.com/get-started/get-docker/");
                        });
                    });
                });
            });
            ui.add_space(10.0);
        }

        if self.sandboxes.is_empty() {
            theme::card_frame().show(ui,|ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(24.0);
                    ui.label(RichText::new("🔬").size(44.0));
                    ui.label(RichText::new("No sandboxes yet").size(18.0).strong());
                    ui.label(theme::muted("A sandbox is a sealed container for running one program. Nothing in it can reach your files or the network unless you allow it."));
                    ui.add_space(8.0);
                    if ui.add_enabled(self.docker_ok,theme::primary("Create your first sandbox")).clicked() {
                        self.form.reset();
                        self.form.open = true;
                    }
                    ui.add_space(24.0);
                });
            });
            return;
        }

        let mut drop_index = None;
        for index in 0..self.sandboxes.len() {
            let id = self.sandboxes[index].id();
            let dropped = ui.push_id(id,|ui| self.sandbox_card(ui,index)).inner;
            if dropped {
                drop_index = Some(index);
            }
            ui.add_space(10.0);
        }

        if let Some(index) = drop_index {
            let id = self.sandboxes[index].id();
            self.monitor.forget(&PetriProcess::container_name(id));
            self.sandboxes.remove(index);
            self.logs.remove(&id);
            self.last_severity.remove(&id);
            self.statuses.remove(&id);
        }
    }

    // one sandbox card. returns true if the user asked to drop it from the list.
    fn sandbox_card(&mut self,ui:&mut egui::Ui,index:usize) -> bool {
        let id = self.sandboxes[index].id();
        let mut drop_from_list = false;

        // a read-only look at the disk: is the directory actually built?
        // this only decides whether a button is offered - it enforces nothing.
        let directory = self.sandboxes[index].directory().clone();
        let built = directory.join("files").is_dir() && directory.join("logs").is_dir();
        let state = self.sandboxes[index].state();
        let (state_label,state_colour) = state_style(state);

        theme::accented_card(ui,state_colour,|ui| {
            // ---- title row
            ui.horizontal(|ui| {
                match self.renaming.get(&id).cloned() {
                    Some(mut draft) => {
                        let response = ui.add(egui::TextEdit::singleline(&mut draft).desired_width(220.0));
                        self.renaming.insert(id,draft.clone());
                        let commit = ui.button("Save").clicked()
                            || (response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                        if commit {
                            let trimmed = draft.trim().to_string();
                            if trimmed.is_empty() {
                                self.toast("A sandbox needs a name",theme::WARN);
                            } else {
                                self.sandboxes[index].set_name(trimmed.clone());
                                self.sandboxes[index].config.name = trimmed.clone();
                                // persist it, or the old name comes back on restart
                                if built {
                                    let saved = self.sandboxes[index].save_config();
                                    self.report(id,&format!("rename to {}",trimmed),saved);
                                }
                            }
                            self.renaming.remove(&id);
                        }
                        if ui.button("Cancel").clicked() {
                            self.renaming.remove(&id);
                        }
                    }
                    None => {
                        let name = self.sandboxes[index].name().to_string();
                        ui.label(RichText::new(name).size(17.0).strong().color(theme::TEXT));
                        let pencil = egui::Button::new(theme::small_muted("Rename")).frame(false);
                        if ui.add(pencil).on_hover_text("Rename").clicked() {
                            let current = self.sandboxes[index].name().to_string();
                            self.renaming.insert(id,current);
                        }
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui| {
                    if let Some(severity) = self.last_severity.get(&id).copied() {
                        theme::pill(ui,severity.label(),severity_colour(severity))
                            .on_hover_text("Most recent monitor finding - see the activity log");
                    }
                    if self.sandboxes[index].isolate == Isolated::Isolated && state != PetriState::Isolated {
                        theme::pill(ui,"Frozen",theme::DANGER);
                    }
                    theme::pill(ui,state_label,state_colour);
                });
            });

            // ---- facts
            egui::Grid::new("card_details").num_columns(2).spacing([18.0,6.0]).show(ui,|ui| {
                let config = &self.sandboxes[index].config;
                ui.label(theme::muted("Program"));
                if config.program.is_empty() {
                    ui.label(theme::muted("(image default)"));
                } else {
                    ui.monospace(&config.program);
                }
                ui.end_row();

                ui.label(theme::muted("Image"));
                ui.monospace(&config.image);
                ui.end_row();

                ui.label(theme::muted("Network"));
                let networked = config.network_enabled && config.permissions.contains(&PetriPermissions::NetworkAccess);
                if networked {
                    ui.label(RichText::new("Allowed").color(theme::WARN));
                } else {
                    ui.label(RichText::new("Blocked").color(theme::OK));
                }
                ui.end_row();

                ui.label(theme::muted("Container"));
                let described = self.sandboxes[index].process.describe();
                match self.statuses.get(&id) {
                    Some(status) => ui.label(format!("{} · {}",described,status)),
                    None => ui.label(described),
                };
                ui.end_row();
            });

            // ---- permissions
            ui.add_space(2.0);
            ui.label(theme::small_muted("PERMISSIONS"));
            let granted = self.sandboxes[index].config.permissions.clone();
            let (add,remove) = permission_picker(ui,("card_permissions",id),&granted);
            if let Some(permission) = add {
                let result = self.sandboxes[index].add_permissions(permission);
                self.report(id,&format!("grant {}",permission_label(permission)),result);
                self.toast("Permission changes apply the next time the sandbox is rebuilt (restart Petri)",theme::INFO);
            }
            if let Some(permission) = remove {
                let result = self.sandboxes[index].remove_permissions(permission);
                self.report(id,&format!("revoke {}",permission_label(permission)),result);
                self.toast("Permission changes apply the next time the sandbox is rebuilt (restart Petri)",theme::INFO);
            }

            // ---- actions. ask the state machine what is legal rather than
            // hardcoding it; a button only appears when it can work.
            let can_create = state.can_transition(&PetriState::Created);
            let can_run = state.can_transition(&PetriState::Starting) && built;
            let can_stop = state.can_transition(&PetriState::Stopping);
            let can_isolate = self.sandboxes[index].isolate.can_isolate(&state,&Isolated::Isolating);
            let can_release = self.sandboxes[index].isolate.can_isolate(&state,&Isolated::NotIsolated);

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if can_create && ui.add(theme::primary("🔨  Build")).on_hover_text("Create the folder and the container").clicked() {
                    let result = self.sandboxes[index].create_sandbox().map(|_| ());
                    let created = result.is_ok();
                    self.report(id,"build",result);
                    if created {
                        let saved = self.sandboxes[index].save_config();
                        self.report(id,"save config",saved);
                    }
                }
                if can_run && ui.add(theme::primary("▶  Run")).clicked() {
                    self.started_at.insert(id,Instant::now());
                    let result = self.sandboxes[index].start_sandbox();
                    self.report(id,"run",result);
                }
                if can_stop && ui.button("■  Stop").clicked() {
                    let result = self.sandboxes[index].stop_sandbox();
                    self.report(id,"stop",result);
                }
                if can_isolate
                    && ui.button("⏸  Isolate").on_hover_text("Freeze every process in the container instantly").clicked()
                {
                    let result = self.sandboxes[index].isolate_sandbox();
                    self.report(id,"isolate",result);
                }
                if can_release
                    && ui.add(theme::primary("▶  Release")).on_hover_text("Unfreeze the sandbox and let it carry on").clicked()
                {
                    self.started_at.insert(id,Instant::now());
                    let result = self.sandboxes[index].release_sandbox();
                    self.report(id,"release",result);
                }
                if state == PetriState::Running
                    && ui.button("🔔  Test alarm").on_hover_text("Fire a fake critical finding to prove isolate-on-risk works").clicked()
                {
                    self.monitor.force_trigger = true;
                }
                if built && ui.button("📂  Files").on_hover_text("Open this sandbox's files/ folder").clicked() {
                    if let Err(error) = crate::platform::reveal(&directory.join("files")) {
                        self.toast(format!("Could not open the folder: {}",error),theme::DANGER);
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui| {
                    if state == PetriState::Destroyed {
                        if ui.button("Remove from list").clicked() {
                            drop_from_list = true;
                        }
                    } else if state.can_transition(&PetriState::Destroyed) {
                        if ui.add(theme::danger("🗑  Destroy")).clicked() {
                            self.confirm_destroy = Some(id);
                        }
                    }
                });
            });

            // ---- activity
            let count = self.logs.get(&id).map_or(0,|l| l.len());
            egui::CollapsingHeader::new(theme::small_muted(format!("ACTIVITY ({})",count)))
                .id_salt(("activity",id))
                .default_open(state == PetriState::Isolated)
                .show(ui,|ui| {
                    egui::ScrollArea::vertical().max_height(140.0).stick_to_bottom(true).show(ui,|ui| {
                        match self.logs.get(&id) {
                            Some(entries) if !entries.is_empty() => {
                                for entry in entries {
                                    let colour = if entry.starts_with("CRITICAL") || entry.contains("failed") {
                                        theme::DANGER
                                    } else if entry.starts_with("WARNING") {
                                        theme::WARN
                                    } else {
                                        theme::MUTED
                                    };
                                    ui.label(RichText::new(entry).monospace().size(12.5).color(colour));
                                }
                            }
                            _ => {
                                ui.label(theme::small_muted("no activity yet"));
                            }
                        }
                    });
                    ui.add(egui::Label::new(theme::small_muted(format!("Full history: {}",directory.join("logs").display()))).truncate());
                });
        });

        drop_from_list
    }

    // ------------------------------------------------------------- modals

    pub(super) fn create_modal(&mut self,ctx:&egui::Context) {
        if !self.form.open {
            return;
        }
        let mut create = false;
        let mut cancel = false;
        let response = egui::Modal::new(egui::Id::new("create_sandbox")).show(ctx,|ui| {
            ui.set_width(460.0);
            ui.label(RichText::new("New sandbox").size(20.0).strong());
            ui.label(theme::muted("Everything is locked down by default. Grant only what the program needs."));
            ui.add_space(8.0);

            egui::Grid::new("create_form").num_columns(2).spacing([14.0,10.0]).show(ui,|ui| {
                ui.label("Name");
                ui.add(egui::TextEdit::singleline(&mut self.form.name).hint_text(format!("Sandbox-{}",self.next_id)).desired_width(300.0));
                ui.end_row();

                ui.label("Program");
                ui.add(egui::TextEdit::singleline(&mut self.form.program).hint_text("e.g. sh -c \"ls -la /work\"").font(egui::TextStyle::Monospace).desired_width(300.0));
                ui.end_row();

                ui.label("Image");
                ui.add(egui::TextEdit::singleline(&mut self.form.image).hint_text(DEFAULT_IMAGE).font(egui::TextStyle::Monospace).desired_width(300.0))
                    .on_hover_text("The container image the program runs inside, e.g. alpine, python:3-slim");
                ui.end_row();

                ui.label("Network");
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.form.network,false,"Blocked");
                    ui.selectable_value(&mut self.form.network,true,"Allowed");
                });
                ui.end_row();
            });

            ui.add_space(4.0);
            ui.label(theme::small_muted("PERMISSIONS"));
            let granted = self.form.permissions.clone();
            let (add,remove) = permission_picker(ui,"form_permissions",&granted);
            if let Some(permission) = add {
                if !self.form.permissions.contains(&permission) {
                    self.form.permissions.push(permission);
                }
                // turning on the permission without the switch does nothing,
                // which is confusing - keep the two in step
                if permission == PetriPermissions::NetworkAccess {
                    self.form.network = true;
                }
            }
            if let Some(permission) = remove {
                self.form.permissions.retain(|p| *p != permission);
            }
            if self.form.network && !self.form.permissions.contains(&PetriPermissions::NetworkAccess) {
                ui.label(RichText::new("Network stays blocked until \"Network access\" is granted too.").size(12.0).color(theme::WARN));
            }

            if let Some(seed) = &self.form.seed_file {
                ui.add_space(4.0);
                ui.label(theme::small_muted(format!(
                    "{} will be copied into the sandbox's files/ folder (/work inside the container).",
                    seed.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                )));
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.add(theme::primary("Create sandbox")).clicked() {
                    create = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });

        if create {
            self.create_sandbox_from_form();
        } else if cancel || response.should_close() {
            self.form.open = false;
        }
    }

    fn create_sandbox_from_form(&mut self) {
        let name = if self.form.name.trim().is_empty() {
            format!("Sandbox-{}",self.next_id)
        } else {
            self.form.name.trim().to_string()
        };
        let image = if self.form.image.trim().is_empty() { DEFAULT_IMAGE.to_string() } else { self.form.image.trim().to_string() };
        let config = SandboxConfig {
            name,
            program: self.form.program.trim().to_string(),
            image,
            network_enabled: self.form.network,
            permissions: self.form.permissions.clone(),
        };
        let id = self.next_id;
        self.next_id += 1;
        let mut sandbox = PetriSandbox::new_sandbox(id,config.name.clone(),config);

        // build straight away: one click, not two. creating the container can
        // pull the image, so this may take a moment the first time.
        let built = sandbox.create_sandbox().map(|_| ());
        let saved = if built.is_ok() { sandbox.save_config() } else { Ok(()) };
        let files = sandbox.directory().join("files");
        self.sandboxes.push(sandbox);
        self.log(id,"created".to_string());
        let ok = built.is_ok();
        self.report(id,"build",built);
        self.report(id,"save config",saved);

        if let Some(seed) = self.form.seed_file.take() {
            if files.is_dir() {
                match copy_into(&seed,&files) {
                    Ok(name) => {
                        self.log(id,format!("copied {} into files/",name));
                        if self.form.seed_executable {
                            if let Err(error) = crate::platform::make_executable(&files.join(&name)) {
                                self.toast(format!("Could not mark the program as runnable: {}",error),theme::DANGER);
                            }
                        }
                    }
                    Err(error) => self.toast(format!("Could not copy the file in: {}",error),theme::DANGER),
                }
            }
        }
        if ok {
            self.toast("Sandbox ready",theme::OK);
        }
        self.form.open = false;
        self.page = super::app::Page::Sandboxes;
    }

    pub(super) fn destroy_modal(&mut self,ctx:&egui::Context) {
        let Some(id) = self.confirm_destroy else { return };
        let Some(index) = self.sandboxes.iter().position(|s| s.id() == id) else {
            self.confirm_destroy = None;
            return;
        };
        let name = self.sandboxes[index].name().to_string();
        let mut confirmed = false;
        let mut cancel = false;
        let response = egui::Modal::new(egui::Id::new("confirm_destroy")).show(ctx,|ui| {
            ui.set_width(400.0);
            ui.label(RichText::new(format!("Destroy {}?",name)).size(18.0).strong());
            ui.label("This stops and removes the container and deletes everything in its files/ folder. The activity logs are kept.");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add(theme::danger("Destroy")).clicked() {
                    confirmed = true;
                }
                if ui.button("Keep it").clicked() {
                    cancel = true;
                }
            });
        });
        if confirmed {
            let result = self.sandboxes[index].destroy_sandbox();
            self.report(id,"destroy",result);
            self.confirm_destroy = None;
        } else if cancel || response.should_close() {
            self.confirm_destroy = None;
        }
    }
}

// copy a file into a folder without overwriting anything there; returns the
// name it was given
pub(super) fn copy_into(source:&std::path::Path,folder:&std::path::Path) -> std::io::Result<String> {
    let original = source
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".into());
    let (stem,extension) = match original.rsplit_once('.') {
        Some((stem,extension)) if !stem.is_empty() => (stem.to_string(),format!(".{}",extension)),
        _ => (original.clone(),String::new()),
    };
    for attempt in 1..1000 {
        let name = if attempt == 1 { original.clone() } else { format!("{} ({}){}",stem,attempt,extension) };
        let target = folder.join(&name);
        if target.exists() {
            continue;
        }
        std::fs::copy(source,&target)?;
        return Ok(name);
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists,"no free name"))
}
