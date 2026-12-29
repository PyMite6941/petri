// The Links page: paste a link or scan a QR code, read where it really goes,
// then choose how to open it. Nothing is opened or contacted until you click.

use super::app::PetriApp;
use super::theme;
use crate::inspect::Finding;
use crate::launch::windows_sandbox;
use crate::links::{self,Checked,open::{self,Route,TorOpened,Trail},qr::{self,Code}};
use crate::processes::monitor::Severity;
use eframe::egui::{self,RichText};
use std::path::PathBuf;
use std::sync::mpsc::{self,Receiver,TryRecvError};
use url::Url;

#[derive(Default)]
pub(super) struct LinkPage {
    text:String,
    checked:Checked,
    // what the last picture held, when it was more than one code
    codes:Vec<Code>,
    trail:Option<Result<Trail,String>>,
    job:Option<Receiver<Answer>>,
}

enum Answer {
    Codes(Result<Vec<Code>,String>),
    Trail(Url,Result<Trail,String>),
}

impl LinkPage {
    fn start(&mut self,ctx:&egui::Context,work:impl FnOnce() -> Answer + Send + 'static) {
        let (sender,receiver) = mpsc::channel();
        let wake = ctx.clone();
        std::thread::spawn(move || {
            let _ = sender.send(work());
            wake.request_repaint();
        });
        self.job = Some(receiver);
    }

    fn show(&mut self,code:Code) {
        self.text = code.text;
        self.checked = code.checked;
        self.trail = None;
    }

    pub fn scan(&mut self,ctx:&egui::Context,picture:PathBuf) {
        self.start(ctx,move || Answer::Codes(qr::read_file(&picture)));
    }
}

fn finding_card(ui:&mut egui::Ui,finding:&Finding) {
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

impl PetriApp {
    fn drain_links(&mut self) {
        let Some(job) = &self.links.job else { return };
        let answer = match job.try_recv() {
            Ok(answer) => answer,
            Err(TryRecvError::Empty) => return,
            // the thread stopped without answering: a picture built to crash
            Err(TryRecvError::Disconnected) => Answer::Codes(Err("this picture could not be read".into())),
        };
        self.links.job = None;
        match answer {
            Answer::Codes(Ok(mut codes)) => {
                self.links.show(codes[0].clone());
                if codes.len() == 1 {
                    codes.clear();
                }
                self.links.codes = codes;
            }
            Answer::Codes(Err(error)) => self.toast(format!("Not scanned: {}",error),theme::WARN),
            // the link may have been changed while waiting
            Answer::Trail(url,trail) => {
                if self.links.checked.url.as_ref() == Some(&url) {
                    self.links.trail = Some(trail);
                }
            }
        }
    }

    pub(super) fn links_page(&mut self,ui:&mut egui::Ui) {
        self.drain_links();
        theme::page_header(ui,"Links & QR codes","See where a link really goes before you open it. Nothing is opened until you choose how.");
        let edit = egui::TextEdit::singleline(&mut self.links.text)
            .font(egui::TextStyle::Monospace)
            .desired_width(f32::INFINITY)
            .hint_text("https://example.com");
        if ui.add(edit).changed() {
            self.links.checked = links::qr::explain(&self.links.text);
            self.links.trail = None;
            self.links.codes.clear();
        }

        let busy = self.links.job.is_some();
        ui.horizontal(|ui| {
            if ui.add_enabled(!busy,egui::Button::new("Scan a QR code from a picture…")).clicked()
                && let Some(picture) = rfd::FileDialog::new().add_filter("Pictures",&["png","jpg","jpeg","gif","webp","bmp"]).pick_file()
            {
                self.links.scan(ui.ctx(),picture);
            }
            if ui.add_enabled(!busy,egui::Button::new("Scan the picture I copied")).on_hover_text("For a code on your screen: take a screenshot (Win+Shift+S on Windows), then click here").clicked() {
                self.links.start(ui.ctx(),|| Answer::Codes(qr::read_clipboard()));
            }
            if busy {
                ui.add(egui::Spinner::new());
            }
        });
        ui.add_space(10.0);

        if self.links.codes.len() > 1 {
            ui.label("The picture holds several codes. Choose one:");
            let mut chosen = None;
            for code in &self.links.codes {
                if ui.add(egui::Button::selectable(code.text == self.links.text,&code.text).truncate()).clicked() {
                    chosen = Some(code.clone());
                }
            }
            if let Some(code) = chosen {
                self.links.show(code);
            }
            ui.add_space(10.0);
        }

        if self.links.text.trim().is_empty() {
            ui.label(theme::small_muted("You can also drop a picture of a QR code here. Be careful with codes on stickers, parking meters and unexpected letters: anybody can stick their own on top."));
            return;
        }

        if let Some(site) = &self.links.checked.site {
            theme::card_frame().show(ui,|ui| {
                ui.set_width(ui.available_width());
                ui.label(theme::small_muted("This link belongs to"));
                ui.label(RichText::new(site).size(20.0).strong());
                ui.label(theme::muted("Is that who you expected? The rest of the link can say anything."));
            });
            ui.add_space(6.0);
        }
        if self.links.checked.findings.is_empty() {
            theme::accented_card(ui,theme::INFO,|ui| {
                ui.label(RichText::new("No tricks recognised").strong());
                ui.label(theme::muted("That is not a promise that the site is honest."));
            });
            ui.add_space(6.0);
        }
        for finding in &self.links.checked.findings {
            finding_card(ui,finding);
        }

        if let Some(url) = self.links.checked.url.clone() {
            let dangerous = self.links.checked.is_dangerous();
            self.trail_card(ui,&url);
            // open what was checked last: the end of the trail, if known
            let ended = match &self.links.trail {
                Some(Ok(trail)) => trail.end.url.clone().map(|end| (end,trail.end.is_dangerous() || trail.stopped.is_some())),
                _ => None,
            };
            let (target,risky) = ended.unwrap_or((url,false));
            self.open_card(ui,&target,dangerous || risky);
        }
    }

    fn trail_card(&mut self,ui:&mut egui::Ui,url:&Url) {
        let mut route = None;
        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Show where it ends").strong());
            ui.label(theme::muted("Petri asks each site where it sends visitors, without loading any page. The site can tell that somebody asked."));
            ui.horizontal(|ui| {
                ui.add_enabled_ui(self.links.job.is_none(),|ui| {
                    if ui.button("Through Tor").on_hover_text("The site does not see who asked. Tor Browser must be open").clicked() {
                        route = Some(Route::Tor);
                    }
                    if ui.button("Directly").on_hover_text("Faster, but the site sees your internet address").clicked() {
                        route = Some(Route::Direct);
                    }
                });
            });
            match &self.links.trail {
                None => {}
                Some(Err(error)) => { ui.label(RichText::new(error).color(theme::WARN)); }
                Some(Ok(trail)) => {
                    for (index,step) in trail.steps.iter().enumerate() {
                        ui.add(egui::Label::new(RichText::new(format!("{}. {}",index + 1,step)).monospace().size(12.0)).truncate()).on_hover_text(step.as_str());
                    }
                    if let Some(why) = &trail.stopped {
                        ui.label(RichText::new(why).color(theme::DANGER));
                    } else if let Some(site) = &trail.end.site {
                        ui.label(RichText::new(if trail.steps.len() == 1 { format!("It stays on {}",site) } else { format!("It ends at {}",site) }).strong());
                        ui.label(theme::small_muted("A page can still send you on by itself once it is open."));
                    }
                    if trail.steps.len() > 1 {
                        ui.add_space(6.0);
                        for finding in &trail.end.findings {
                            finding_card(ui,finding);
                        }
                    }
                }
            }
        });
        ui.add_space(6.0);
        if let Some(route) = route {
            self.links.trail = None;
            let url = url.clone();
            self.links.start(ui.ctx(),move || {
                let trail = open::follow(&url,route);
                Answer::Trail(url,trail)
            });
        }
    }

    fn open_card(&mut self,ui:&mut egui::Ui,url:&Url,dangerous:bool) {
        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Open it").strong());
            ui.add(egui::Label::new(RichText::new(url.as_str()).monospace().size(12.0)).truncate()).on_hover_text(url.as_str());
            ui.horizontal_wrapped(|ui| {
                let private = links::is_private(url);
                let tor = ui
                    .add_enabled(!private,egui::Button::new("In Tor Browser").fill(theme::ACCENT_DIM))
                    .on_hover_text("Goes through three computers around the world, so the site does not learn who you are")
                    .on_disabled_hover_text("Tor cannot reach your own network");
                if tor.clicked() {
                    self.open_in_tor(ui.ctx(),url);
                }
                if cfg!(windows) {
                    let ready = windows_sandbox::program().is_some();
                    let sandbox = ui
                        .add_enabled(ready && !private,egui::Button::new("In Windows Sandbox"))
                        .on_hover_text("A throwaway Windows that cannot see your files. The site still sees your internet address")
                        .on_disabled_hover_text(if private { "It points inside your own network" } else { "Turn on Windows Sandbox first: see Setup & about" });
                    if sandbox.clicked() && let Err(error) = open::in_windows_sandbox(url) {
                        self.toast(error,theme::DANGER);
                    }
                }
                let normal = ui
                    .add_enabled(!dangerous,egui::Button::new("In my normal browser"))
                    .on_hover_text("With your logins and history, and no extra protection")
                    .on_disabled_hover_text("Petri found something dangerous, so it will not open this in the browser that holds your logins");
                if normal.clicked() && let Err(error) = open::in_default_browser(url) {
                    self.toast(format!("Could not open the browser: {}",error),theme::DANGER);
                }
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(url.to_string());
                }
            });
            ui.label(theme::small_muted("Tor hides who you are. It cannot make a bad site honest, so never type a password on a site you were not expecting."));
        });
    }

    fn open_in_tor(&mut self,ctx:&egui::Context,url:&Url) {
        if open::tor_browser(self.settings.tor_browser.as_deref()).is_none() && open::tor_port().is_none() {
            self.toast("Tor Browser was not found. Get it, free, from torproject.org, or show Petri where it is under Setup & about",theme::WARN);
            return;
        }
        match open::in_tor_browser(url,self.settings.tor_browser.as_deref()) {
            Ok(TorOpened::Opened) => self.toast("Starting Tor Browser. This takes a moment",theme::OK),
            Ok(TorOpened::PasteIt) => {
                ctx.copy_text(url.to_string());
                self.toast("Tor Browser is already open. The link is copied: paste it there",theme::OK);
            }
            Err(error) => self.toast(error,theme::DANGER),
        }
    }

    pub(super) fn tor_card(&mut self,ui:&mut egui::Ui) {
        theme::card_frame().show(ui,|ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Tor Browser").strong());
            match open::tor_browser(self.settings.tor_browser.as_deref()) {
                Some(path) => ui.label(theme::muted(path.display().to_string())),
                None => ui.label(theme::muted("Not found. If you have it, show Petri the program that starts it.")),
            };
            let mut changed = false;
            ui.horizontal(|ui| {
                if ui.small_button("Choose…").on_hover_text("Windows: firefox.exe in the Tor Browser\\Browser folder. Linux: Browser/start-tor-browser").clicked()
                    && let Some(path) = rfd::FileDialog::new().pick_file()
                {
                    self.settings.tor_browser = Some(path);
                    changed = true;
                }
                if self.settings.tor_browser.is_some() && ui.small_button("Find it for me").clicked() {
                    self.settings.tor_browser = None;
                    changed = true;
                }
                ui.hyperlink_to("Get Tor Browser","https://www.torproject.org/download/");
            });
            if changed && let Err(error) = self.settings.save() {
                self.toast(format!("Could not save settings: {}",error),theme::DANGER);
            }
        });
    }
}
