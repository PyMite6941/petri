// Petri's look: a dark lab-bench palette with a teal accent, and the small set
// of widgets every page builds from. One place for colour, so status means the
// same colour everywhere.

use eframe::egui::{
    self,Color32,CornerRadius,FontId,Margin,RichText,Stroke,TextStyle,Vec2,vec2,
};

pub const BG:Color32 = Color32::from_rgb(14,19,22);
pub const SIDEBAR:Color32 = Color32::from_rgb(18,25,29);
pub const CARD:Color32 = Color32::from_rgb(23,32,37);
pub const CARD_RAISED:Color32 = Color32::from_rgb(29,40,46);
pub const BORDER:Color32 = Color32::from_rgb(38,51,58);
pub const TEXT:Color32 = Color32::from_rgb(222,231,233);
pub const MUTED:Color32 = Color32::from_rgb(139,156,163);
pub const ACCENT:Color32 = Color32::from_rgb(47,183,166);
pub const ACCENT_DIM:Color32 = Color32::from_rgb(25,92,85);
pub const OK:Color32 = Color32::from_rgb(76,195,138);
pub const WARN:Color32 = Color32::from_rgb(227,169,59);
pub const DANGER:Color32 = Color32::from_rgb(229,86,79);
pub const INFO:Color32 = Color32::from_rgb(111,168,220);

pub const RADIUS:u8 = 8;

pub fn apply(ctx:&egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = CARD;
    visuals.window_stroke = Stroke::new(1.0_f32,BORDER);
    visuals.extreme_bg_color = Color32::from_rgb(11,15,18);
    visuals.faint_bg_color = CARD_RAISED;
    visuals.code_bg_color = Color32::from_rgb(11,15,18);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = ACCENT_DIM;
    visuals.selection.stroke = Stroke::new(1.0_f32,ACCENT);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.menu_corner_radius = CornerRadius::same(RADIUS);

    let radius = CornerRadius::same(6);
    let widgets = &mut visuals.widgets;
    widgets.noninteractive.bg_fill = CARD;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32,BORDER);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32,TEXT);
    widgets.noninteractive.corner_radius = radius;

    widgets.inactive.bg_fill = CARD_RAISED;
    widgets.inactive.weak_bg_fill = CARD_RAISED;
    widgets.inactive.bg_stroke = Stroke::new(1.0_f32,BORDER);
    widgets.inactive.fg_stroke = Stroke::new(1.0_f32,TEXT);
    widgets.inactive.corner_radius = radius;

    widgets.hovered.bg_fill = Color32::from_rgb(36,50,57);
    widgets.hovered.weak_bg_fill = Color32::from_rgb(36,50,57);
    widgets.hovered.bg_stroke = Stroke::new(1.0_f32,ACCENT_DIM);
    widgets.hovered.fg_stroke = Stroke::new(1.5_f32,Color32::WHITE);
    widgets.hovered.corner_radius = radius;

    widgets.active.bg_fill = ACCENT_DIM;
    widgets.active.weak_bg_fill = ACCENT_DIM;
    widgets.active.bg_stroke = Stroke::new(1.0_f32,ACCENT);
    widgets.active.fg_stroke = Stroke::new(1.5_f32,Color32::WHITE);
    widgets.active.corner_radius = radius;

    widgets.open = widgets.active;

    ctx.set_visuals(visuals);

    ctx.style_mut(|style| {
        style.spacing.item_spacing = vec2(8.0,8.0);
        style.spacing.button_padding = vec2(12.0,6.0);
        style.spacing.interact_size.y = 30.0;
        style.spacing.combo_width = 180.0;
        style.text_styles.insert(TextStyle::Heading,FontId::proportional(24.0));
        style.text_styles.insert(TextStyle::Body,FontId::proportional(14.5));
        style.text_styles.insert(TextStyle::Button,FontId::proportional(14.0));
        style.text_styles.insert(TextStyle::Small,FontId::proportional(12.0));
        style.text_styles.insert(TextStyle::Monospace,FontId::monospace(13.0));
    });
}

// ---------------------------------------------------------------- widgets

pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32,BORDER))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
}

// a card with a coloured stripe down its left edge, for status at a glance
pub fn accented_card<R>(ui:&mut egui::Ui,accent:Color32,content:impl FnOnce(&mut egui::Ui) -> R) -> R {
    let response = card_frame().show(ui,|ui| {
        ui.set_width(ui.available_width());
        content(ui)
    });
    let rect = response.response.rect;
    let stripe = egui::Rect::from_min_size(rect.min + vec2(0.0,12.0),vec2(3.0,rect.height() - 24.0));
    ui.painter().rect_filled(stripe,CornerRadius::same(2),accent);
    response.inner
}

// a small rounded label with a tinted background
pub fn pill(ui:&mut egui::Ui,text:&str,colour:Color32) -> egui::Response {
    let font = FontId::proportional(11.5);
    let galley = ui.painter().layout_no_wrap(text.to_uppercase(),font,colour);
    let padding = vec2(8.0,3.0);
    let size = galley.size() + padding * 2.0;
    let (rect,response) = ui.allocate_exact_size(size,egui::Sense::hover());
    let fill = colour.gamma_multiply(0.16);
    ui.painter().rect(rect,CornerRadius::same(255),fill,Stroke::new(1.0_f32,colour.gamma_multiply(0.5)),egui::StrokeKind::Inside);
    ui.painter().galley(rect.min + padding,galley,colour);
    response
}

// a filled dot, for live status
pub fn dot(ui:&mut egui::Ui,colour:Color32) {
    let (rect,_) = ui.allocate_exact_size(Vec2::splat(10.0),egui::Sense::hover());
    ui.painter().circle_filled(rect.center(),4.0,colour);
}

pub fn primary(text:impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).color(Color32::WHITE).strong())
        .fill(ACCENT_DIM)
        .stroke(Stroke::new(1.0_f32,ACCENT))
}

pub fn danger(text:impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).color(DANGER))
        .stroke(Stroke::new(1.0_f32,DANGER.gamma_multiply(0.5)))
}

pub fn muted(text:impl Into<String>) -> RichText {
    RichText::new(text.into()).color(MUTED)
}

pub fn small_muted(text:impl Into<String>) -> RichText {
    RichText::new(text.into()).color(MUTED).size(12.0)
}

pub fn page_header(ui:&mut egui::Ui,title:&str,subtitle:&str) {
    ui.add_space(4.0);
    ui.label(RichText::new(title).heading().strong().color(TEXT));
    ui.label(muted(subtitle));
    ui.add_space(10.0);
}
