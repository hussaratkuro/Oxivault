//! Drawing, laid out like Oxitrunk: a crust title strip and toolbar, the
//! sidebar with collapsible CAPS sections, the item list in the middle, the
//! item on the right and a status bar.

use crate::app::{App, Center, Edit, Filter, ImportState, Modal, Notice, Screen, Session, SettingsState};
use crate::passgen;
use crate::theme::{contrasting, Palette};
use crate::vault::{format_time, Field, Item, Kind};
use eframe::egui::{
    self, text::LayoutJob, vec2, Align, Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Id, Key, Layout, Margin, Modifiers,
    Painter, Pos2, Rect, RichText, Sense, Shape, Stroke, TextFormat, Ui, UiBuilder,
};
use std::sync::Arc;

/// Noto Sans for the UI, JetBrains Mono for secrets and codes, a medium
/// weight for headings, Nerd Font icons; egui's own fonts as fallback.
pub fn install_fonts(ctx: &egui::Context) {
    let home = crate::vault::home();
    let mut f = FontDefinitions::default();
    let noto = |n: &str| std::path::PathBuf::from(format!("/usr/share/fonts/noto/{n}"));
    let jb = |n: &str| home.join(".local/share/fonts/JetBrainsMono").join(n);
    let mut load = |name: &str, paths: &[std::path::PathBuf]| -> Option<String> {
        let bytes = paths.iter().find_map(|p| std::fs::read(p).ok())?;
        f.font_data.insert(name.into(), Arc::new(FontData::from_owned(bytes)));
        Some(name.to_string())
    };
    let sans = load("sans", &[noto("NotoSans-Regular.ttf")]);
    let sans_medium = load("sans-medium", &[noto("NotoSans-Medium.ttf"), noto("NotoSans-Bold.ttf")]);
    let icons = load("icons", &[jb("JetBrainsMonoNerdFontPropo-Regular.ttf")]);
    let mono_font = load("mono", &[jb("JetBrainsMonoNerdFontMono-Regular.ttf")]);
    let defaults = f.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let chain = |first: Option<String>| first.into_iter().chain(icons.clone()).chain(defaults.iter().cloned()).collect::<Vec<_>>();
    f.families.insert(FontFamily::Proportional, chain(sans.clone()));
    f.families.insert(FontFamily::Name("medium".into()), chain(sans_medium.or(sans)));
    let mono_defaults = f.families.get(&FontFamily::Monospace).cloned().unwrap_or_default();
    f.families.insert(FontFamily::Monospace, mono_font.into_iter().chain(icons.clone()).chain(mono_defaults).collect());
    // The desktop's own fonts go first; these stay as the fallback.
    crate::sysfont::install(ctx, f);
}

fn prop(size: f32) -> FontId {
    FontId::proportional(size)
}
fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}
fn medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("medium".into()))
}

fn primary(text: &str, pal: &Palette) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(pal.on_accent)).fill(pal.mauve)
}

fn danger(text: &str, pal: &Palette) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(pal.red)).fill(pal.red.gamma_multiply(0.08)).stroke(Stroke::new(1.0, pal.red.gamma_multiply(0.6)))
}

fn icon_button(ui: &mut Ui, icon: &str, tip: &str, pal: &Palette) -> bool {
    ui.add(egui::Button::new(RichText::new(icon).size(14.0).color(pal.subtext1)).frame(false)).on_hover_text(tip).clicked()
}

/// A full-width clickable row painted by hand.
fn row(ui: &mut Ui, h: f32, selected: bool, pal: &Palette) -> (Rect, egui::Response, Painter) {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
    let p = ui.painter_at(rect);
    if selected {
        p.rect_filled(rect, CornerRadius::same(3), pal.mauve.gamma_multiply(0.22));
    } else if resp.hovered() {
        p.rect_filled(rect, CornerRadius::same(3), pal.surface0.gamma_multiply(0.8));
    }
    (rect, resp, p)
}

fn initials(name: &str) -> String {
    let parts: Vec<&str> = name.split(|c: char| !c.is_alphanumeric()).filter(|s| !s.is_empty()).collect();
    let s: String = match parts.as_slice() {
        [] => "?".into(),
        [one] => one.chars().take(2).collect(),
        [a, b, ..] => a.chars().take(1).chain(b.chars().take(1)).collect(),
    };
    s.to_uppercase()
}

fn color_of(name: &str, pal: &Palette) -> Color32 {
    let h = name.bytes().fold(5381u32, |h, b| h.wrapping_mul(33) ^ b as u32);
    pal.lane(h as usize)
}

/// A coloured disc with the item's initials (logins) or its type icon.
fn avatar(p: &Painter, c: Pos2, r: f32, item: &Item, pal: &Palette) {
    let color = color_of(&item.name, pal);
    p.circle_filled(c, r + 1.5, color);
    p.circle_filled(c, r - 0.5, color.lerp_to_gamma(pal.base, 0.25));
    let (text, font) = if item.kind == Kind::Login { (initials(&item.name), medium(r * 0.85)) } else { (item.kind.icon().to_string(), prop(r * 0.9)) };
    p.text(c, Align2::CENTER_CENTER, text, font, contrasting(color));
}

/// The two-step code's remaining time as a shrinking ring.
fn ring(p: &Painter, c: Pos2, r: f32, left: u64, period: u64, pal: &Palette) {
    let frac = left as f32 / period as f32;
    let color = if left <= 5 { pal.red } else if left <= 10 { pal.yellow } else { pal.green };
    p.circle_stroke(c, r, Stroke::new(2.0, pal.surface1));
    let n = 40;
    let pts: Vec<Pos2> = (0..=n)
        .map(|k| {
            let a = -std::f32::consts::FRAC_PI_2 + std::f32::consts::TAU * frac * k as f32 / n as f32;
            c + vec2(a.cos(), a.sin()) * r
        })
        .collect();
    p.add(Shape::line(pts, Stroke::new(2.0, color)));
}

/// Five segments from red to green.
fn strength_bar(ui: &mut Ui, score: u8, text: &str, pal: &Palette) {
    let colors = [pal.red, pal.red, pal.peach, pal.yellow, pal.green];
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(150.0, 6.0), Sense::hover());
        let w = (rect.width() - 8.0) / 5.0;
        for k in 0..5 {
            let r = Rect::from_min_size(rect.min + vec2(k as f32 * (w + 2.0), 0.0), vec2(w, rect.height()));
            ui.painter().rect_filled(r, CornerRadius::same(3), if k <= score as usize { colors[score as usize] } else { pal.surface1 });
        }
        ui.label(RichText::new(text).size(11.5).color(colors[score as usize]));
    });
}

/// Digits blue, symbols peach, letters plain (Bitwarden-style readable secrets).
fn colored_secret(s: &str, size: f32, pal: &Palette) -> LayoutJob {
    let mut job = LayoutJob::default();
    for ch in s.chars() {
        let color = if ch.is_ascii_digit() { pal.blue } else if ch.is_alphabetic() { pal.text } else { pal.peach };
        job.append(&ch.to_string(), 0.0, TextFormat { font_id: mono(size), color, ..Default::default() });
    }
    job
}

/// Collapsible sidebar section: chevron, icon, CAPS title, count.
fn side_section(ui: &mut Ui, key: &str, icon: &str, title: &str, count: &str, pal: &Palette) -> bool {
    let id = ui.scope_id().with(("section", key));
    let mut open = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(true);
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::click());
    let p = ui.painter_at(rect);
    if resp.hovered() {
        p.rect_filled(rect, CornerRadius::ZERO, pal.surface0.gamma_multiply(0.6));
    }
    let y = rect.center().y;
    p.text(Pos2::new(rect.left() + 6.0, y), Align2::LEFT_CENTER, if open { "\u{f078}" } else { "\u{f054}" }, prop(10.0), pal.overlay1);
    p.text(Pos2::new(rect.left() + 22.0, y), Align2::LEFT_CENTER, icon, prop(12.0), pal.subtext0);
    p.text(Pos2::new(rect.left() + 40.0, y), Align2::LEFT_CENTER, title, medium(12.0), pal.subtext1);
    p.text(Pos2::new(rect.right() - 8.0, y), Align2::RIGHT_CENTER, count, medium(12.0), pal.subtext1);
    p.line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, pal.surface0));
    if resp.clicked() {
        open = !open;
        ui.data_mut(|d| d.insert_temp(id, open));
    }
    open
}

#[allow(clippy::too_many_arguments)]
fn side_row(ui: &mut Ui, pal: &Palette, icon: &str, icon_color: Color32, name: &str, selected: bool, right: &str, right_color: Color32) -> egui::Response {
    let (rect, resp, p) = row(ui, 26.0, selected, pal);
    let y = rect.center().y;
    p.text(Pos2::new(rect.left() + 26.0, y), Align2::LEFT_CENTER, icon, prop(12.0), icon_color);
    let side = p.text(Pos2::new(rect.right() - 8.0, y), Align2::RIGHT_CENTER, right, prop(11.5), right_color);
    let clip = ui.painter_at(Rect::from_min_max(rect.min, Pos2::new(side.left() - 6.0, rect.bottom())));
    clip.text(Pos2::new(rect.left() + 44.0, y), Align2::LEFT_CENTER, name, if selected { medium(13.0) } else { prop(13.0) }, if selected { pal.text } else { pal.subtext1 });
    resp
}

/// Toolbar button: label above, icon below, optional badge.
fn tool(ui: &mut Ui, icon: &str, label: &str, badge: Option<usize>, pal: &Palette, tip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(58.0, 46.0), Sense::click());
    let p = ui.painter();
    if resp.hovered() {
        p.rect_filled(rect, CornerRadius::same(4), pal.surface0.gamma_multiply(0.7));
    }
    p.text(rect.center_top() + vec2(0.0, 11.0), Align2::CENTER_CENTER, label, prop(11.5), pal.subtext1);
    p.text(rect.center_top() + vec2(0.0, 31.0), Align2::CENTER_CENTER, icon, prop(17.0), pal.text);
    if let Some(n) = badge.filter(|n| *n > 0) {
        let b = Rect::from_center_size(rect.center_top() + vec2(15.0, 26.0), vec2(if n > 9 { 22.0 } else { 16.0 }, 14.0));
        p.rect_filled(b, CornerRadius::same(7), pal.peach);
        p.text(b.center(), Align2::CENTER_CENTER, n.to_string(), medium(10.0), contrasting(pal.peach));
    }
    resp.on_hover_text(tip)
}

/// "caption" above "value ▾", opening a menu.
fn picker(ui: &mut Ui, caption: &str, value: &str, pal: &Palette, add: impl FnOnce(&mut Ui)) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.label(RichText::new(caption).size(11.0).color(pal.overlay1));
        let r = ui.add(egui::Button::new(RichText::new(format!("{value}  \u{f078}")).font(medium(14.5)).color(pal.text)).frame(false));
        egui::Popup::menu(&r).show(add);
    });
}

fn open_link(uri: &str) {
    let u = if uri.contains("://") { uri.to_string() } else { format!("https://{uri}") };
    if u.starts_with("http://") || u.starts_with("https://") {
        std::process::Command::new("xdg-open").arg(&u).spawn().ok();
    }
}

// ── entry ───────────────────────────────────────────────────────────────────

pub fn draw(app: &mut App, ui: &mut Ui) {
    let pal = app.pal;
    let ctx = ui.ctx().clone();
    let theme = if pal == Palette::mocha() { "Catppuccin" } else { "Wallbash" };
    egui::Panel::bottom("status")
        .exact_size(24.0)
        .frame(egui::Frame::NONE.fill(pal.crust).inner_margin(Margin::symmetric(10, 0)))
        .show_separator_line(false)
        .show(ui, |ui| status_bar(&app.screen, ui, &pal, theme));
    if matches!(app.screen, Screen::Locked(_)) {
        let (password, finger) = lock_screen(app, ui, &pal);
        if finger {
            app.unlock_finger(&ctx);
        } else if password {
            app.unlock();
        }
    } else if main_screen(app, ui, &pal) {
        app.lock();
    }
    toast(&mut app.notice, &ctx, &pal);
}

fn status_bar(screen: &Screen, ui: &mut Ui, pal: &Palette, theme: &str) {
    ui.horizontal_centered(|ui| {
        let path = crate::vault::vault_path();
        match screen {
            Screen::Open(s) => {
                let live = s.vault.data.items.iter().filter(|i| i.deleted.is_none()).count();
                let where_ = s.vault.path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "demo vault (not saved)".into());
                ui.label(RichText::new(format!("\u{f09c}  Unlocked  ·  {live} items  ·  {where_}")).size(11.5).color(pal.subtext0));
            }
            Screen::Locked(_) => {
                ui.label(RichText::new(format!("\u{f023}  Locked  ·  {}", path.display())).size(11.5).color(pal.subtext0));
            }
        }
        ui.label(RichText::new("Argon2id · XChaCha20-Poly1305").size(11.0).color(pal.overlay1)).on_hover_text("Your master password goes through Argon2id (64 MiB); everything is encrypted with XChaCha20-Poly1305");
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(concat!("v", env!("CARGO_PKG_VERSION"))).size(11.0).color(pal.overlay1));
            let z = (ui.ctx().zoom_factor() * 100.0).round();
            if ui.add(egui::Button::new(RichText::new(format!("\u{f002} {z}%")).size(11.5).color(pal.subtext0)).frame(false)).on_hover_text("Zoom: Ctrl + / Ctrl - ; click to reset").clicked() {
                ui.ctx().set_zoom_factor(1.0);
            }
            ui.label(RichText::new(format!("\u{f1fc} {theme}")).size(11.0).color(pal.overlay1)).on_hover_text("Colours follow your HyDE wallbash theme live");
        });
    });
}

// ── lock screen ─────────────────────────────────────────────────────────────

/// Returns (unlock or create was asked for, fingerprint was asked for).
fn lock_screen(app: &mut App, ui: &mut Ui, pal: &Palette) -> (bool, bool) {
    let Screen::Locked(l) = &mut app.screen else { return (false, false) };
    let (mut submit, mut finger) = (false, false);
    egui::CentralPanel::default().frame(egui::Frame::NONE.fill(pal.base)).show(ui, |ui| {
        if ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::Q)) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
        ui.add_space((ui.available_height() * 0.5 - if l.create { 300.0 } else { 210.0 }).max(20.0));
        // A fixed-width card in the middle; its form reads left to right.
        let card_rect = Rect::from_min_size(Pos2::new(ui.max_rect().center().x - 218.0, ui.cursor().top()), vec2(436.0, 900.0));
        ui.scope_builder(UiBuilder::new().max_rect(card_rect).layout(Layout::top_down(Align::Min)), |ui| {
            egui::Frame::NONE
                .fill(pal.mantle)
                .stroke(Stroke::new(1.0, pal.surface0))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(28))
                .show(ui, |ui| {
                    ui.set_width(380.0);
                    ui.vertical_centered(|ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(68.0, 68.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 34.0, pal.mauve.gamma_multiply(0.18));
                        ui.painter().circle_stroke(r.center(), 34.0, Stroke::new(1.5, pal.mauve));
                        ui.painter().text(r.center(), Align2::CENTER_CENTER, if l.create { "\u{f132}" } else { "\u{f023}" }, prop(30.0), pal.mauve);
                        ui.add_space(8.0);
                        ui.label(RichText::new("Oxivault").font(medium(26.0)));
                        ui.label(RichText::new(if l.create { "Create your vault" } else { "Your vault is locked" }).size(15.0).color(pal.subtext1));
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(if l.create {
                                "Choose a master password. It encrypts everything in the vault and can't be recovered if you forget it."
                            } else if l.scan.is_some() {
                                "Touch the fingerprint reader, or type your master password."
                            } else if l.fingerprint {
                                "Use your fingerprint or type your master password."
                            } else {
                                "Type your master password to unlock."
                            })
                            .size(12.5)
                            .color(pal.subtext0),
                        );
                    });
                    ui.add_space(16.0);
                    ui.label(RichText::new("Master password").size(12.0).color(pal.subtext0));
                    // Enter anywhere on this screen unlocks. (A text field gives up its
                    // focus on Enter, so "lost focus + Enter" never lines up here.)
                    let enter = !l.busy && ui.input(|i| i.key_pressed(Key::Enter));
                    let r = ui.add_enabled(!l.busy, egui::TextEdit::singleline(&mut l.password).password(true).hint_text("Master password").font(prop(15.0)).margin(Margin::symmetric(8, 7)).desired_width(f32::INFINITY));
                    if !l.busy && !ui.ctx().memory(|m| m.focused().is_some()) {
                        r.request_focus();
                    }
                    if l.create {
                        let (score, bits) = passgen::strength(&l.password);
                        if !l.password.is_empty() {
                            ui.add_space(2.0);
                            strength_bar(ui, score, &format!("{}  ·  ≈{bits:.0} bits", passgen::label(score)), pal);
                        }
                        ui.add_space(8.0);
                        ui.label(RichText::new("Type it again").size(12.0).color(pal.subtext0));
                        let c = ui.add_enabled(!l.busy, egui::TextEdit::singleline(&mut l.confirm).password(true).hint_text("Confirm master password").font(prop(15.0)).margin(Margin::symmetric(8, 7)).desired_width(f32::INFINITY));
                        if enter && l.confirm.is_empty() {
                            c.request_focus(); // Enter in the first field moves on to the second
                        } else if enter {
                            submit = true;
                        }
                        ui.add_space(8.0);
                        ui.label(RichText::new("Hint (optional — stored unencrypted, so don't give the password away)").size(12.0).color(pal.subtext0));
                        ui.add_enabled(!l.busy, egui::TextEdit::singleline(&mut l.hint).hint_text("Something only you understand").desired_width(f32::INFINITY));
                    } else if enter {
                        // Enter without a password asks for the finger.
                        finger = l.fingerprint && l.password.is_empty();
                        submit = !finger;
                    }
                    if let Some(e) = &l.error {
                        ui.add_space(6.0);
                        ui.colored_label(pal.red, format!("\u{f071}  {e}"));
                    }
                    ui.add_space(14.0);
                    if l.busy {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(if l.create { "Creating your vault…" } else { "Unlocking…" });
                        });
                    } else if ui.add(primary(if l.create { "\u{f132}  Create vault" } else { "\u{f09c}  Unlock" }, pal).min_size(vec2(ui.available_width(), 38.0))).clicked() {
                        submit = true;
                    }
                    if l.fingerprint && !l.busy {
                        ui.add_space(6.0);
                        if l.scan.is_some() {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label("Waiting for your finger…");
                            });
                        } else if ui.add(egui::Button::new("\u{f0a6}  Use fingerprint").min_size(vec2(ui.available_width(), 34.0))).clicked() {
                            finger = true;
                        }
                    }
                    if !l.create {
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if l.show_hint {
                                let hint = crate::vault::read_hint(&crate::vault::vault_path());
                                ui.label(RichText::new(if hint.is_empty() { "No hint was set.".into() } else { format!("Hint: {hint}") }).size(12.5).color(pal.subtext0));
                            } else if ui.add(egui::Button::new(RichText::new("Show my hint").size(12.5).color(pal.blue)).frame(false)).clicked() {
                                l.show_hint = true;
                            }
                        });
                    }
                });
        });
    });
    (submit, finger)
}

// ── main screen ─────────────────────────────────────────────────────────────

/// Returns true when the vault should lock.
fn main_screen(app: &mut App, ui: &mut Ui, pal: &Palette) -> bool {
    let Screen::Open(s) = &mut app.screen else { return false };
    let notice = &mut app.notice;
    let ctx = ui.ctx().clone();
    let mut lock = keyboard(s, notice, &ctx);
    let idle = app.last_input.elapsed().as_secs();

    egui::Panel::top("title")
        .exact_size(34.0)
        .frame(egui::Frame::NONE.fill(pal.crust).inner_margin(Margin::symmetric(6, 0)))
        .show_separator_line(false)
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(190.0, 34.0), Sense::hover());
                let p = ui.painter_at(rect);
                p.rect_filled(rect, CornerRadius::ZERO, pal.base);
                p.text(Pos2::new(rect.left() + 12.0, rect.center().y), Align2::LEFT_CENTER, "\u{f132}", prop(13.0), pal.mauve);
                p.text(Pos2::new(rect.left() + 30.0, rect.center().y), Align2::LEFT_CENTER, "My vault", medium(13.5), pal.text);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(egui::Button::new(RichText::new("\u{f013}").size(15.0)).frame(false)).on_hover_text("Settings").clicked() {
                        s.modal = Some(Modal::Settings(SettingsState::new(&s.vault.hint)));
                    }
                    let mins = s.vault.data.settings.auto_lock_min;
                    let t = if mins == 0 {
                        "Auto-lock off".to_string()
                    } else {
                        let left = (mins as u64 * 60).saturating_sub(idle);
                        format!("\u{f017} locks in {}:{:02}", left / 60, left % 60)
                    };
                    ui.label(RichText::new(t).size(11.5).color(pal.overlay1)).on_hover_text("Locks by itself when you leave it alone (Settings)");
                });
            });
        });

    egui::Panel::top("toolbar")
        .exact_size(58.0)
        .frame(egui::Frame::NONE.fill(pal.crust).inner_margin(Margin::symmetric(14, 4)))
        .show_separator_line(false)
        .show(ui, |ui| {
            if toolbar(s, ui, pal) {
                lock = true;
            }
        });

    let line = Stroke::new(1.0, pal.crust);
    let w = ui.available_width();
    egui::Panel::left("side")
        .resizable(true)
        .default_size(220.0)
        .size_range(150.0..=(w * 0.25).max(170.0))
        .frame(egui::Frame::NONE.fill(pal.base).stroke(line))
        .show(ui, |ui| sidebar(s, ui, pal, notice));
    // The generator gets the whole middle; items show on the right otherwise.
    if s.center == Center::List || s.edit.is_some() {
        egui::Panel::right("details")
        .resizable(true)
        .default_size(420.0)
        .size_range(300.0..=(w * 0.45).max(320.0))
        .frame(egui::Frame::NONE.fill(pal.base).stroke(line).inner_margin(Margin::symmetric(14, 10)))
        .show(ui, |ui| {
            if s.edit.is_some() {
                editor(s, ui, pal, notice);
            } else {
                details(s, ui, pal, notice);
            }
        });
    }
    egui::CentralPanel::default().frame(egui::Frame::NONE.fill(pal.base)).show(ui, |ui| match s.center {
        Center::List => item_list(s, ui, pal, notice),
        Center::Generator => generator(s, ui, pal, notice),
    });
    modals(s, &ctx, pal, notice);
    // Codes and the auto-lock clock tick every second.
    ctx.request_repaint_after(std::time::Duration::from_secs(1));
    lock
}

fn keyboard(s: &mut Session, notice: &mut Notice, ctx: &egui::Context) -> bool {
    if s.modal.is_some() {
        return false;
    }
    let typing = ctx.memory(|m| m.focused().is_some());
    let mut lock = false;
    ctx.input_mut(|i| {
        if i.consume_key(Modifiers::CTRL, Key::Q) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if i.consume_key(Modifiers::CTRL, Key::L) {
            lock = true;
        }
        if i.consume_key(Modifiers::CTRL, Key::F) {
            s.focus_search = true;
        }
        if i.consume_key(Modifiers::CTRL, Key::N) {
            s.start_new(Kind::Login);
        }
        if i.consume_key(Modifiers::CTRL, Key::G) {
            s.center = if s.center == Center::Generator { Center::List } else { Center::Generator };
        }
        if i.consume_key(Modifiers::CTRL, Key::I) {
            s.modal = Some(Modal::Import(ImportState::new()));
        }
        if i.consume_key(Modifiers::NONE, Key::Escape) {
            if s.edit.is_some() {
                s.edit = None;
            } else if s.center == Center::Generator {
                s.center = Center::List;
            } else {
                s.search.clear();
            }
        }
    });
    if s.edit.is_some() && ctx.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::S)) {
        s.commit_edit(notice);
    }
    if typing || s.edit.is_some() || s.center != Center::List {
        return lock;
    }
    let list: Vec<String> = s.visible().iter().map(|i| i.id.clone()).collect();
    let cur = s.sel.as_ref().and_then(|id| list.iter().position(|x| x == id));
    let (down, up) = ctx.input_mut(|i| (i.consume_key(Modifiers::NONE, Key::ArrowDown), i.consume_key(Modifiers::NONE, Key::ArrowUp)));
    if down || up {
        let next = match cur {
            None => 0,
            Some(c) if up => c.saturating_sub(1),
            Some(c) => (c + 1).min(list.len().saturating_sub(1)),
        };
        if let Some(id) = list.get(next) {
            s.sel = Some(id.clone());
            s.reveal.clear();
        }
    }
    // Copy shortcuts on the selected item (Ctrl+C password, Ctrl+B username, Ctrl+T code).
    let secs = s.vault.data.settings.clipboard_secs;
    let copy_pw = ctx.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)));
    let (copy_user, copy_code) = ctx.input_mut(|i| (i.consume_key(Modifiers::CTRL, Key::B), i.consume_key(Modifiers::CTRL, Key::T)));
    if let Some(item) = s.sel.as_ref().and_then(|id| s.vault.data.item(id)) {
        if copy_pw {
            notice.copy(ctx, &item.password, "the password", secs);
        } else if copy_user {
            notice.copy(ctx, &item.username, "the username", 0);
        } else if copy_code {
            if let Some(t) = item.totp() {
                notice.copy(ctx, &t.now().0, "the code", secs);
            }
        }
    }
    lock
}

fn health_count(s: &Session) -> (usize, usize) {
    (s.count(&Filter::Weak), s.count(&Filter::Reused))
}

/// Returns true when Lock was pressed.
fn toolbar(s: &mut Session, ui: &mut Ui, pal: &Palette) -> bool {
    let full = ui.max_rect();
    let mut lock = false;
    let folders = s.vault.data.folder_names();
    ui.scope_builder(UiBuilder::new().max_rect(full).layout(Layout::left_to_right(Align::Center)), |ui| {
        picker(ui, "vault", "My vault", pal, |ui| {
            if ui.button("\u{f013}  Settings…").clicked() {
                s.modal = Some(Modal::Settings(SettingsState::new(&s.vault.hint)));
            }
            if ui.button("\u{f019}  Import…").clicked() {
                s.modal = Some(Modal::Import(ImportState::new()));
            }
            if ui.button("\u{f093}  Export…").clicked() {
                s.modal = Some(Modal::Export);
            }
            ui.separator();
            if ui.button("\u{f023}  Lock (Ctrl+L)").clicked() {
                lock = true;
            }
        });
        ui.label(RichText::new("›").size(18.0).color(pal.overlay1));
        picker(ui, "showing", &s.filter.title(), pal, |ui| {
            ui.set_min_width(200.0);
            let mut all = vec![Filter::All, Filter::Favorites, Filter::TwoFactor];
            all.extend(Kind::ALL.map(Filter::Kind));
            all.extend(folders.iter().cloned().map(Filter::Folder));
            all.extend([Filter::NoFolder, Filter::Weak, Filter::Reused, Filter::Trash]);
            for f in all {
                if ui.selectable_label(s.filter == f, f.title()).clicked() {
                    s.filter = f;
                    s.center = Center::List;
                }
            }
        });
    });
    let center = Rect::from_center_size(full.center(), vec2(5.0 * 62.0 + 16.0, full.height()));
    ui.scope_builder(UiBuilder::new().max_rect(center).layout(Layout::left_to_right(Align::Center)), |ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let r = tool(ui, "\u{f067}", "New", None, pal, "Add an item (Ctrl+N for a login)");
        egui::Popup::menu(&r).show(|ui| {
            for k in Kind::ALL {
                if ui.button(format!("{}  {}", k.icon(), k.label())).clicked() {
                    s.start_new(k);
                }
            }
        });
        if tool(ui, "\u{f084}", "Generate", None, pal, "Password generator (Ctrl+G)").clicked() {
            s.center = if s.center == Center::Generator { Center::List } else { Center::Generator };
        }
        if tool(ui, "\u{f019}", "Import", None, pal, "Import from your browsers or an exported file (Ctrl+I)").clicked() {
            s.modal = Some(Modal::Import(ImportState::new()));
        }
        let (weak, reused) = health_count(s);
        if tool(ui, "\u{f132}", "Health", Some(weak + reused), pal, &format!("{weak} weak, {reused} reused passwords")).clicked() {
            s.filter = if weak > 0 || reused == 0 { Filter::Weak } else { Filter::Reused };
            s.center = Center::List;
        }
        ui.add_space(4.0);
        let (sep, _) = ui.allocate_exact_size(vec2(1.0, 34.0), Sense::hover());
        ui.painter().rect_filled(sep, CornerRadius::ZERO, pal.surface1);
        if tool(ui, "\u{f023}", "Lock", None, pal, "Lock the vault (Ctrl+L)").clicked() {
            lock = true;
        }
    });
    ui.scope_builder(UiBuilder::new().max_rect(full).layout(Layout::right_to_left(Align::Center)), |ui| {
        if !s.search.is_empty() && icon_button(ui, "\u{f00d}", "Clear the search", pal) {
            s.search.clear();
        }
        let r = ui.add(egui::TextEdit::singleline(&mut s.search).id_salt("vault-search").hint_text("\u{f002}  Search the vault (Ctrl+F)").desired_width(250.0).margin(Margin::symmetric(8, 5)));
        if std::mem::take(&mut s.focus_search) {
            r.request_focus();
        }
        if r.changed() {
            s.center = Center::List;
        }
    });
    lock
}

// ── sidebar ─────────────────────────────────────────────────────────────────

fn pick(ui: &mut Ui, s: &mut Session, f: Filter, icon: &str, color: Color32, pal: &Palette) -> egui::Response {
    let n = s.count(&f);
    let r = side_row(ui, pal, icon, color, &f.title(), s.filter == f && s.center == Center::List, &n.to_string(), pal.overlay1);
    if r.clicked() {
        s.filter = f;
        s.center = Center::List;
    }
    r
}

fn sidebar(s: &mut Session, ui: &mut Ui, pal: &Palette, notice: &mut Notice) {
    ui.add_space(4.0);
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let live = s.count(&Filter::All);
        if side_section(ui, "vault", "\u{f132}", "VAULT", &live.to_string(), pal) {
            pick(ui, s, Filter::All, "\u{f00b}", pal.mauve, pal);
            pick(ui, s, Filter::Favorites, "\u{f005}", pal.yellow, pal);
            pick(ui, s, Filter::TwoFactor, "\u{f017}", pal.green, pal);
            let r = pick(ui, s, Filter::Trash, "\u{f1f8}", pal.overlay1, pal);
            r.context_menu(|ui| {
                if ui.button("Empty the trash…").clicked() {
                    s.modal = Some(Modal::EmptyTrash);
                }
            });
        }
        if side_section(ui, "types", "\u{f02c}", "TYPES", "", pal) {
            for k in Kind::ALL {
                pick(ui, s, Filter::Kind(k), k.icon(), pal.blue, pal);
            }
        }
        let folders = s.vault.data.folder_names();
        if side_section(ui, "folders", "\u{f07b}", "FOLDERS", &folders.len().to_string(), pal) {
            for f in folders {
                let r = pick(ui, s, Filter::Folder(f.clone()), "\u{f07b}", color_of(&f, pal), pal);
                r.context_menu(|ui| {
                    if ui.button("Rename…").clicked() {
                        s.modal = Some(Modal::Folder { old: Some(f.clone()), name: f.clone() });
                    }
                    if ui.button(RichText::new("Delete folder (keeps its items)").color(pal.red)).clicked() {
                        let d = &mut s.vault.data;
                        d.folders.retain(|x| *x != f);
                        d.items.iter_mut().filter(|i| i.folder == f).for_each(|i| i.folder.clear());
                        if s.filter == Filter::Folder(f.clone()) {
                            s.filter = Filter::All;
                        }
                        s.save(notice);
                        notice.say(format!("Deleted the folder {f}; its items are in No folder"), true);
                    }
                });
            }
            pick(ui, s, Filter::NoFolder, "\u{f114}", pal.overlay1, pal);
            if side_row(ui, pal, "\u{f067}", pal.overlay1, "New folder…", false, "", pal.overlay1).clicked() {
                s.modal = Some(Modal::Folder { old: None, name: String::new() });
            }
        }
        let (weak, reused) = health_count(s);
        if side_section(ui, "health", "\u{f0f9}", "HEALTH", &(weak + reused).to_string(), pal) {
            pick(ui, s, Filter::Weak, "\u{f071}", if weak > 0 { pal.red } else { pal.green }, pal);
            pick(ui, s, Filter::Reused, "\u{f0c5}", if reused > 0 { pal.peach } else { pal.green }, pal);
        }
        if side_section(ui, "tools", "\u{f0ad}", "TOOLS", "", pal) {
            if side_row(ui, pal, "\u{f084}", pal.mauve, "Password generator", s.center == Center::Generator, "", pal.overlay1).clicked() {
                s.center = Center::Generator;
            }
            if side_row(ui, pal, "\u{f019}", pal.mauve, "Import passwords…", false, "", pal.overlay1).clicked() {
                s.modal = Some(Modal::Import(ImportState::new()));
            }
        }
    });
}

// ── item list ───────────────────────────────────────────────────────────────

fn center_header(ui: &mut Ui, title: &str, count: Option<usize>, pal: &Palette, right: impl FnOnce(&mut Ui)) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::hover());
    ui.painter().line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, pal.surface0));
    ui.scope_builder(UiBuilder::new().max_rect(rect.shrink2(vec2(14.0, 0.0))).layout(Layout::left_to_right(Align::Center)), |ui| {
        ui.label(RichText::new(title).font(medium(15.0)));
        if let Some(n) = count {
            ui.label(RichText::new(format!("({n})")).size(13.0).color(pal.overlay1));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), right);
    });
}

fn item_list(s: &mut Session, ui: &mut Ui, pal: &Palette, notice: &mut Notice) {
    let secs = s.vault.data.settings.clipboard_secs;
    let ids: Vec<String> = s.visible().iter().map(|i| i.id.clone()).collect();
    let trash = s.filter == Filter::Trash;
    let title = if s.search.trim().is_empty() { s.filter.title() } else { format!("“{}” in {}", s.search.trim(), s.filter.title()) };
    let mut new_kind = None;
    let mut empty_trash = false;
    center_header(ui, &title, Some(ids.len()), pal, |ui| {
        if trash {
            if !ids.is_empty() && ui.add(danger("\u{f1f8}  Empty trash", pal)).clicked() {
                empty_trash = true;
            }
        } else if ui.add(primary("\u{f067}  New item", pal)).clicked() {
            new_kind = Some(match s.filter {
                Filter::Kind(k) => k,
                _ => Kind::Login,
            });
        }
    });
    if empty_trash {
        s.modal = Some(Modal::EmptyTrash);
    }
    if let Some(k) = new_kind {
        s.start_new(k);
    }
    if ids.is_empty() {
        ui.add_space(70.0);
        ui.vertical_centered(|ui| {
            let empty_vault = s.vault.data.items.is_empty();
            ui.label(RichText::new(if empty_vault { "\u{f132}" } else if trash { "\u{f1f8}" } else { "\u{f002}" }).size(40.0).color(pal.surface2));
            ui.add_space(6.0);
            ui.label(RichText::new(if empty_vault { "Your vault is empty" } else if trash { "The trash is empty" } else { "Nothing here" }).size(20.0));
            ui.label(RichText::new(if empty_vault { "Bring your passwords over from your browsers, or add the first one." } else { "Try another search or section." }).color(pal.subtext0));
            if empty_vault {
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.add_space((ui.available_width() - 360.0).max(0.0) / 2.0);
                    if ui.add(primary("\u{f019}  Import from browsers", pal).min_size(vec2(175.0, 34.0))).clicked() {
                        s.modal = Some(Modal::Import(ImportState::new()));
                    }
                    if ui.add(egui::Button::new("\u{f067}  Add a login").min_size(vec2(175.0, 34.0))).clicked() {
                        s.start_new(Kind::Login);
                    }
                });
            }
        });
        return;
    }
    let uses: std::collections::HashMap<String, usize> = s.vault.data.password_uses().into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show_rows(ui, 48.0, ids.len(), |ui, range| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for id in &ids[range] {
            let Some(item) = s.vault.data.item(id).cloned() else { continue };
            let selected = s.sel.as_deref() == Some(id.as_str());
            let (rect, resp, p) = row(ui, 48.0, selected, pal);
            let y = rect.center().y;
            avatar(&p, Pos2::new(rect.left() + 30.0, y), 15.0, &item, pal);
            // Right side: favourite star, two-step code, warnings.
            let mut right = rect.right() - 14.0;
            if item.favorite {
                let r = p.text(Pos2::new(right, y), Align2::RIGHT_CENTER, "\u{f005}", prop(13.0), pal.yellow);
                right = r.left() - 12.0;
            }
            if let Some(t) = item.totp() {
                let (code, left) = t.now();
                ring(&p, Pos2::new(right - 7.0, y), 7.0, left, t.period, pal);
                let r = p.text(Pos2::new(right - 22.0, y), Align2::RIGHT_CENTER, crate::totp::grouped(&code), mono(15.0), pal.blue);
                right = r.left() - 12.0;
            }
            if item.kind == Kind::Login && !item.password.is_empty() {
                let weak = passgen::strength(&item.password).0 < 2;
                let reused = uses.get(&item.password).is_some_and(|n| *n > 1);
                if weak || reused {
                    let r = p.text(Pos2::new(right, y), Align2::RIGHT_CENTER, "\u{f071}", prop(12.0), if weak { pal.red } else { pal.peach });
                    right = r.left() - 10.0;
                }
            }
            let clip = ui.painter_at(Rect::from_min_max(rect.min, Pos2::new(right, rect.bottom())));
            let nr = clip.text(Pos2::new(rect.left() + 56.0, y - 9.0), Align2::LEFT_CENTER, &item.name, medium(14.0), pal.text);
            if !item.folder.is_empty() && s.filter != Filter::Folder(item.folder.clone()) {
                clip.text(Pos2::new(nr.right() + 8.0, y - 9.0), Align2::LEFT_CENTER, format!("\u{f07b} {}", item.folder), prop(11.5), pal.overlay1);
            }
            clip.text(Pos2::new(rect.left() + 56.0, y + 10.0), Align2::LEFT_CENTER, item.subtitle(), prop(12.5), pal.subtext0);
            if resp.clicked() {
                s.sel = Some(id.clone());
                s.reveal.clear();
                s.edit = None;
            }
            if resp.double_clicked() && !trash {
                s.start_edit(id);
            }
            resp.context_menu(|ui| {
                if trash {
                    if ui.button("\u{f0e2}  Restore").clicked() {
                        s.update_item(id, notice, |i| i.deleted = None);
                    }
                    if ui.button(RichText::new("\u{f1f8}  Delete for good…").color(pal.red)).clicked() {
                        s.modal = Some(Modal::Delete { id: id.clone(), forever: true });
                    }
                    return;
                }
                if !item.username.is_empty() && ui.button("\u{f007}  Copy username").clicked() {
                    notice.copy(ui.ctx(), &item.username, "the username", 0);
                }
                if !item.password.is_empty() && ui.button("\u{f084}  Copy password").clicked() {
                    notice.copy(ui.ctx(), &item.password, "the password", secs);
                }
                if let Some(t) = item.totp() {
                    if ui.button("\u{f017}  Copy two-step code").clicked() {
                        notice.copy(ui.ctx(), &t.now().0, "the code", secs);
                    }
                }
                if let Some(u) = item.uris.first() {
                    if ui.button("\u{f08e}  Open website").clicked() {
                        open_link(u);
                    }
                }
                ui.separator();
                if ui.button("\u{f040}  Edit").clicked() {
                    s.sel = Some(id.clone());
                    s.start_edit(id);
                }
                if ui.button(if item.favorite { "\u{f006}  Remove from favorites" } else { "\u{f005}  Add to favorites" }).clicked() {
                    s.update_item(id, notice, |i| i.favorite = !i.favorite);
                }
                if ui.button("\u{f0c5}  Clone").clicked() {
                    s.duplicate(id, notice);
                }
                ui.separator();
                if ui.button(RichText::new("\u{f1f8}  Move to trash").color(pal.red)).clicked() {
                    s.delete(id, false, notice);
                }
            });
        }
    });
}

// ── item details ────────────────────────────────────────────────────────────

enum FieldAct {
    None,
    Copy,
    Toggle,
    Open,
}

/// One labelled value with its buttons on the right.
#[allow(clippy::too_many_arguments)]
fn field_row(ui: &mut Ui, pal: &Palette, label: &str, value: &str, secret: bool, revealed: bool, monospace: bool, link: bool) -> FieldAct {
    let mut act = FieldAct::None;
    let full = ui.available_width();
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_width((full - 80.0).max(80.0));
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new(label).size(11.5).color(pal.overlay1));
            if secret && revealed {
                ui.add(egui::Label::new(colored_secret(value, 14.5, pal)).wrap());
            } else {
                let shown = if secret { "•".repeat(value.chars().count().clamp(8, 16)) } else { value.to_string() };
                let mut t = RichText::new(shown).size(14.5).color(if link { pal.blue } else { pal.text });
                if monospace || secret {
                    t = t.font(mono(14.5));
                }
                ui.add(egui::Label::new(t).wrap());
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if icon_button(ui, "\u{f0c5}", &format!("Copy {}", label.to_lowercase()), pal) {
                act = FieldAct::Copy;
            }
            if secret && icon_button(ui, if revealed { "\u{f070}" } else { "\u{f06e}" }, if revealed { "Hide" } else { "Show" }, pal) {
                act = FieldAct::Toggle;
            }
            if link && icon_button(ui, "\u{f08e}", "Open in the browser", pal) {
                act = FieldAct::Open;
            }
        });
    });
    act
}

fn card(ui: &mut Ui, pal: &Palette, add: impl FnOnce(&mut Ui)) {
    egui::Frame::NONE.fill(pal.mantle).stroke(Stroke::new(1.0, pal.surface0)).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 10.0;
        add(ui);
    });
    ui.add_space(10.0);
}

fn section_title(ui: &mut Ui, text: &str, pal: &Palette) {
    ui.label(RichText::new(text).font(medium(11.5)).color(pal.subtext1));
    ui.add_space(2.0);
}

fn toggle(s: &mut Session, k: String) {
    if !s.reveal.remove(&k) {
        s.reveal.insert(k);
    }
}

fn details(s: &mut Session, ui: &mut Ui, pal: &Palette, notice: &mut Notice) {
    let Some(item) = s.sel.as_ref().and_then(|id| s.vault.data.item(id)).cloned() else {
        ui.add_space(60.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("\u{f023}").size(36.0).color(pal.surface2));
            ui.add_space(6.0);
            ui.label(RichText::new("Pick an item to see it here").size(15.0).color(pal.subtext0));
            ui.add_space(4.0);
            ui.label(RichText::new("↑ ↓ move  ·  Ctrl+C password  ·  Ctrl+B username  ·  Ctrl+T code").size(11.5).color(pal.overlay1));
        });
        return;
    };
    let secs = s.vault.data.settings.clipboard_secs;
    let ctx = ui.ctx().clone();
    let id = item.id.clone();
    let key = |f: &str| format!("{id}/{f}");
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(vec2(44.0, 44.0), Sense::hover());
        avatar(ui.painter(), r.center(), 19.0, &item, pal);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.set_max_width(ui.available_width() - 40.0);
            ui.add(egui::Label::new(RichText::new(&item.name).font(medium(18.0))).truncate());
            let folder = if item.folder.is_empty() { String::new() } else { format!("  ·  \u{f07b} {}", item.folder) };
            ui.label(RichText::new(format!("{} {}{folder}", item.kind.icon(), item.kind.label())).size(12.0).color(pal.subtext0));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if item.deleted.is_none() {
                let star = ui.add(egui::Button::new(RichText::new(if item.favorite { "\u{f005}" } else { "\u{f006}" }).size(17.0).color(if item.favorite { pal.yellow } else { pal.overlay1 })).frame(false));
                if star.on_hover_text(if item.favorite { "Remove from favorites" } else { "Add to favorites" }).clicked() {
                    s.update_item(&id, notice, |i| i.favorite = !i.favorite);
                }
            }
        });
    });
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        if item.deleted.is_some() {
            if ui.add(primary("\u{f0e2}  Restore", pal)).clicked() {
                s.update_item(&id, notice, |i| i.deleted = None);
                notice.say(format!("Restored {}", item.name), true);
            }
            if ui.add(danger("\u{f1f8}  Delete for good…", pal)).clicked() {
                s.modal = Some(Modal::Delete { id: id.clone(), forever: true });
            }
        } else {
            if ui.add(primary("\u{f040}  Edit", pal)).clicked() {
                s.start_edit(&id);
            }
            if ui.button("\u{f0c5}  Clone").clicked() {
                s.duplicate(&id, notice);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.add(danger("\u{f1f8}", pal)).on_hover_text("Move to trash").clicked() {
                    s.modal = Some(Modal::Delete { id: id.clone(), forever: false });
                }
            });
        }
    });
    ui.add_space(10.0);
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
        if item.kind == Kind::Login && (!item.username.is_empty() || !item.password.is_empty() || !item.totp.is_empty()) {
            section_title(ui, "LOGIN", pal);
            card(ui, pal, |ui| {
                if !item.username.is_empty() {
                    if let FieldAct::Copy = field_row(ui, pal, "Username", &item.username, false, false, false, false) {
                        notice.copy(&ctx, &item.username, "the username", 0);
                    }
                }
                if !item.password.is_empty() {
                    let shown = s.reveal.contains(&key("password"));
                    match field_row(ui, pal, "Password", &item.password, true, shown, true, false) {
                        FieldAct::Copy => notice.copy(&ctx, &item.password, "the password", secs),
                        FieldAct::Toggle => toggle(s, key("password")),
                        _ => {}
                    }
                    let (score, bits) = passgen::strength(&item.password);
                    let uses = s.vault.data.password_uses().get(item.password.as_str()).copied().unwrap_or(0);
                    let extra = if uses > 1 { format!("  ·  used in {uses} items") } else { String::new() };
                    ui.add_space(-6.0);
                    strength_bar(ui, score, &format!("{}  ·  ≈{bits:.0} bits{extra}", passgen::label(score)), pal);
                }
                if !item.totp.trim().is_empty() {
                    match item.totp() {
                        Some(t) => {
                            let (code, left) = t.now();
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    ui.label(RichText::new("Two-step code (TOTP)").size(11.5).color(pal.overlay1));
                                    ui.label(RichText::new(crate::totp::grouped(&code)).font(mono(24.0)).color(pal.blue));
                                });
                                let (r, _) = ui.allocate_exact_size(vec2(34.0, 34.0), Sense::hover());
                                ring(ui.painter(), r.center(), 12.0, left, t.period, pal);
                                ui.painter().text(r.center(), Align2::CENTER_CENTER, left.to_string(), medium(10.5), pal.subtext1);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if icon_button(ui, "\u{f0c5}", "Copy the code", pal) {
                                        notice.copy(&ctx, &code, "the code", secs);
                                    }
                                });
                            });
                        }
                        None => {
                            ui.colored_label(pal.red, "\u{f071}  The authenticator key isn't valid (edit the item to fix it)");
                        }
                    }
                }
            });
        }
        if !item.uris.is_empty() {
            section_title(ui, "WEBSITES", pal);
            card(ui, pal, |ui| {
                for (k, u) in item.uris.iter().enumerate() {
                    let label = if item.uris.len() > 1 { format!("Website {}", k + 1) } else { "Website".into() };
                    match field_row(ui, pal, &label, u, false, false, false, true) {
                        FieldAct::Copy => notice.copy(&ctx, u, "the address", 0),
                        FieldAct::Open => open_link(u),
                        _ => {}
                    }
                }
            });
        }
        let info: Vec<(&str, &str, bool)> = item.kind.info_fields().iter().filter(|(k, _, _)| !item.info(k).is_empty()).map(|(k, l, h)| (*k, *l, *h)).collect();
        if !info.is_empty() {
            section_title(ui, if item.kind == Kind::Card { "CARD" } else { "IDENTITY" }, pal);
            card(ui, pal, |ui| {
                for (k, label, hidden) in info {
                    let v = item.info(k).to_string();
                    let shown = s.reveal.contains(&key(k));
                    match field_row(ui, pal, label, &v, hidden, shown, k == "number", false) {
                        FieldAct::Copy => notice.copy(&ctx, &v, &label.to_lowercase(), if hidden { secs } else { 0 }),
                        FieldAct::Toggle => toggle(s, key(k)),
                        _ => {}
                    }
                }
            });
        }
        if !item.notes.is_empty() {
            section_title(ui, "NOTES", pal);
            card(ui, pal, |ui| {
                ui.add(egui::Label::new(RichText::new(&item.notes).size(14.0)).selectable(true).wrap());
            });
        }
        if !item.custom.is_empty() {
            section_title(ui, "CUSTOM FIELDS", pal);
            card(ui, pal, |ui| {
                for (k, f) in item.custom.iter().enumerate() {
                    let rk = key(&format!("custom{k}"));
                    let shown = s.reveal.contains(&rk);
                    match field_row(ui, pal, if f.name.is_empty() { "Field" } else { &f.name }, &f.value, f.hidden, shown, false, false) {
                        FieldAct::Copy => notice.copy(&ctx, &f.value, &f.name.to_lowercase(), if f.hidden { secs } else { 0 }),
                        FieldAct::Toggle => toggle(s, rk),
                        _ => {}
                    }
                }
            });
        }
        if !item.history.is_empty() {
            let rk = key("history");
            let open = s.reveal.contains(&rk);
            let head = format!("{}  \u{f1da} Password history ({})", if open { "\u{f078}" } else { "\u{f054}" }, item.history.len());
            if ui.add(egui::Button::new(RichText::new(head).font(medium(12.5)).color(pal.subtext1)).frame(false)).clicked() {
                toggle(s, rk);
            }
            if open {
                card(ui, pal, |ui| {
                    for p in &item.history {
                        if let FieldAct::Copy = field_row(ui, pal, &format!("Until {}", format_time(p.at)), &p.value, false, false, true, false) {
                            notice.copy(&ctx, &p.value, "the old password", secs);
                        }
                    }
                });
            }
        }
        ui.add_space(6.0);
        let mut meta = format!("Updated {}   ·   Created {}", format_time(item.updated), format_time(item.created));
        if let Some(d) = item.deleted {
            meta += &format!("   ·   In the trash since {}", format_time(d));
        }
        ui.label(RichText::new(meta).size(11.0).color(pal.overlay1));
    });
}

// ── editor ──────────────────────────────────────────────────────────────────

fn edit_label(ui: &mut Ui, text: &str, pal: &Palette) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).size(12.0).color(pal.subtext0));
}

fn edit_line(ui: &mut Ui, value: &mut String, hint: &str, secret: bool, monospace: bool) -> egui::Response {
    let mut t = egui::TextEdit::singleline(value).hint_text(hint).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 5)).password(secret);
    if monospace {
        t = t.font(egui::TextStyle::Monospace);
    }
    ui.add(t)
}

fn editor(s: &mut Session, ui: &mut Ui, pal: &Palette, notice: &mut Notice) {
    let folders = s.vault.data.folder_names();
    let gen_opts = s.vault.data.settings.generator.clone();
    let (mut save, mut cancel) = (false, false);
    let Some(Edit { item, new, show_pw }) = &mut s.edit else { return };
    ui.horizontal(|ui| {
        ui.label(RichText::new(if *new { format!("New {}", item.kind.label().to_lowercase()) } else { "Edit item".to_string() }).font(medium(17.0)));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.add(primary("\u{f00c}  Save", pal)).on_hover_text("Ctrl+S").clicked() {
                save = true;
            }
            if ui.button("Cancel").on_hover_text("Esc").clicked() {
                cancel = true;
            }
        });
    });
    ui.add_space(4.0);
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        if *new {
            ui.horizontal(|ui| {
                for k in Kind::ALL {
                    if ui.selectable_label(item.kind == k, format!("{} {}", k.icon(), k.label())).clicked() && item.kind != k {
                        item.kind = k;
                        if k != Kind::Login {
                            item.password.clear();
                        }
                    }
                }
            });
        }
        edit_label(ui, "Name", pal);
        let r = edit_line(ui, &mut item.name, "e.g. Mail, Bank, SVN work", false, false);
        if *new && item.name.is_empty() && !ui.ctx().memory(|m| m.focused().is_some()) {
            r.request_focus();
        }
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Folder").size(12.0).color(pal.subtext0));
                egui::ComboBox::from_id_salt("folder").width(200.0).selected_text(if item.folder.is_empty() { "No folder" } else { item.folder.as_str() }).show_ui(ui, |ui| {
                    ui.selectable_value(&mut item.folder, String::new(), "No folder");
                    for f in &folders {
                        ui.selectable_value(&mut item.folder, f.clone(), f);
                    }
                });
            });
            ui.add_space(12.0);
            ui.vertical(|ui| {
                ui.label(" ");
                ui.checkbox(&mut item.favorite, "\u{f005} Favorite");
            });
        });
        if item.kind == Kind::Login {
            edit_label(ui, "Username", pal);
            edit_line(ui, &mut item.username, "Username or email", false, false);
            edit_label(ui, "Password", pal);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icon_button(ui, "\u{f021}", "Generate a new password (generator settings)", pal) {
                        item.password = passgen::generate(&gen_opts);
                        *show_pw = true;
                    }
                    if icon_button(ui, if *show_pw { "\u{f070}" } else { "\u{f06e}" }, "Show / hide", pal) {
                        *show_pw = !*show_pw;
                    }
                    edit_line(ui, &mut item.password, "Password", !*show_pw, true);
                });
            });
            if !item.password.is_empty() {
                let (score, bits) = passgen::strength(&item.password);
                strength_bar(ui, score, &format!("{}  ·  ≈{bits:.0} bits", passgen::label(score)), pal);
            }
            edit_label(ui, "Authenticator key (TOTP)", pal);
            edit_line(ui, &mut item.totp, "Base32 secret or otpauth:// link from the site's 2FA setup", false, true);
            if !item.totp.trim().is_empty() {
                match crate::totp::Totp::parse(&item.totp) {
                    Some(t) => ui.label(RichText::new(format!("\u{f00c}  Current code {}", crate::totp::grouped(&t.now().0))).size(12.0).color(pal.green)),
                    None => ui.label(RichText::new("\u{f071}  Not a valid key").size(12.0).color(pal.red)),
                };
            }
            edit_label(ui, "Websites", pal);
            if item.uris.is_empty() {
                item.uris.push(String::new());
            }
            let mut remove = None;
            for (k, u) in item.uris.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icon_button(ui, "\u{f00d}", "Remove", pal) {
                            remove = Some(k);
                        }
                        edit_line(ui, u, "https://example.com", false, false);
                    });
                });
            }
            if let Some(k) = remove {
                item.uris.remove(k);
            }
            if ui.add(egui::Button::new(RichText::new("\u{f067}  Add website").size(12.5).color(pal.blue)).frame(false)).clicked() {
                item.uris.push(String::new());
            }
        }
        for (k, label, hidden) in item.kind.info_fields() {
            edit_label(ui, label, pal);
            let mut v = item.info(k).to_string();
            if edit_line(ui, &mut v, "", *hidden && !*show_pw, *k == "number").changed() {
                item.set_info(k, v);
            }
        }
        if item.kind != Kind::Login && item.kind.info_fields().iter().any(|f| f.2) {
            ui.checkbox(show_pw, "Show hidden fields");
        }
        edit_label(ui, "Notes", pal);
        ui.add(egui::TextEdit::multiline(&mut item.notes).desired_rows(if item.kind == Kind::Note { 10 } else { 3 }).desired_width(f32::INFINITY));
        edit_label(ui, "Custom fields", pal);
        let mut remove = None;
        for (k, f) in item.custom.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut f.name).hint_text("Name").desired_width(110.0).margin(Margin::symmetric(6, 5)));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icon_button(ui, "\u{f00d}", "Remove", pal) {
                        remove = Some(k);
                    }
                    let tip = if f.hidden { "Hidden like a password (click to make it plain text)" } else { "Plain text (click to hide it like a password)" };
                    if ui.add(egui::Button::new(RichText::new(if f.hidden { "\u{f070}" } else { "\u{f06e}" }).size(14.0).color(if f.hidden { pal.mauve } else { pal.subtext1 })).frame(false)).on_hover_text(tip).clicked() {
                        f.hidden = !f.hidden;
                    }
                    edit_line(ui, &mut f.value, "Value", f.hidden && !*show_pw, false);
                });
            });
        }
        if let Some(k) = remove {
            item.custom.remove(k);
        }
        if ui.add(egui::Button::new(RichText::new("\u{f067}  Add field").size(12.5).color(pal.blue)).frame(false)).clicked() {
            item.custom.push(Field::default());
        }
        ui.add_space(12.0);
    });
    if cancel {
        s.edit = None;
    } else if save {
        s.commit_edit(notice);
    }
}

// ── generator ───────────────────────────────────────────────────────────────

fn generator(s: &mut Session, ui: &mut Ui, pal: &Palette, notice: &mut Notice) {
    let mut back = false;
    center_header(ui, "\u{f084}  Password generator", None, pal, |ui| {
        if ui.button("\u{f060}  Back to the vault").on_hover_text("Esc").clicked() {
            back = true;
        }
    });
    if back {
        s.center = Center::List;
        return;
    }
    let secs = s.vault.data.settings.clipboard_secs;
    let ctx = ui.ctx().clone();
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
        egui::Frame::NONE.inner_margin(Margin::symmetric(24, 18)).show(ui, |ui| {
            ui.set_max_width(ui.available_width().min(720.0));
            egui::Frame::NONE.fill(pal.crust).stroke(Stroke::new(1.0, pal.surface0)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(18, 16)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(egui::Label::new(colored_secret(&s.gen_value, 22.0, pal)).wrap());
            });
            ui.add_space(8.0);
            let bits = s.vault.data.settings.generator.entropy_bits();
            let score = match bits {
                b if b < 40.0 => 1,
                b if b < 60.0 => 2,
                b if b < 80.0 => 3,
                _ => 4,
            };
            strength_bar(ui, score, &format!("{}  ·  {bits:.0} bits of randomness", passgen::label(score)), pal);
            ui.add_space(8.0);
            let mut changed = false;
            ui.horizontal(|ui| {
                if ui.add(primary("\u{f021}  Regenerate", pal).min_size(vec2(130.0, 32.0))).clicked() {
                    changed = true;
                }
                if ui.add(egui::Button::new("\u{f0c5}  Copy").min_size(vec2(100.0, 32.0))).clicked() {
                    notice.copy(&ctx, &s.gen_value, "the password", secs);
                    let g = &mut s.vault.data.generated;
                    if g.first().map(|p| p.value.as_str()) != Some(s.gen_value.as_str()) {
                        g.insert(0, crate::vault::Past { at: crate::vault::now(), value: s.gen_value.clone() });
                        g.truncate(50);
                    }
                    s.save(notice);
                }
                if ui.add(egui::Button::new("\u{f067}  New login with it").min_size(vec2(150.0, 32.0))).clicked() {
                    let pw = s.gen_value.clone();
                    s.start_new(Kind::Login);
                    if let Some(e) = &mut s.edit {
                        e.item.password = pw;
                    }
                }
            });
            ui.add_space(14.0);
            let before = s.vault.data.settings.generator.clone();
            let o = &mut s.vault.data.settings.generator;
            section_title(ui, "OPTIONS", pal);
            card(ui, pal, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut o.passphrase, false, "\u{f084}  Password");
                    ui.selectable_value(&mut o.passphrase, true, "\u{f036}  Passphrase");
                });
                if o.passphrase {
                    ui.horizontal(|ui| {
                        ui.label("Words");
                        ui.add(egui::Slider::new(&mut o.words, 3..=20));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Separator");
                        ui.add(egui::TextEdit::singleline(&mut o.separator).desired_width(40.0).char_limit(3).font(egui::TextStyle::Monospace));
                    });
                    ui.checkbox(&mut o.capitalize, "Capitalize words");
                    ui.checkbox(&mut o.include_number, "Include a number");
                } else {
                    ui.horizontal(|ui| {
                        ui.label("Length");
                        ui.add(egui::Slider::new(&mut o.length, 5..=128));
                    });
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut o.upper, "A-Z");
                        ui.checkbox(&mut o.lower, "a-z");
                        ui.checkbox(&mut o.digits, "0-9");
                        ui.checkbox(&mut o.symbols, "!@#$%^&*");
                    });
                    ui.horizontal(|ui| {
                        ui.label("At least");
                        ui.add_enabled(o.digits, egui::DragValue::new(&mut o.min_digits).range(0..=9));
                        ui.label("numbers and");
                        ui.add_enabled(o.symbols, egui::DragValue::new(&mut o.min_symbols).range(0..=9));
                        ui.label("special characters");
                    });
                    ui.checkbox(&mut o.avoid_ambiguous, "Avoid look-alike characters (I l 1 O 0)");
                }
            });
            if before != s.vault.data.settings.generator {
                changed = true;
                s.save(notice);
            }
            if changed {
                s.gen_value = passgen::generate(&s.vault.data.settings.generator);
            }
            let hist = s.vault.data.generated.clone();
            ui.horizontal(|ui| {
                section_title(ui, &format!("COPIED BEFORE ({})", hist.len()), pal);
                if !hist.is_empty() {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(egui::Button::new(RichText::new("Clear").size(12.0).color(pal.red)).frame(false)).clicked() {
                            s.vault.data.generated.clear();
                            s.save(notice);
                        }
                    });
                }
            });
            if hist.is_empty() {
                ui.label(RichText::new("Passwords you copy from here are kept (encrypted) in case you lose track of one.").size(12.5).color(pal.overlay1));
            } else {
                card(ui, pal, |ui| {
                    for p in hist.iter().take(20) {
                        if let FieldAct::Copy = field_row(ui, pal, &format_time(p.at), &p.value, false, false, true, false) {
                            notice.copy(&ctx, &p.value, "the password", secs);
                        }
                    }
                });
            }
        });
    });
}

// ── modals ──────────────────────────────────────────────────────────────────

fn modal_title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).font(medium(18.0)));
    ui.add_space(6.0);
}

/// "Do X?" with a red confirm button. Returns (keep open, confirmed).
fn confirm(ctx: &egui::Context, id: &str, title: &str, body: &str, button: &str, pal: &Palette) -> (bool, bool) {
    let mut out = (true, false);
    let r = egui::Modal::new(Id::unique(id)).show(ctx, |ui| {
        ui.set_width(380.0);
        modal_title(ui, title);
        ui.label(body);
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.add(danger(button, pal)).clicked() {
                out = (false, true);
            }
            if ui.button("Cancel").clicked() {
                out.0 = false;
            }
        });
    });
    if r.should_close() {
        out.0 = false;
    }
    out
}

fn modals(s: &mut Session, ctx: &egui::Context, pal: &Palette, notice: &mut Notice) {
    let Some(modal) = s.modal.take() else { return };
    let mut next: Option<Modal> = None;
    let (keep, modal) = match modal {
        Modal::Import(mut st) => {
            let r = egui::Modal::new(Id::unique("import")).show(ctx, |ui| import_modal(s, &mut st, ui, pal, notice));
            (r.inner && !r.should_close(), Modal::Import(st))
        }
        Modal::Settings(mut st) => {
            let r = egui::Modal::new(Id::unique("settings")).show(ctx, |ui| egui::ScrollArea::vertical().max_height(ui.ctx().content_rect().height() - 60.0).show(ui, |ui| settings_modal(s, &mut st, ui, pal, notice, &mut next)).inner);
            (r.inner && !r.should_close(), Modal::Settings(st))
        }
        Modal::Delete { id, forever } => {
            let name = s.vault.data.item(&id).map(|i| i.name.clone()).unwrap_or_default();
            let (keep, yes) = if forever {
                confirm(ctx, "delete", "\u{f1f8}  Delete for good?", &format!("{name} will be gone for good. This can't be undone."), "Delete for good", pal)
            } else {
                confirm(ctx, "delete", "\u{f1f8}  Move to the trash?", &format!("{name} goes to the trash; you can restore it from there."), "Move to trash", pal)
            };
            if yes {
                s.delete(&id, forever, notice);
            }
            (keep, Modal::Delete { id, forever })
        }
        Modal::EmptyTrash => {
            let n = s.count(&Filter::Trash);
            let (keep, yes) = confirm(ctx, "empty", "\u{f1f8}  Empty the trash?", &format!("{n} item(s) will be deleted for good. This can't be undone."), "Empty trash", pal);
            if yes {
                s.vault.data.items.retain(|i| i.deleted.is_none());
                s.sel = None;
                s.save(notice);
                notice.say(format!("Deleted {n} item(s) for good"), true);
            }
            (keep, Modal::EmptyTrash)
        }
        Modal::Folder { old, mut name } => {
            let r = egui::Modal::new(Id::unique("folder")).show(ctx, |ui| {
                ui.set_width(360.0);
                modal_title(ui, if old.is_some() { "\u{f07b}  Rename folder" } else { "\u{f07b}  New folder" });
                let t = ui.add(egui::TextEdit::singleline(&mut name).hint_text("Folder name").desired_width(f32::INFINITY));
                if !t.has_focus() && name.is_empty() {
                    t.request_focus();
                }
                let enter = ui.input(|i| i.key_pressed(Key::Enter));
                ui.add_space(12.0);
                let mut out = true;
                ui.horizontal(|ui| {
                    let n = name.trim().to_string();
                    let clicked = ui.add_enabled(!n.is_empty(), primary(if old.is_some() { "Rename" } else { "Create" }, pal)).clicked();
                    if (clicked || enter) && !n.is_empty() {
                        let d = &mut s.vault.data;
                        if let Some(o) = &old {
                            d.folders.retain(|f| f != o);
                            d.items.iter_mut().filter(|i| &i.folder == o).for_each(|i| i.folder = n.clone());
                        }
                        if !d.folders.contains(&n) {
                            d.folders.push(n.clone());
                        }
                        s.filter = Filter::Folder(n);
                        s.save(notice);
                        out = false;
                    }
                    if ui.button("Cancel").clicked() {
                        out = false;
                    }
                });
                out
            });
            (r.inner && !r.should_close(), Modal::Folder { old, name })
        }
        Modal::Export => {
            let r = egui::Modal::new(Id::unique("export")).show(ctx, |ui| {
                ui.set_width(440.0);
                modal_title(ui, "\u{f093}  Export the vault");
                let dest = crate::vault::home().join("Downloads").join(format!("oxivault-export-{}.json", format_time(crate::vault::now()).replace([' ', ':'], "-")));
                ui.label("This writes every item, with its password, to a file in Bitwarden's JSON format, which Bitwarden and Oxivault can import.");
                ui.add_space(6.0);
                ui.colored_label(pal.yellow, "\u{f071}  The file isn't encrypted: anyone who can read it can read your passwords. Delete it when you're done.");
                ui.add_space(6.0);
                ui.label(RichText::new(dest.display().to_string()).font(mono(12.0)).color(pal.subtext0));
                ui.add_space(12.0);
                let mut out = true;
                ui.horizontal(|ui| {
                    if ui.add(primary("Export", pal)).clicked() {
                        match crate::vault::write_private(&dest, crate::import::to_bitwarden_json(&s.vault.data).as_bytes()) {
                            Ok(()) => notice.say(format!("Exported to {}", dest.display()), true),
                            Err(e) => notice.say(format!("Export failed: {e}"), false),
                        }
                        out = false;
                    }
                    if ui.button("Cancel").clicked() {
                        out = false;
                    }
                });
                out
            });
            (r.inner && !r.should_close(), Modal::Export)
        }
    };
    if next.is_some() {
        s.modal = next;
    } else if keep && s.modal.is_none() {
        s.modal = Some(modal);
    }
}

/// Returns false to close.
fn import_modal(s: &mut Session, st: &mut ImportState, ui: &mut Ui, pal: &Palette, notice: &mut Notice) -> bool {
    ui.set_width(640.0);
    modal_title(ui, "\u{f019}  Import passwords");
    let mut keep = true;
    let scanning = st.rx.is_some();
    section_title(ui, "FROM YOUR BROWSERS", pal);
    card(ui, pal, |ui| {
        if st.profiles.is_empty() {
            ui.label(RichText::new("No browser with saved passwords was found (Chrome, Chromium, Brave, Vivaldi, Edge, Opera, Firefox, LibreWolf, Zen, Floorp).").color(pal.subtext0));
            return;
        }
        ui.spacing_mut().item_spacing.y = 3.0;
        for (label, dir, chromium) in &st.profiles {
            ui.horizontal(|ui| {
                ui.label(RichText::new(if *chromium { "\u{f268}" } else { "\u{f269}" }).color(pal.mauve));
                ui.label(RichText::new(label).font(medium(13.5)));
                ui.label(RichText::new(dir.display().to_string()).size(11.0).color(pal.overlay1));
            });
        }
        ui.add_space(4.0);
        if st.profiles.iter().any(|p| !p.2) {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Firefox primary password").size(12.5).color(pal.subtext0));
                ui.add(egui::TextEdit::singleline(&mut st.ff_password).password(true).hint_text("only if you set one").desired_width(220.0));
            });
        }
        ui.horizontal(|ui| {
            if scanning {
                ui.spinner();
                ui.label(RichText::new("Reading your browsers… your keyring may ask you to unlock it.").color(pal.subtext0));
            } else if ui.add(primary("\u{f002}  Read saved passwords", pal)).clicked() {
                st.scan(ui.ctx());
            }
        });
        ui.label(RichText::new("Your browsers can stay open: their password files are copied to a private temporary folder, read, and removed.").size(11.5).color(pal.overlay1));
    });
    section_title(ui, "FROM AN EXPORTED FILE", pal);
    card(ui, pal, |ui| {
        ui.label(RichText::new("CSV from Chrome, Vivaldi, Firefox, Bitwarden, LastPass…, or Bitwarden's JSON export (not the encrypted one).").size(12.5).color(pal.subtext0));
        let mut read: Option<std::path::PathBuf> = None;
        if !st.files.is_empty() {
            ui.horizontal_wrapped(|ui| {
                for f in &st.files {
                    if ui.button(format!("\u{f15c}  {}", f.file_name().unwrap_or_default().to_string_lossy())).on_hover_text(f.display().to_string()).clicked() {
                        read = Some(f.clone());
                    }
                }
            });
        }
        ui.horizontal(|ui| {
            let r = ui.add(egui::TextEdit::singleline(&mut st.path).hint_text("~/Downloads/passwords.csv").desired_width(480.0));
            if (ui.button("Read file").clicked() || ((r.has_focus() || r.lost_focus()) && ui.input(|i| i.key_pressed(Key::Enter)))) && !st.path.trim().is_empty() {
                let p = st.path.trim();
                read = Some(p.strip_prefix("~/").map(|r| crate::vault::home().join(r)).unwrap_or_else(|| p.into()));
            }
        });
        if let Some(p) = read {
            let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
            st.found.retain(|(f, _)| f.source != name);
            let f = crate::import::from_file(&p);
            let pick = f.error.is_none() && !f.items.is_empty();
            st.found.push((f, pick));
        }
    });
    if !st.found.is_empty() {
        section_title(ui, "FOUND", pal);
        card(ui, pal, |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            for (f, pick) in &mut st.found {
                ui.horizontal(|ui| {
                    let codes = f.items.iter().filter(|i| !i.totp.trim().is_empty()).count();
                    let codes = if codes > 0 { format!(", {codes} with two-step codes") } else { String::new() };
                    ui.add_enabled(!f.items.is_empty(), egui::Checkbox::new(pick, RichText::new(format!("{}  —  {} item(s){codes}", f.source, f.items.len())).font(medium(13.5))));
                    if !f.items.is_empty() {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add(egui::TextEdit::singleline(&mut f.folder).hint_text("keep their folders").desired_width(150.0));
                            ui.label(RichText::new("into folder").size(12.0).color(pal.subtext0));
                        });
                    }
                });
                if f.failed > 0 {
                    ui.label(RichText::new(format!("{} entr(ies) couldn't be decrypted", f.failed)).size(12.0).color(pal.peach));
                }
                if let Some(e) = &f.error {
                    ui.label(RichText::new(format!("\u{f071}  {e}")).size(12.0).color(pal.red));
                }
            }
        });
    }
    let total: usize = st.found.iter().filter(|(_, p)| *p).map(|(f, _)| f.items.len()).sum();
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui.add_enabled(total > 0, primary(&format!("\u{f019}  Import {total} item(s)"), pal)).clicked() {
            let mut items = vec![];
            for (f, pick) in std::mem::take(&mut st.found) {
                if pick {
                    let folder = f.folder.trim().to_string();
                    items.extend(f.items.into_iter().map(|mut i| {
                        if !folder.is_empty() {
                            i.folder = folder.clone();
                        }
                        i
                    }));
                }
            }
            let (added, attached, skipped) = s.add_imported(items, notice);
            let mut msg = format!("Imported {added} item(s)");
            if attached > 0 {
                msg += &format!("; added {attached} two-step code(s) to logins already here");
            }
            if skipped > 0 {
                msg += &format!("; {skipped} were already in the vault");
            }
            notice.say(msg, true);
            s.filter = Filter::All;
            keep = false;
        }
        if ui.button("Close").clicked() {
            keep = false;
        }
        ui.label(RichText::new("Items already in the vault are skipped; their missing codes are filled in.").size(11.5).color(pal.overlay1));
    });
    keep
}

/// Returns false to close.
fn settings_modal(s: &mut Session, st: &mut SettingsState, ui: &mut Ui, pal: &Palette, notice: &mut Notice, next: &mut Option<Modal>) -> bool {
    ui.set_width(480.0);
    modal_title(ui, "\u{f013}  Settings");
    let mut keep = true;
    let before = s.vault.data.settings.clone();
    let set = &mut s.vault.data.settings;
    section_title(ui, "SECURITY", pal);
    card(ui, pal, |ui| {
        ui.horizontal(|ui| {
            ui.label("Lock after");
            let t = |m: u32| if m == 0 { "never".to_string() } else { format!("{m} min without use") };
            egui::ComboBox::from_id_salt("autolock").selected_text(t(set.auto_lock_min)).show_ui(ui, |ui| {
                for m in [1, 5, 15, 30, 60, 240, 0] {
                    ui.selectable_value(&mut set.auto_lock_min, m, t(m));
                }
            });
        });
        ui.horizontal(|ui| {
            ui.label("Clear copied passwords after");
            let t = |s: u32| if s == 0 { "never".to_string() } else { format!("{s} seconds") };
            egui::ComboBox::from_id_salt("clip").selected_text(t(set.clipboard_secs)).show_ui(ui, |ui| {
                for v in [10, 20, 30, 60, 120, 0] {
                    ui.selectable_value(&mut set.clipboard_secs, v, t(v));
                }
            });
        });
    });
    if before != s.vault.data.settings {
        s.save(notice);
    }
    section_title(ui, "FINGERPRINT", pal);
    card(ui, pal, |ui| fingerprint_settings(s, st, ui, pal, notice));
    section_title(ui, "PHONE", pal);
    card(ui, pal, |ui| phone_settings(st, ui, pal, notice));
    section_title(ui, "MASTER PASSWORD", pal);
    card(ui, pal, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.add(egui::TextEdit::singleline(&mut st.old).password(true).hint_text("Current master password").desired_width(f32::INFINITY));
        ui.add(egui::TextEdit::singleline(&mut st.new).password(true).hint_text("New master password").desired_width(f32::INFINITY));
        if !st.new.is_empty() {
            let (score, bits) = passgen::strength(&st.new);
            strength_bar(ui, score, &format!("{}  ·  ≈{bits:.0} bits", passgen::label(score)), pal);
        }
        ui.add(egui::TextEdit::singleline(&mut st.confirm).password(true).hint_text("New master password again").desired_width(f32::INFINITY));
        ui.add(egui::TextEdit::singleline(&mut st.hint).hint_text("Hint (optional, stored unencrypted)").desired_width(f32::INFINITY));
        if let Some(e) = &st.error {
            ui.colored_label(pal.red, e);
        }
        if ui.add_enabled(!st.old.is_empty() && !st.new.is_empty(), primary("Change master password", pal)).clicked() {
            st.error = if !s.vault.check_master(&st.old) {
                Some("The current master password is wrong".into())
            } else if st.new.chars().count() < 8 {
                Some("Use at least 8 characters".into())
            } else if st.new != st.confirm {
                Some("The new passwords don't match".into())
            } else {
                match s.vault.change_master(&st.new, &st.hint) {
                    Ok(()) => {
                        // The key changed with it, so the keyring needs the new one.
                        let renewed = match &s.vault.path {
                            Some(p) if s.vault.fingerprint => crate::finger::store(p, s.vault.key()),
                            _ => Ok(()),
                        };
                        match renewed {
                            Ok(()) => notice.say("Master password changed", true),
                            Err(e) => {
                                let off = s.fingerprint_off().is_ok();
                                notice.say(format!("Master password changed. {}: {e}", if off { "Fingerprint unlocking was turned off" } else { "Fingerprint unlocking won't work" }), false);
                            }
                        }
                        keep = false;
                        None
                    }
                    Err(e) => Some(e),
                }
            };
        }
    });
    section_title(ui, "YOUR DATA", pal);
    card(ui, pal, |ui| {
        let p = s.vault.path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "demo vault (not saved)".into());
        ui.label(RichText::new(format!("Vault file: {p}  (the previous save is kept beside it as .bak)")).size(12.0).color(pal.subtext0));
        ui.label(RichText::new("Other apps get a password with:\noxivault credential get --ref \"<name>\" --password-stdin\n(or --fingerprint instead of --password-stdin)").font(mono(11.5)).color(pal.subtext0));
        ui.horizontal(|ui| {
            if ui.button("\u{f019}  Import…").clicked() {
                *next = Some(Modal::Import(ImportState::new()));
            }
            if ui.button("\u{f093}  Export…").clicked() {
                *next = Some(Modal::Export);
            }
        });
    });
    if ui.button("Close").clicked() {
        keep = false;
    }
    keep
}

fn phone_settings(st: &mut SettingsState, ui: &mut Ui, pal: &Palette, notice: &mut Notice) {
    let note = |ui: &mut Ui, t: &str| ui.label(RichText::new(t).size(12.0).color(pal.subtext0));
    let Some(p) = crate::phone::pairing() else {
        st.pair_qr = None;
        ui.label("Keep a copy of this vault in the Oxivault app on your phone.");
        note(ui, "Each save goes to your sync relay, still locked with your master password, and changes made on the phone come back and merge in here.");
        if crate::sync::relay().is_none() {
            note(ui, "The sync relay isn't set up on this PC yet: run Oxisync's setup.sh once.");
        } else if ui.button("\u{f10b}  Pair a phone").clicked() {
            if let Err(e) = crate::phone::pair() {
                notice.say(e, false);
            }
        }
        return;
    };
    ui.label("A phone can follow this vault.");
    note(ui, "Scan the code in the Oxivault app on the phone. The phone still asks for your master password; the code alone opens nothing, but keep it to yourself.");
    ui.horizontal(|ui| {
        if ui.button(if st.pair_qr.is_some() { "Hide the code" } else { "\u{f029}  Show the pairing code" }).clicked() {
            st.pair_qr = match st.pair_qr.take() {
                Some(_) => None,
                None => crate::qr::render(&p.uri("oxivault"), 1).and_then(|(_, total)| crate::qr::render(&p.uri("oxivault"), crate::qr::module_px(total, 300.0, ui.ctx().pixels_per_point()))).map(|(img, _)| {
                    ui.ctx().load_texture("pairing", egui::ColorImage::from_gray([img.width() as usize, img.height() as usize], img.as_raw()), egui::TextureOptions::NEAREST)
                }),
            };
        }
        if ui.button(RichText::new("Unpair").color(pal.red)).on_hover_text("The relay forgets this vault's copy, and the phone stops following").clicked() {
            st.pair_qr = None;
            match crate::phone::unpair() {
                Ok(()) => notice.say("The phone no longer follows this vault", true),
                Err(e) => notice.say(format!("Unpaired here, but the relay's copy stays: {e}"), false),
            }
        }
    });
    if let Some(t) = &st.pair_qr {
        ui.add_space(6.0);
        ui.vertical_centered(|ui| ui.add(egui::Image::new(t).fit_to_exact_size(t.size_vec2() / ui.ctx().pixels_per_point())));
    }
}

fn fingerprint_settings(s: &mut Session, st: &mut SettingsState, ui: &mut Ui, pal: &Palette, notice: &mut Notice) {
    let note = |ui: &mut Ui, t: &str| ui.label(RichText::new(t).size(12.0).color(pal.subtext0));
    if s.vault.fingerprint {
        ui.label("A fingerprint unlocks this vault; your master password still works.");
        note(ui, "In an app that only has a password box, type one space as the Oxivault master password and press Enter, then touch the reader.");
        if ui.button("Turn off").clicked() {
            match s.fingerprint_off() {
                Ok(()) => notice.say("Fingerprint unlocking is off", true),
                Err(e) => st.finger_error = Some(e),
            }
        }
    } else if st.finger_scan.is_some() {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label("Touch the fingerprint reader…");
            if ui.button("Cancel").clicked() {
                st.finger_scan = None;
            }
        });
    } else {
        note(ui, "Any finger enrolled for your account will open the vault. Its key is kept in your desktop keyring, where programs already running as you could reach it.");
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut st.finger_pw).password(true).hint_text("Master password").desired_width(260.0));
            if ui.add_enabled(!st.finger_pw.is_empty(), primary("Turn on", pal)).clicked() {
                let pw = zeroize::Zeroizing::new(std::mem::take(&mut st.finger_pw));
                if s.vault.check_master(&pw) {
                    st.finger_error = None;
                    st.finger_scan = Some(crate::finger::Scan::start(ui.ctx(), crate::finger::verify));
                } else {
                    st.finger_error = Some("The master password is wrong".into());
                }
            }
        });
    }
    if let Some(e) = &st.finger_error {
        ui.colored_label(pal.red, e);
    }
}

fn toast(n: &mut Notice, ctx: &egui::Context, pal: &Palette) {
    let Some((text, ok, at)) = &n.toast else { return };
    if at.elapsed().as_secs_f32() > 5.0 {
        n.toast = None;
        return;
    }
    ctx.request_repaint_after(std::time::Duration::from_millis(250));
    egui::Area::new(Id::unique("toast")).anchor(Align2::RIGHT_BOTTOM, vec2(-16.0, -36.0)).order(egui::Order::Foreground).show(ctx, |ui| {
        egui::Frame::NONE
            .fill(pal.mantle)
            .stroke(Stroke::new(1.5, if *ok { pal.green } else { pal.red }))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_max_width(420.0);
                ui.label(RichText::new(format!("{}  {text}", if *ok { "\u{f00c}" } else { "\u{f00d}" })).color(pal.text));
            });
    });
}
