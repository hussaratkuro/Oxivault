//! Oxivault: a Bitwarden-style password vault that follows the HyDE wallbash
//! theme, imports from your browsers, makes two-step codes, and hands stored
//! passwords to other apps (`oxivault credential get`).

mod app;
mod browser;
mod cli;
mod finger;
mod passgen;
mod phone;
mod qr;
mod sync;
mod vaultmerge;
mod import;
mod sysfont;
mod theme;
mod totp;
mod vault;
mod views;

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = cli::run(&args) {
        std::process::exit(code);
    }
    let shot = args.iter().position(|a| a == "--screenshot").and_then(|k| args.get(k + 1)).map(std::path::PathBuf::from);
    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_title("Oxivault")
        .with_app_id(env!("CARGO_PKG_NAME"))
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size([880.0, 540.0]);
    if shot.is_some() {
        // A check takes the picture without taking focus from what you're doing.
        viewport = viewport.with_active(false);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native(env!("CARGO_PKG_NAME"), options, Box::new(move |cc| Ok(Box::new(app::App::new(cc, shot)))))
}
