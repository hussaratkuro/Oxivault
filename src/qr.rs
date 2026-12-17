//! The pairing code as a picture a phone's camera reads easily: black on
//! white whatever the theme, a quiet zone of four modules, and every module
//! a whole number of screen pixels (scaled modules blur and moiré).

use image::{GrayImage, Luma};

/// Modules of white around the code, as the QR standard asks.
pub const QUIET: u32 = 4;

/// The code with `px` pixels per module, quiet zone included; and how many
/// modules wide it is with that zone.
pub fn render(text: &str, px: u32) -> Option<(GrayImage, u32)> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L).ok()?;
    let n = code.width() as u32;
    let total = n + 2 * QUIET;
    let colors = code.to_colors();
    let img = GrayImage::from_fn(total * px, total * px, |x, y| {
        let (mx, my) = (x / px, y / px);
        let dark = (QUIET..QUIET + n).contains(&mx) && (QUIET..QUIET + n).contains(&my) && colors[((my - QUIET) * n + mx - QUIET) as usize] == qrcode::Color::Dark;
        Luma([if dark { 0 } else { 255 }])
    });
    Some((img, total))
}

/// Pixels per module so that the code fits in `max_points` at this scale,
/// and at least 3 physical pixels each.
pub fn module_px(total_modules: u32, max_points: f32, pixels_per_point: f32) -> u32 {
    ((max_points * pixels_per_point) as u32 / total_modules.max(1)).max(3)
}

