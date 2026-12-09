//! Crisp HiDPI (`scale=2`) pure-Rust ARGB8888 OLED renderer for `nullg-bar`
//! (`#[forbid(unsafe_code)]`).
//!
//! Features:
//! - True Retina physical-pixel rendering (`logical_w * scale x logical_h * scale`),
//! - Anti-aliased TrueType typography via pure-Rust `ab_glyph` (`AdwaitaSans-Regular.ttf`)
//!   with automatic embedded 5x7 crisp bitmap fallback when no font file exists,
//! - Subpixel-antialiased rounded OLED pills,
//! - Crisp mathematical vector icons: NullG `∅` emblem, Ethernet link, Wi-Fi signal
//!   bars, Condenser Microphone (+ muted slash), Speaker / Headphones (+ sound arcs),
//!   macOS-style Battery (+ proportional fill & charging bolt), and Backlight Sun.

use crate::config::BarPalette;
use crate::layout::{BarLayout, MenuPopupLayout, WidgetId};
use crate::telemetry::{BarTelemetry, NetKind};
use ab_glyph::{Font, FontArc, PxScale, ScaleFont};
use std::path::Path;

/// Loaded font state (TrueType via `ab_glyph` or fallback bitmap renderer).
pub struct BarFont {
    ttf: Option<FontArc>,
}

impl BarFont {
    /// Load a TrueType font from `path`, falling back cleanly to the embedded
    /// bitmap renderer if the file is absent or unreadable.
    #[must_use]
    pub fn load_or_fallback(path: &str) -> Self {
        let candidates = [
            path,
            "/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf",
            "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
        ];
        for cand in candidates {
            if cand.is_empty() {
                continue;
            }
            if Path::new(cand).is_file() {
                if let Ok(bytes) = std::fs::read(cand) {
                    if let Ok(font) = FontArc::try_from_vec(bytes) {
                        return Self { ttf: Some(font) };
                    }
                }
            }
        }
        Self { ttf: None }
    }

    /// Create a fontless fallback renderer (useful for deterministic headless tests).
    #[must_use]
    pub const fn fallback_only() -> Self {
        Self { ttf: None }
    }
}

/// ARGB8888 software pixel canvas.
pub struct Canvas {
    pub width: usize,
    pub height: usize,
    pub scale: usize,
    pub pixels: Vec<u32>,
}

impl Canvas {
    #[must_use]
    pub fn new(logical_w: u32, logical_h: u32, scale: u32, clear_argb: u32) -> Self {
        let s = scale.clamp(1, 4) as usize;
        let width = (logical_w.max(1) as usize) * s;
        let height = (logical_h.max(1) as usize) * s;
        Self {
            width,
            height,
            scale: s,
            pixels: vec![clear_argb; width.saturating_mul(height)],
        }
    }

    #[inline]
    pub fn blend_pixel(&mut self, x: i32, y: i32, argb: u32, cov: f32) {
        if x < 0 || y < 0 {
            return;
        }
        let ux = x as usize;
        let uy = y as usize;
        if ux >= self.width || uy >= self.height || cov <= 0.002 {
            return;
        }
        let idx = uy * self.width + ux;
        let src_a = (((argb >> 24) & 0xFF) as f32 / 255.0) * cov.clamp(0.0, 1.0);
        if src_a >= 0.996 {
            self.pixels[idx] = 0xFF00_0000 | (argb & 0x00FF_FFFF);
            return;
        }
        let dst = self.pixels[idx];
        let dst_a = ((dst >> 24) & 0xFF) as f32 / 255.0;
        let sr = ((argb >> 16) & 0xFF) as f32;
        let sg = ((argb >> 8) & 0xFF) as f32;
        let sb = (argb & 0xFF) as f32;
        // Premultiplied Porter-Duff source-over (exact Wayland WL_SHM_FORMAT_ARGB8888)
        let inv = 1.0 - src_a;
        let out_a = (src_a + dst_a * inv).clamp(0.0, 1.0);
        let dr = ((dst >> 16) & 0xFF) as f32;
        let dg = ((dst >> 8) & 0xFF) as f32;
        let db = (dst & 0xFF) as f32;
        let a = (out_a * 255.0 + 0.5) as u32;
        let r = (sr * src_a + dr * inv + 0.5) as u32;
        let g = (sg * src_a + dg * inv + 0.5) as u32;
        let b = (sb * src_a + db * inv + 0.5) as u32;
        self.pixels[idx] = ((a.min(255)) << 24)
            | ((r.min(a.min(255))) << 16)
            | ((g.min(a.min(255))) << 8)
            | b.min(a.min(255));
    }

    /// Fill an axis-aligned rectangle in physical pixels.
    pub fn fill_rect_phys(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, argb: u32) {
        let sx = x0.max(0).min(self.width as i32);
        let ex = x1.max(0).min(self.width as i32);
        let sy = y0.max(0).min(self.height as i32);
        let ey = y1.max(0).min(self.height as i32);
        let alpha = (argb >> 24) & 0xFF;
        if alpha == 0xFF {
            for y in sy..ey {
                let row = (y as usize) * self.width;
                for x in sx..ex {
                    self.pixels[row + x as usize] = argb;
                }
            }
        } else {
            for y in sy..ey {
                for x in sx..ex {
                    self.blend_pixel(x, y, argb, 1.0);
                }
            }
        }
    }

    /// Draw an anti-aliased rounded rectangle in physical pixel coordinates.
    pub fn fill_rounded_rect(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, radius: f32, argb: u32) {
        let r = radius.min((x1 - x0) * 0.5).min((y1 - y0) * 0.5).max(0.0);
        let sx = (x0.floor() as i32 - 1).max(0);
        let ex = (x1.ceil() as i32 + 1).min(self.width as i32);
        let sy = (y0.floor() as i32 - 1).max(0);
        let ey = (y1.ceil() as i32 + 1).min(self.height as i32);

        let cx0 = x0 + r;
        let cx1 = x1 - r;
        let cy0 = y0 + r;
        let cy1 = y1 - r;

        for y in sy..ey {
            let py = y as f32 + 0.5;
            for x in sx..ex {
                let px = x as f32 + 0.5;
                let dx = if px < cx0 {
                    cx0 - px
                } else if px > cx1 {
                    px - cx1
                } else {
                    0.0
                };
                let dy = if py < cy0 {
                    cy0 - py
                } else if py > cy1 {
                    py - cy1
                } else {
                    0.0
                };
                let dist = if dx > 0.0 && dy > 0.0 {
                    (dx * dx + dy * dy).sqrt() - r
                } else {
                    let bx = (x0 - px).max(px - x1);
                    let by = (y0 - py).max(py - y1);
                    bx.max(by)
                };
                if dist < 0.75 {
                    let cov = (0.5 - dist).clamp(0.0, 1.0);
                    self.blend_pixel(x, y, argb, cov);
                }
            }
        }
    }

    /// Draw an anti-aliased 1-physical-px or `thickness`-px stroke rounded rectangle outline.
    #[allow(clippy::too_many_arguments)]
    pub fn stroke_rounded_rect(
        &mut self,
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        radius: f32,
        thickness: f32,
        argb: u32,
    ) {
        let r = radius.min((x1 - x0) * 0.5).min((y1 - y0) * 0.5).max(0.0);
        let sx = (x0.floor() as i32 - 2).max(0);
        let ex = (x1.ceil() as i32 + 2).min(self.width as i32);
        let sy = (y0.floor() as i32 - 2).max(0);
        let ey = (y1.ceil() as i32 + 2).min(self.height as i32);

        let cx0 = x0 + r;
        let cx1 = x1 - r;
        let cy0 = y0 + r;
        let cy1 = y1 - r;
        let half_t = thickness * 0.5;

        for y in sy..ey {
            let py = y as f32 + 0.5;
            for x in sx..ex {
                let px = x as f32 + 0.5;
                let dx = if px < cx0 {
                    cx0 - px
                } else if px > cx1 {
                    px - cx1
                } else {
                    0.0
                };
                let dy = if py < cy0 {
                    cy0 - py
                } else if py > cy1 {
                    py - cy1
                } else {
                    0.0
                };
                let sdf = if dx > 0.0 && dy > 0.0 {
                    (dx * dx + dy * dy).sqrt() - r
                } else {
                    let bx = (x0 - px).max(px - x1);
                    let by = (y0 - py).max(py - y1);
                    bx.max(by)
                };
                let d = sdf.abs() - half_t;
                if d < 0.75 {
                    let cov = (0.5 - d).clamp(0.0, 1.0);
                    self.blend_pixel(x, y, argb, cov);
                }
            }
        }
    }

    /// Draw an anti-aliased line segment between `(x0, y0)` and `(x1, y1)` in physical px.
    pub fn draw_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, thickness: f32, argb: u32) {
        let pad = thickness.ceil() as i32 + 2;
        let min_x = (x0.min(x1).floor() as i32 - pad).max(0);
        let max_x = (x0.max(x1).ceil() as i32 + pad).min(self.width as i32);
        let min_y = (y0.min(y1).floor() as i32 - pad).max(0);
        let max_y = (y0.max(y1).ceil() as i32 + pad).min(self.height as i32);
        let vx = x1 - x0;
        let vy = y1 - y0;
        let len_sq = vx * vx + vy * vy;
        let half_t = thickness * 0.5;

        for y in min_y..max_y {
            let py = y as f32 + 0.5;
            for x in min_x..max_x {
                let px = x as f32 + 0.5;
                let t = if len_sq > 1e-4 {
                    (((px - x0) * vx + (py - y0) * vy) / len_sq).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let nx = x0 + t * vx;
                let ny = y0 + t * vy;
                let dist = ((px - nx).powi(2) + (py - ny).powi(2)).sqrt() - half_t;
                if dist < 0.75 {
                    let cov = (0.5 - dist).clamp(0.0, 1.0);
                    self.blend_pixel(x, y, argb, cov);
                }
            }
        }
    }

    /// Draw an anti-aliased circle outline in physical px.
    pub fn draw_circle_ring(&mut self, cx: f32, cy: f32, radius: f32, thickness: f32, argb: u32) {
        let pad = (radius + thickness).ceil() as i32 + 2;
        let min_x = (cx.floor() as i32 - pad).max(0);
        let max_x = (cx.ceil() as i32 + pad).min(self.width as i32);
        let min_y = (cy.floor() as i32 - pad).max(0);
        let max_y = (cy.ceil() as i32 + pad).min(self.height as i32);
        let half_t = thickness * 0.5;
        for y in min_y..max_y {
            let py = y as f32 + 0.5;
            for x in min_x..max_x {
                let px = x as f32 + 0.5;
                let d = (((px - cx).powi(2) + (py - cy).powi(2)).sqrt() - radius).abs() - half_t;
                if d < 0.75 {
                    self.blend_pixel(x, y, argb, (0.5 - d).clamp(0.0, 1.0));
                }
            }
        }
    }

    /// Draw an anti-aliased circular arc between `deg_start` and `deg_end` (degrees, 0 = right, -90 = up).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_arc(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        thickness: f32,
        deg_start: f32,
        deg_end: f32,
        argb: u32,
    ) {
        let pad = (radius + thickness).ceil() as i32 + 2;
        let min_x = (cx.floor() as i32 - pad).max(0);
        let max_x = (cx.ceil() as i32 + pad).min(self.width as i32);
        let min_y = (cy.floor() as i32 - pad).max(0);
        let max_y = (cy.ceil() as i32 + pad).min(self.height as i32);
        let half_t = thickness * 0.5;
        for y in min_y..max_y {
            let py = y as f32 + 0.5;
            for x in min_x..max_x {
                let px = x as f32 + 0.5;
                let angle = (py - cy).atan2(px - cx).to_degrees();
                if angle < deg_start || angle > deg_end {
                    continue;
                }
                let d = (((px - cx).powi(2) + (py - cy).powi(2)).sqrt() - radius).abs() - half_t;
                if d < 0.75 {
                    self.blend_pixel(x, y, argb, (0.5 - d).clamp(0.0, 1.0));
                }
            }
        }
    }

    /// Measure text width in physical pixels.
    #[must_use]
    pub fn measure_text(&self, font: &BarFont, text: &str, logical_pt: f32) -> f32 {
        let px_size = logical_pt * (self.scale as f32);
        if let Some(ref ttf) = font.ttf {
            let sf = ttf.as_scaled(PxScale::from(px_size));
            let mut w = 0.0f32;
            let mut prev = None;
            for ch in text.chars() {
                let gid = ttf.glyph_id(ch);
                if let Some(p) = prev {
                    w += sf.kern(p, gid);
                }
                w += sf.h_advance(gid);
                prev = Some(gid);
            }
            w
        } else {
            (text.chars().count() as f32) * (6.0 * (self.scale as f32))
        }
    }

    /// Draw anti-aliased text centered vertically at `center_y_phys` starting at `x_phys`.
    pub fn draw_text(
        &mut self,
        font: &BarFont,
        text: &str,
        x_phys: f32,
        center_y_phys: f32,
        logical_pt: f32,
        argb: u32,
    ) {
        let px_size = logical_pt * (self.scale as f32);
        if let Some(ref ttf) = font.ttf {
            let sf = ttf.as_scaled(PxScale::from(px_size));
            let ascent = sf.ascent();
            let descent = sf.descent();
            let baseline = center_y_phys + (ascent + descent) * 0.5 - descent * 0.25;
            let mut cursor_x = x_phys;
            let mut prev = None;
            for ch in text.chars() {
                let gid = ttf.glyph_id(ch);
                if let Some(p) = prev {
                    cursor_x += sf.kern(p, gid);
                }
                let glyph = gid.with_scale_and_position(
                    PxScale::from(px_size),
                    ab_glyph::point(cursor_x, baseline),
                );
                if let Some(outlined) = ttf.outline_glyph(glyph) {
                    let bounds = outlined.px_bounds();
                    let bx = bounds.min.x as i32;
                    let by = bounds.min.y as i32;
                    outlined.draw(|gx, gy, cov| {
                        self.blend_pixel(bx + gx as i32, by + gy as i32, argb, cov);
                    });
                }
                cursor_x += sf.h_advance(gid);
                prev = Some(gid);
            }
        } else {
            // Deterministic fallback 5x7 crisp bitmap renderer when no TTF is available.
            let cell = self.scale as i32;
            let top_y = (center_y_phys as i32) - (7 * cell) / 2;
            let mut cx = x_phys as i32;
            for ch in text.chars() {
                let rows = bitmap_glyph_5x7(ch);
                for (ry, bits) in rows.iter().enumerate() {
                    for rx in 0..5 {
                        if (bits >> (4 - rx)) & 1 != 0 {
                            self.fill_rect_phys(
                                cx + rx * cell,
                                top_y + (ry as i32) * cell,
                                cx + (rx + 1) * cell,
                                top_y + ((ry as i32) + 1) * cell,
                                argb,
                            );
                        }
                    }
                }
                cx += 6 * cell;
            }
        }
    }

    /// Write pixel buffer in native-endian ARGB8888 bytes to `writer`.
    pub fn write_bytes<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let mut row_bytes = vec![0u8; self.width * 4];
        for y in 0..self.height {
            let row = &self.pixels[y * self.width..(y + 1) * self.width];
            for (x, &px) in row.iter().enumerate() {
                let off = x * 4;
                row_bytes[off..off + 4].copy_from_slice(&px.to_ne_bytes());
            }
            writer.write_all(&row_bytes)?;
        }
        Ok(())
    }
}

// --- Vector Icon Painters (all in physical pixels, scaled cleanly by `s`) ---

fn draw_nullg_emblem(c: &mut Canvas, cx: f32, cy: f32, s: f32, color: u32) {
    let r = 6.2 * s;
    let t = 1.55 * s;
    c.draw_circle_ring(cx, cy, r, t, color);
    c.draw_line(cx - 5.8 * s, cy + 5.8 * s, cx + 5.8 * s, cy - 5.8 * s, t, color);
}

fn draw_wifi_icon(c: &mut Canvas, cx: f32, cy: f32, s: f32, signal_pct: u32, active: u32, muted: u32) {
    let base_y = cy + 4.8 * s;
    // Center dot
    c.fill_rounded_rect(cx - 1.3 * s, base_y - 1.3 * s, cx + 1.3 * s, base_y + 1.3 * s, 1.3 * s, active);
    let c1 = if signal_pct >= 25 { active } else { muted };
    let c2 = if signal_pct >= 55 { active } else { muted };
    let c3 = if signal_pct >= 80 { active } else { muted };
    let t = 1.45 * s;
    c.draw_arc(cx, base_y, 4.2 * s, t, -135.0, -45.0, c1);
    c.draw_arc(cx, base_y, 7.2 * s, t, -135.0, -45.0, c2);
    c.draw_arc(cx, base_y, 10.2 * s, t, -135.0, -45.0, c3);
}

fn draw_ethernet_icon(c: &mut Canvas, cx: f32, cy: f32, s: f32, color: u32, ok_dot: u32) {
    let t = 1.35 * s;
    // Crisp RJ45-style socket outline + bottom pins + live green dot
    c.stroke_rounded_rect(cx - 6.5 * s, cy - 5.0 * s, cx + 6.5 * s, cy + 4.5 * s, 2.0 * s, t, color);
    c.draw_line(cx - 2.5 * s, cy - 5.0 * s, cx - 2.5 * s, cy - 2.0 * s, t, color);
    c.draw_line(cx + 2.5 * s, cy - 5.0 * s, cx + 2.5 * s, cy - 2.0 * s, t, color);
    c.fill_rounded_rect(cx - 1.8 * s, cy + 0.3 * s, cx + 1.8 * s, cy + 3.0 * s, 1.2 * s, ok_dot);
}

fn draw_offline_icon(c: &mut Canvas, cx: f32, cy: f32, s: f32, muted: u32, danger: u32) {
    draw_wifi_icon(c, cx, cy, s, 0, muted, muted);
    c.draw_line(cx - 6.0 * s, cy - 5.0 * s, cx + 6.0 * s, cy + 5.5 * s, 1.5 * s, danger);
}

fn draw_mic_icon(c: &mut Canvas, cx: f32, cy: f32, s: f32, muted: bool, color: u32, danger: u32) {
    let col = if muted { danger } else { color };
    let t = 1.35 * s;
    // Capsule
    c.stroke_rounded_rect(cx - 2.8 * s, cy - 6.2 * s, cx + 2.8 * s, cy + 1.0 * s, 2.6 * s, t, col);
    // Cradle arc
    c.draw_arc(cx, cy - 0.8 * s, 5.0 * s, t, 10.0, 170.0, col);
    // Stem + base
    c.draw_line(cx, cy + 4.2 * s, cx, cy + 6.6 * s, t, col);
    c.draw_line(cx - 3.2 * s, cy + 6.6 * s, cx + 3.2 * s, cy + 6.6 * s, t, col);
    if muted {
        c.draw_line(cx - 6.2 * s, cy - 5.5 * s, cx + 6.2 * s, cy + 6.0 * s, 1.55 * s, danger);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_speaker_icon(
    c: &mut Canvas,
    cx: f32,
    cy: f32,
    s: f32,
    pct: u32,
    muted: bool,
    headphones: bool,
    color: u32,
    muted_col: u32,
    danger: u32,
) {
    let t = 1.35 * s;
    if headphones {
        let col = if muted { muted_col } else { color };
        c.draw_arc(cx, cy + 0.5 * s, 5.8 * s, t, -175.0, -5.0, col);
        c.fill_rounded_rect(cx - 6.8 * s, cy, cx - 4.0 * s, cy + 5.2 * s, 1.4 * s, col);
        c.fill_rounded_rect(cx + 4.0 * s, cy, cx + 6.8 * s, cy + 5.2 * s, 1.4 * s, col);
        if muted {
            c.draw_line(cx - 6.0 * s, cy - 5.0 * s, cx + 6.0 * s, cy + 5.5 * s, 1.5 * s, danger);
        }
        return;
    }

    let col = if muted { muted_col } else { color };
    // Speaker body + cone
    c.fill_rounded_rect(cx - 6.8 * s, cy - 2.4 * s, cx - 3.6 * s, cy + 2.4 * s, 0.8 * s, col);
    c.draw_line(cx - 3.8 * s, cy - 2.2 * s, cx - 0.5 * s, cy - 5.2 * s, 1.45 * s, col);
    c.draw_line(cx - 3.8 * s, cy + 2.2 * s, cx - 0.5 * s, cy + 5.2 * s, 1.45 * s, col);
    c.draw_line(cx - 0.5 * s, cy - 5.2 * s, cx - 0.5 * s, cy + 5.2 * s, 1.45 * s, col);
    if muted || pct == 0 {
        c.draw_line(cx + 2.0 * s, cy - 2.6 * s, cx + 6.5 * s, cy + 2.6 * s, 1.4 * s, danger);
        c.draw_line(cx + 6.5 * s, cy - 2.6 * s, cx + 2.0 * s, cy + 2.6 * s, 1.4 * s, danger);
    } else {
        c.draw_arc(cx - 0.5 * s, cy, 4.0 * s, 1.3 * s, -48.0, 48.0, col);
        if pct >= 45 {
            c.draw_arc(cx - 0.5 * s, cy, 6.8 * s, 1.3 * s, -52.0, 52.0, col);
        }
    }
}

fn draw_battery_icon(
    c: &mut Canvas,
    cx: f32,
    cy: f32,
    s: f32,
    pct: u32,
    charging: bool,
    pal: &BarPalette,
) {
    let bw = 19.0 * s;
    let bh = 10.2 * s;
    let x0 = cx - bw * 0.5 - 1.0 * s;
    let y0 = cy - bh * 0.5;
    let x1 = x0 + bw;
    let y1 = y0 + bh;
    c.stroke_rounded_rect(x0, y0, x1, y1, 2.4 * s, 1.25 * s, pal.text_muted);
    // Terminal nub
    c.fill_rounded_rect(x1 + 0.8 * s, cy - 2.2 * s, x1 + 2.6 * s, cy + 2.2 * s, 1.0 * s, pal.text_muted);
    // Inner fill
    let fill_col = if charging {
        pal.ok
    } else if pct <= 12 {
        pal.danger
    } else if pct <= 22 {
        pal.warn
    } else {
        pal.text
    };
    let max_inner = (bw - 4.0 * s).max(1.0);
    let fill_w = (max_inner * (pct.min(100) as f32 / 100.0)).max(1.5 * s);
    c.fill_rounded_rect(
        x0 + 2.0 * s,
        y0 + 2.0 * s,
        x0 + 2.0 * s + fill_w,
        y1 - 2.0 * s,
        1.2 * s,
        fill_col,
    );
}

fn draw_brightness_icon(c: &mut Canvas, cx: f32, cy: f32, s: f32, color: u32) {
    c.draw_circle_ring(cx, cy, 3.3 * s, 1.3 * s, color);
    for deg in [0.0f32, 45.0, 90.0, 135.0, 180.0, 225.0, 270.0, 315.0] {
        let rad = deg.to_radians();
        let x0 = cx + rad.cos() * 5.0 * s;
        let y0 = cy + rad.sin() * 5.0 * s;
        let x1 = cx + rad.cos() * 6.8 * s;
        let y1 = cy + rad.sin() * 6.8 * s;
        c.draw_line(x0, y0, x1, y1, 1.2 * s, color);
    }
}

/// Render the full Action Bar into an ARGB8888 HiDPI `Canvas`.
#[must_use]
pub fn render_bar_canvas(
    layout: &BarLayout,
    tel: &BarTelemetry,
    pal: &BarPalette,
    font: &BarFont,
    hovered: Option<WidgetId>,
) -> Canvas {
    let g = layout.geometry;
    let s = g.scale as f32;
    let mut canvas = Canvas::new(g.output_width, g.bar_height, g.scale, pal.bg);

    // Subtle 1-physical-px bottom hairline separating bar from edge-to-edge workspace.
    canvas.fill_rect_phys(
        0,
        canvas.height as i32 - 1,
        canvas.width as i32,
        canvas.height as i32,
        pal.border,
    );

    let bar_cy = (g.bar_height as f32 * 0.5) * s;
    let pill_y0 = 5.0 * s;
    let pill_y1 = ((g.bar_height as f32) - 5.0) * s;
    let pill_r = 6.5 * s;

    for w in &layout.widgets {
        let x0 = (w.rect.x0 as f32) * s;
        let x1 = (w.rect.x1 as f32) * s;
        let is_hover = hovered == Some(w.id);

        // Background pill fill
        let fill = match w.id {
            WidgetId::Workspace(_) => {
                if w.active {
                    Some(pal.pill_active)
                } else if is_hover {
                    Some(pal.pill_hover)
                } else {
                    Some(pal.pill_bg)
                }
            }
            WidgetId::Menu => {
                if w.active {
                    Some(pal.pill_active)
                } else if is_hover {
                    Some(pal.pill_hover)
                } else {
                    Some(pal.pill_bg)
                }
            }
            WidgetId::Title => None,
            _ => {
                if is_hover {
                    Some(pal.pill_hover)
                } else {
                    Some(pal.pill_bg)
                }
            }
        };

        if let Some(bg_col) = fill {
            canvas.fill_rounded_rect(x0, pill_y0, x1, pill_y1, pill_r, bg_col);
        }

        // Focused workspace subtle accent indicator underline
        if matches!(w.id, WidgetId::Workspace(_)) && w.active {
            canvas.fill_rounded_rect(
                x0 + 6.0 * s,
                pill_y1 - 2.2 * s,
                x1 - 6.0 * s,
                pill_y1 - 0.5 * s,
                1.0 * s,
                pal.accent,
            );
        }

        match w.id {
            WidgetId::Menu => {
                let emblem_col = if w.active || is_hover { pal.accent } else { pal.text };
                if w.label.is_empty() {
                    draw_nullg_emblem(&mut canvas, (x0 + x1) * 0.5, bar_cy, s, emblem_col);
                } else {
                    draw_nullg_emblem(&mut canvas, x0 + 15.0 * s, bar_cy, s, emblem_col);
                    canvas.draw_text(font, &w.label, x0 + 27.0 * s, bar_cy, 12.5, pal.text);
                }
            }
            WidgetId::Workspace(_) => {
                let tw = canvas.measure_text(font, &w.label, 12.5);
                let tx = (x0 + x1 - tw) * 0.5;
                let col = if w.active { pal.text } else { pal.text_muted };
                canvas.draw_text(font, &w.label, tx, bar_cy, 12.5, col);
            }
            WidgetId::Title => {
                canvas.draw_text(font, &w.label, x0 + 8.0 * s, bar_cy, 12.5, pal.text_muted);
            }
            WidgetId::Internet => {
                let icon_cx = x0 + 15.0 * s;
                match &tel.net {
                    NetKind::Ethernet { .. } => {
                        draw_ethernet_icon(&mut canvas, icon_cx, bar_cy, s, pal.text, pal.ok);
                    }
                    NetKind::Wifi { signal_pct, .. } => {
                        draw_wifi_icon(
                            &mut canvas,
                            icon_cx,
                            bar_cy,
                            s,
                            *signal_pct,
                            pal.text,
                            pal.text_muted,
                        );
                    }
                    NetKind::Offline => {
                        draw_offline_icon(&mut canvas, icon_cx, bar_cy, s, pal.text_muted, pal.danger);
                    }
                }
                let text_col = if matches!(tel.net, NetKind::Offline) {
                    pal.text_muted
                } else {
                    pal.text
                };
                canvas.draw_text(font, &w.label, x0 + 27.0 * s, bar_cy, 12.0, text_col);
            }
            WidgetId::Mic => {
                let icon_cx = if w.label.is_empty() {
                    (x0 + x1) * 0.5
                } else {
                    x0 + 14.0 * s
                };
                draw_mic_icon(
                    &mut canvas,
                    icon_cx,
                    bar_cy,
                    s,
                    tel.audio.mic_muted,
                    pal.text,
                    pal.danger,
                );
                if !w.label.is_empty() {
                    canvas.draw_text(font, &w.label, x0 + 25.0 * s, bar_cy, 11.5, pal.danger);
                }
            }
            WidgetId::Volume => {
                draw_speaker_icon(
                    &mut canvas,
                    x0 + 15.0 * s,
                    bar_cy,
                    s,
                    tel.audio.speaker_pct,
                    tel.audio.speaker_muted,
                    tel.audio.headphones_active,
                    pal.text,
                    pal.text_muted,
                    pal.danger,
                );
                let col = if tel.audio.speaker_muted {
                    pal.text_muted
                } else {
                    pal.text
                };
                canvas.draw_text(font, &w.label, x0 + 27.0 * s, bar_cy, 12.0, col);
            }
            WidgetId::Battery => {
                draw_battery_icon(
                    &mut canvas,
                    x0 + 18.0 * s,
                    bar_cy,
                    s,
                    tel.battery.pct,
                    tel.battery.charging,
                    pal,
                );
                canvas.draw_text(font, &w.label, x0 + 34.0 * s, bar_cy, 12.0, pal.text);
            }
            WidgetId::Brightness => {
                draw_brightness_icon(&mut canvas, x0 + 14.0 * s, bar_cy, s, pal.text);
                canvas.draw_text(font, &w.label, x0 + 25.0 * s, bar_cy, 12.0, pal.text);
            }
            WidgetId::Clock => {
                let tw = canvas.measure_text(font, &w.label, 12.5);
                let tx = (x0 + x1 - tw) * 0.5;
                canvas.draw_text(font, &w.label, tx, bar_cy, 12.5, pal.text);
            }
        }
    }

    canvas
}

/// Render the interactive `∅` dropdown Action Menu popup surface with true
/// transparent anti-aliased rounded corners (premultiplied ARGB8888).
#[must_use]
pub fn render_menu_popup_canvas(
    menu: &MenuPopupLayout,
    scale: u32,
    pal: &BarPalette,
    font: &BarFont,
    hovered_idx: Option<usize>,
) -> Canvas {
    let s = scale.clamp(1, 4) as f32;
    let mut canvas = Canvas::new(menu.width, menu.height, scale, 0x0000_0000);
    let pw = (menu.width as f32) * s;
    let ph = (menu.height as f32) * s;

    // Anti-aliased translucent dark OLED card fill + subtle hairline border
    canvas.fill_rounded_rect(0.5 * s, 0.5 * s, pw - 0.5 * s, ph - 0.5 * s, 9.5 * s, 0xF50A_0D14);
    canvas.stroke_rounded_rect(1.0 * s, 1.0 * s, pw - 1.0 * s, ph - 1.0 * s, 9.0 * s, 1.15 * s, 0xFF23_2938);

    for (idx, entry) in menu.entries.iter().enumerate() {
        let rx0 = (entry.rect.x0 as f32) * s;
        let ry0 = (entry.rect.y0 as f32) * s;
        let rx1 = (entry.rect.x1 as f32) * s;
        let ry1 = (entry.rect.y1 as f32) * s;

        if entry.divider_before {
            let dy = (ry0 - 5.0 * s) as i32;
            canvas.fill_rect_phys(
                (rx0 + 4.0 * s) as i32,
                dy,
                (rx1 - 4.0 * s) as i32,
                dy + (1.0 * s).max(1.0) as i32,
                0xFF1D_2230,
            );
        }

        if hovered_idx == Some(idx) {
            canvas.fill_rounded_rect(rx0, ry0, rx1, ry1, 6.0 * s, pal.pill_active);
        }

        let cy = (ry0 + ry1) * 0.5;
        let text_col = if entry.destructive {
            pal.danger
        } else {
            pal.text
        };
        canvas.draw_text(font, &entry.label, rx0 + 10.0 * s, cy, 12.5, text_col);

        if !entry.shortcut.is_empty() {
            let sw = canvas.measure_text(font, &entry.shortcut, 11.0);
            canvas.draw_text(
                font,
                &entry.shortcut,
                rx1 - sw - 10.0 * s,
                cy,
                11.0,
                pal.text_muted,
            );
        }
    }

    canvas
}

/// Compact 5x7 fallback bitmap font for ASCII digits/letters/punctuation.
fn bitmap_glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        '0' => [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110],
        '1' => [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        '2' => [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
        '3' => [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
        '4' => [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
        '5' => [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
        '6' => [0b00110, 0b01000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110],
        '7' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000],
        '8' => [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
        '9' => [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b01100],
        'A' => [0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'B' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110],
        'C' => [0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110],
        'D' => [0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100],
        'E' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111],
        'F' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000],
        'G' => [0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110],
        'H' => [0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'I' => [0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        'J' => [0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100],
        'K' => [0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001],
        'L' => [0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111],
        'M' => [0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001],
        'N' => [0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001],
        'O' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'P' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000],
        'Q' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101],
        'R' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001],
        'S' => [0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110],
        'T' => [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        'U' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'V' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100],
        'W' => [0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001],
        'X' => [0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001],
        'Y' => [0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100],
        'Z' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111],
        ':' => [0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000],
        '%' => [0b11001, 0b11010, 0b00010, 0b00100, 0b01000, 0b01011, 0b10011],
        '+' => [0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000],
        '-' => [0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000],
        '.' => [0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100],
        _ => [0; 7],
    }
}
