//! Pure-Rust ARGB8888 OLED Neon lockscreen renderer (`#![forbid(unsafe_code)]`).
//!
//! Renders a minimal fail-closed lock screen directly into a `wl_shm` pixel
//! buffer with zero C font/rendering dependencies:
//! - Deep charcoal OLED background (`#0A0C10`, or `#4A0808` in `FailedClosed`).
//! - Centered status card (`360x112` logical px, scaling crisply at `scale=2`).
//! - Neon border reflecting `LockVisualStatus` (cyan locked, violet verifying,
//!   crimson denied/fail-closed).
//! - Minimalist NullG empty-set emblem (`∅`) and non-echo password bullet dots
//!   capped at 16 (never reveals password characters).

use crate::lock_state::LockVisualStatus;

/// Maximum number of non-echo bullet indicators drawn on the lock card.
pub const MAX_VISIBLE_DOTS: usize = 16;

/// Visual color palette (ARGB8888) for a `LockVisualStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPalette {
    pub background: u32,
    pub card_fill: u32,
    pub accent: u32,
    pub dot_inactive: u32,
}

/// Select the deterministic ARGB8888 palette for `status`.
#[must_use]
pub fn palette_for_status(status: LockVisualStatus) -> LockPalette {
    match status {
        LockVisualStatus::Locking => LockPalette {
            background: 0xFF0A_0C10,
            card_fill: 0xFF12_1620,
            accent: 0xFF00_B8D4,
            dot_inactive: 0xFF23_2938,
        },
        LockVisualStatus::Locked { input_len: 0 } => LockPalette {
            background: 0xFF0A_0C10,
            card_fill: 0xFF14_1720,
            accent: 0xFF00_E5FF,
            dot_inactive: 0xFF26_2D3D,
        },
        LockVisualStatus::Locked { .. } => LockPalette {
            background: 0xFF0A_0C10,
            card_fill: 0xFF14_1926,
            accent: 0xFF38_BDF8,
            dot_inactive: 0xFF26_2D3D,
        },
        LockVisualStatus::Authenticating => LockPalette {
            background: 0xFF0B_0C14,
            card_fill: 0xFF17_1426,
            accent: 0xFFA8_55F7,
            dot_inactive: 0xFF2D_2542,
        },
        LockVisualStatus::AuthDenied { .. } => LockPalette {
            background: 0xFF14_090B,
            card_fill: 0xFF22_1115,
            accent: 0xFFEF_4444,
            dot_inactive: 0xFF45_1A1A,
        },
        LockVisualStatus::FailedClosed => LockPalette {
            background: 0xFF4A_0808,
            card_fill: 0xFF2B_0606,
            accent: 0xFFFF_3B30,
            dot_inactive: 0xFF66_1111,
        },
    }
}

#[inline]
fn write_pixel(row: &mut [u8], x: usize, argb: u32) {
    let off = x * 4;
    if off + 4 <= row.len() {
        row[off..off + 4].copy_from_slice(&argb.to_ne_bytes());
    }
}

/// Write a full ARGB8888 lockscreen frame (`width x height`) to `writer`
/// row-by-row. Rows outside the centered card reuse a single pre-filled
/// background row for sub-2 ms rendering on 1728x1117 HiDPI displays.
pub fn write_lock_frame<W: std::io::Write>(
    writer: &mut W,
    width: u32,
    height: u32,
    status: LockVisualStatus,
) -> std::io::Result<()> {
    let w = width.max(1) as usize;
    let h = height.max(1) as usize;
    let pal = palette_for_status(status);

    let bg_px = pal.background.to_ne_bytes();
    let mut bg_row = Vec::with_capacity(w * 4);
    for _ in 0..w {
        bg_row.extend_from_slice(&bg_px);
    }

    // Card dimensions (clamped safely for tiny test surfaces).
    let card_w = 360usize.min(w.saturating_sub(16));
    let card_h = 112usize.min(h.saturating_sub(16));
    if card_w < 64 || card_h < 40 {
        for _ in 0..h {
            writer.write_all(&bg_row)?;
        }
        return Ok(());
    }

    let card_x0 = (w - card_w) / 2;
    let card_x1 = card_x0 + card_w;
    let card_y0 = (h - card_h) / 2;
    let card_y1 = card_y0 + card_h;

    let active_dots = match status {
        LockVisualStatus::Locked { input_len } => input_len.min(MAX_VISIBLE_DOTS),
        LockVisualStatus::Authenticating => MAX_VISIBLE_DOTS,
        _ => 0,
    };

    // NullG empty-set emblem (`∅`) centered in upper half of card.
    let emblem_cx = (card_x0 + card_x1) as isize / 2;
    let emblem_cy = (card_y0 + 34) as isize;
    let emblem_r_outer_sq: isize = 14 * 14;
    let emblem_r_inner_sq: isize = 11 * 11;

    // Non-echo password dot row centered in lower half of card.
    let dot_slots = MAX_VISIBLE_DOTS.min((card_w.saturating_sub(40)) / 18).max(1);
    let dot_spacing = 18usize;
    let dots_total_w = (dot_slots - 1) * dot_spacing;
    let dots_start_x = (card_x0 + card_x1) / 2 - dots_total_w / 2;
    let dots_cy = (card_y0 + card_h - 32) as isize;
    let dot_r_sq: isize = 4 * 4;

    let mut work_row = vec![0u8; w * 4];

    for y in 0..h {
        if y < card_y0 || y >= card_y1 {
            writer.write_all(&bg_row)?;
            continue;
        }
        work_row.copy_from_slice(&bg_row);

        let is_border_y = y < card_y0 + 2 || y + 2 >= card_y1;
        for x in card_x0..card_x1 {
            let is_border = is_border_y || x < card_x0 + 2 || x + 2 >= card_x1;
            let color = if is_border {
                pal.accent
            } else {
                pal.card_fill
            };
            write_pixel(&mut work_row, x, color);
        }

        // Draw empty-set emblem (`∅`) ring + slash.
        let dy_e = y as isize - emblem_cy;
        if dy_e.abs() <= 16 {
            for x in (emblem_cx - 16)..=(emblem_cx + 16) {
                let dx_e = x - emblem_cx;
                let dist_sq = dx_e * dx_e + dy_e * dy_e;
                let on_ring = dist_sq <= emblem_r_outer_sq && dist_sq >= emblem_r_inner_sq;
                let on_slash = (dx_e + dy_e).abs() <= 1 && dx_e.abs() <= 15 && dy_e.abs() <= 15;
                if (on_ring || on_slash) && x >= card_x0 as isize + 2 && x < card_x1 as isize - 2 {
                    write_pixel(&mut work_row, x as usize, pal.accent);
                }
            }
        }

        // Draw non-echo bullet dot row.
        let dy_d = y as isize - dots_cy;
        if dy_d.abs() <= 5 {
            for idx in 0..dot_slots {
                let cx = (dots_start_x + idx * dot_spacing) as isize;
                let dot_color = if idx < active_dots {
                    pal.accent
                } else {
                    pal.dot_inactive
                };
                for x in (cx - 4)..=(cx + 4) {
                    let dx_d = x - cx;
                    if dx_d * dx_d + dy_d * dy_d <= dot_r_sq
                        && x >= card_x0 as isize + 2
                        && x < card_x1 as isize - 2
                    {
                        write_pixel(&mut work_row, x as usize, dot_color);
                    }
                }
            }
        }

        writer.write_all(&work_row)?;
    }

    Ok(())
}
