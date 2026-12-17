//! Embedded 32×32 RGBA Windows `.ico` badge generator for the four ARC Drive status overlays.
//!
//! Each icon renders a crisp status badge in the bottom-left overlay quadrant (standard Windows
//! Explorer shell overlay placement) over a fully transparent canvas so the underlying file or
//! folder icon remains unobstructed:
//! - [`OverlayKind::Synced`]: Green circle with white checkmark.
//! - [`OverlayKind::Syncing`]: Blue circle with white sync arrows.
//! - [`OverlayKind::CloudOnly`]: Sky-blue cloud badge with crisp white outline.
//! - [`OverlayKind::Error`]: Red circle with white exclamation mark.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::ids::OverlayKind;

/// Canvas dimension (pixels) of each generated overlay `.ico`.
const ICON_SIZE: usize = 32;
/// Signed canvas dimension for pixel coordinate loops.
const ICON_SIZE_I32: i32 = 32;

/// Paths of the four materialized overlay `.ico` files inside a target icon directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayIconPaths {
    /// Directory containing all four `.ico` files.
    pub dir: PathBuf,
    /// Path to `arke-overlay-error.ico`.
    pub error: PathBuf,
    /// Path to `arke-overlay-syncing.ico`.
    pub syncing: PathBuf,
    /// Path to `arke-overlay-synced.ico`.
    pub synced: PathBuf,
    /// Path to `arke-overlay-cloud.ico`.
    pub cloud_only: PathBuf,
}

impl OverlayIconPaths {
    /// Returns the `.ico` file path for `kind`.
    pub fn for_kind(&self, kind: OverlayKind) -> &Path {
        match kind {
            OverlayKind::Error => &self.error,
            OverlayKind::Syncing => &self.syncing,
            OverlayKind::Synced => &self.synced,
            OverlayKind::CloudOnly => &self.cloud_only,
        }
    }
}

/// Writes (or verifies) all four overlay `.ico` files inside `dir` and returns their paths.
pub fn ensure_overlay_icons(dir: &Path) -> io::Result<OverlayIconPaths> {
    fs::create_dir_all(dir)?;
    for kind in OverlayKind::ALL {
        let path = dir.join(kind.icon_filename());
        let bytes = encode_overlay_ico(kind);
        let needs_write = !fs::read(&path).is_ok_and(|existing| existing == bytes);
        if needs_write {
            fs::write(&path, &bytes)?;
        }
    }
    Ok(OverlayIconPaths {
        dir: dir.to_path_buf(),
        error: dir.join(OverlayKind::Error.icon_filename()),
        syncing: dir.join(OverlayKind::Syncing.icon_filename()),
        synced: dir.join(OverlayKind::Synced.icon_filename()),
        cloud_only: dir.join(OverlayKind::CloudOnly.icon_filename()),
    })
}

/// Encodes a valid Windows 32×32 32-bit BGRA `.ico` binary for `kind`.
pub fn encode_overlay_ico(kind: OverlayKind) -> Vec<u8> {
    let rgba = render_overlay_rgba(kind);
    encode_bgra_ico(&rgba, ICON_SIZE as u32)
}

#[derive(Clone, Copy)]
struct Rgba(u8, u8, u8, u8);

const TRANSPARENT: Rgba = Rgba(0, 0, 0, 0);
const WHITE: Rgba = Rgba(255, 255, 255, 255);
const GREEN: Rgba = Rgba(34, 197, 94, 255);
const BLUE: Rgba = Rgba(59, 130, 246, 255);
const SKY_CLOUD: Rgba = Rgba(56, 189, 248, 255);
const RED: Rgba = Rgba(239, 68, 68, 255);

fn render_overlay_rgba(kind: OverlayKind) -> Vec<Rgba> {
    let mut pixels = vec![TRANSPARENT; ICON_SIZE * ICON_SIZE];
    // Bottom-left quadrant center (9, 22) with radius 8 keeps the badge crisp at 16px and 32px.
    let cx = 9.0_f32;
    let cy = 22.0_f32;
    match kind {
        OverlayKind::Synced => {
            draw_badge_disc(&mut pixels, cx, cy, 8.0, GREEN);
            draw_checkmark(&mut pixels, 5, 22);
        }
        OverlayKind::Syncing => {
            draw_badge_disc(&mut pixels, cx, cy, 8.0, BLUE);
            draw_sync_ring(&mut pixels, cx, cy);
        }
        OverlayKind::CloudOnly => {
            draw_cloud_badge(&mut pixels);
        }
        OverlayKind::Error => {
            draw_badge_disc(&mut pixels, cx, cy, 8.0, RED);
            draw_exclamation(&mut pixels, 9, 18);
        }
    }
    pixels
}

fn set_pixel(pixels: &mut [Rgba], x: i32, y: i32, color: Rgba) {
    if (0..ICON_SIZE_I32).contains(&x) && (0..ICON_SIZE_I32).contains(&y) {
        pixels[y as usize * ICON_SIZE + x as usize] = color;
    }
}

fn draw_badge_disc(pixels: &mut [Rgba], cx: f32, cy: f32, radius: f32, fill: Rgba) {
    let outer = radius + 1.2;
    for y in 0..ICON_SIZE_I32 {
        for x in 0..ICON_SIZE_I32 {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = dx.hypot(dy);
            if dist <= radius {
                set_pixel(pixels, x, y, fill);
            } else if dist <= outer {
                set_pixel(pixels, x, y, WHITE);
            }
        }
    }
}

fn draw_checkmark(pixels: &mut [Rgba], start_x: i32, mid_y: i32) {
    let stroke = [
        (start_x, mid_y),
        (start_x + 1, mid_y + 1),
        (start_x + 2, mid_y + 2),
        (start_x + 3, mid_y + 3),
        (start_x + 4, mid_y + 2),
        (start_x + 5, mid_y + 1),
        (start_x + 6, mid_y),
        (start_x + 7, mid_y - 1),
        (start_x + 8, mid_y - 2),
    ];
    for (x, y) in stroke {
        set_pixel(pixels, x, y, WHITE);
        set_pixel(pixels, x, y + 1, WHITE);
    }
}

fn draw_sync_ring(pixels: &mut [Rgba], cx: f32, cy: f32) {
    for y in 16..=28 {
        for x in 3..=15 {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = dx.hypot(dy);
            // Two opposite arcs leaving a small horizontal gap for arrow directionality.
            if (3.6..=5.1).contains(&dist) && dy.abs() > 1.2 {
                set_pixel(pixels, x, y, WHITE);
            }
        }
    }
    // Tiny directional arrowheads on top-right and bottom-left of the ring.
    set_pixel(pixels, 13, 20, WHITE);
    set_pixel(pixels, 12, 19, WHITE);
    set_pixel(pixels, 5, 24, WHITE);
    set_pixel(pixels, 6, 25, WHITE);
}

fn draw_cloud_badge(pixels: &mut [Rgba]) {
    let lobes = [
        (6.5_f32, 23.0_f32, 4.2_f32),
        (10.5, 20.5, 4.8),
        (14.0, 23.2, 3.8),
    ];
    // White outline pass first, then sky-blue interior fill.
    for y in 14..=29 {
        for x in 1..=20 {
            let in_outline = lobes
                .iter()
                .any(|&(lx, ly, r)| (x as f32 - lx).hypot(y as f32 - ly) <= r + 1.2)
                || ((6..=14).contains(&x) && (22..=28).contains(&y));
            if in_outline {
                set_pixel(pixels, x, y, WHITE);
            }
        }
    }
    for y in 15..=28 {
        for x in 2..=19 {
            let in_fill = lobes
                .iter()
                .any(|&(lx, ly, r)| (x as f32 - lx).hypot(y as f32 - ly) <= r)
                || ((6..=14).contains(&x) && (23..=27).contains(&y));
            if in_fill {
                set_pixel(pixels, x, y, SKY_CLOUD);
            }
        }
    }
}

fn draw_exclamation(pixels: &mut [Rgba], cx: i32, top_y: i32) {
    for dy in 0..=4 {
        set_pixel(pixels, cx, top_y + dy, WHITE);
        set_pixel(pixels, cx + 1, top_y + dy, WHITE);
    }
    for dy in 7..=8 {
        set_pixel(pixels, cx, top_y + dy, WHITE);
        set_pixel(pixels, cx + 1, top_y + dy, WHITE);
    }
}

/// Encodes a single-image 32-bit BGRA Windows `.ico` file (DIB + AND mask).
fn encode_bgra_ico(rgba: &[Rgba], size: u32) -> Vec<u8> {
    let width = size as usize;
    let height = size as usize;
    let xor_bytes = width * height * 4;
    let and_stride = width.div_ceil(32) * 4;
    let and_bytes = and_stride * height;
    let dib_header_size = 40u32;
    let image_size = dib_header_size + (xor_bytes + and_bytes) as u32;
    let image_offset = 6u32 + 16u32;

    let mut out = Vec::with_capacity((image_offset + image_size) as usize);
    // ICONDIR (6 bytes)
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type = ICO
    out.extend_from_slice(&1u16.to_le_bytes()); // count = 1

    // ICONDIRENTRY (16 bytes)
    out.push(size as u8); // width
    out.push(size as u8); // height
    out.push(0); // color count
    out.push(0); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // color planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
    out.extend_from_slice(&image_size.to_le_bytes());
    out.extend_from_slice(&image_offset.to_le_bytes());

    // BITMAPINFOHEADER (40 bytes; height is doubled for XOR + AND masks in ICO format)
    out.extend_from_slice(&dib_header_size.to_le_bytes());
    out.extend_from_slice(&size.cast_signed().to_le_bytes());
    out.extend_from_slice(&(size * 2).cast_signed().to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bit count
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&((xor_bytes + and_bytes) as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // x ppm
    out.extend_from_slice(&0i32.to_le_bytes()); // y ppm
    out.extend_from_slice(&0u32.to_le_bytes()); // colors used
    out.extend_from_slice(&0u32.to_le_bytes()); // colors important

    // XOR bitmap: bottom-up rows in BGRA order
    for y in (0..height).rev() {
        for x in 0..width {
            let p = rgba[y * width + x];
            out.extend_from_slice(&[p.2, p.1, p.0, p.3]);
        }
    }

    // AND mask: bottom-up 1-bit transparency mask (bit=1 where alpha==0)
    for y in (0..height).rev() {
        let mut row = vec![0u8; and_stride];
        for x in 0..width {
            if rgba[y * width + x].3 == 0 {
                row[x / 8] |= 1u8 << (7 - (x % 8));
            }
        }
        out.extend_from_slice(&row);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_four_distinct_valid_ico_files() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = ensure_overlay_icons(dir.path())?;

        let mut blobs = Vec::new();
        for kind in OverlayKind::ALL {
            let path = paths.for_kind(kind);
            assert!(path.is_file(), "missing generated icon {}", path.display());
            let bytes = fs::read(path)?;
            // Valid ICO header: 0x0000, type=1, count=1, 32x32, 32bpp.
            assert!(bytes.len() > 64);
            assert_eq!(&bytes[0..6], &[0, 0, 1, 0, 1, 0]);
            assert_eq!(bytes[6], 32);
            assert_eq!(bytes[7], 32);
            assert_eq!(u16::from_le_bytes([bytes[12], bytes[13]]), 32);
            blobs.push(bytes);
        }

        // All four badges must be visually distinct.
        for i in 0..blobs.len() {
            for j in (i + 1)..blobs.len() {
                assert_ne!(blobs[i], blobs[j], "overlay icons {i} and {j} must differ");
            }
        }
        Ok(())
    }
}
