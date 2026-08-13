use alloc::{collections::TryReserveError, vec::Vec};
use core::convert::Infallible;

use embedded_graphics::{
    Pixel,
    geometry::{OriginDimensions, Size},
    pixelcolor::{Gray4, GrayColor},
    prelude::{DrawTarget, Point},
    primitives::Rectangle,
};

use crate::dashboard::DamageRect;

pub const E1003_WIDTH: u32 = 1872;
pub const E1003_HEIGHT: u32 = 1404;
pub const E1003_ROW_BYTES: usize = E1003_WIDTH as usize / 2;
pub const E1003_FRAME_BYTES: usize = E1003_ROW_BYTES * E1003_HEIGHT as usize;

/// Native ED103TC2 framebuffer: two 4-bit grayscale pixels per byte.
///
/// The left/even pixel occupies the high nibble. `0` is black and `15` is
/// white. The IT8951 transport performs the panel's required horizontal
/// mirroring; callers draw in ordinary screen coordinates.
#[derive(Clone, PartialEq, Eq)]
pub struct Gray4FrameBuffer {
    pixels: Vec<u8>,
}

impl Gray4FrameBuffer {
    pub fn try_new(fill: Gray4) -> Result<Self, TryReserveError> {
        let packed = fill.luma() | (fill.luma() << 4);
        let mut pixels = Vec::new();
        pixels.try_reserve_exact(E1003_FRAME_BYTES)?;
        pixels.resize(E1003_FRAME_BYTES, packed);
        Ok(Self { pixels })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.pixels
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.pixels
    }

    pub fn row(&self, y: u32) -> Option<&[u8]> {
        if y >= E1003_HEIGHT {
            return None;
        }
        let start = y as usize * E1003_ROW_BYTES;
        Some(&self.pixels[start..start + E1003_ROW_BYTES])
    }

    pub fn pixel(&self, point: Point) -> Option<Gray4> {
        let (index, high) = self.index(point)?;
        let byte = self.pixels[index];
        let luma = if high { byte >> 4 } else { byte & 0x0f };
        Some(Gray4::new(luma))
    }

    pub fn set_pixel(&mut self, point: Point, color: Gray4) {
        let Some((index, high)) = self.index(point) else {
            return;
        };
        let luma = color.luma() & 0x0f;
        if high {
            self.pixels[index] = (self.pixels[index] & 0x0f) | (luma << 4);
        } else {
            self.pixels[index] = (self.pixels[index] & 0xf0) | luma;
        }
    }

    /// Return the exact logical-pixel bounds that differ between two frames.
    ///
    /// Packed bytes are compared directly, but the resulting bounds retain
    /// nibble precision: a change to an even pixel (the high nibble) does not
    /// include its odd neighbour, and vice versa. Call
    /// [`DamageRect::align_gray4`] on the result only when preparing a packed
    /// transport region.
    ///
    /// `None` is returned if and only if every packed framebuffer byte is
    /// identical. Consequently this is safe to use for no-op suppression and
    /// cannot under-report a changed pixel.
    pub fn damage_against(&self, other: &Self) -> Option<DamageRect> {
        let mut left = E1003_WIDTH;
        let mut top = E1003_HEIGHT;
        let mut right = 0;
        let mut bottom = 0;

        for (y, (this_row, other_row)) in self
            .pixels
            .chunks_exact(E1003_ROW_BYTES)
            .zip(other.pixels.chunks_exact(E1003_ROW_BYTES))
            .enumerate()
        {
            // Compare one row at a time. This retains a single-pass no-op path,
            // while avoiding a second whole-frame scan when the first changed
            // pixel is low on the dashboard (the common metric/status case).
            if this_row == other_row {
                continue;
            }
            let first_byte = this_row
                .iter()
                .zip(other_row)
                .position(|(this, other)| this != other);
            // Row equality was rejected above, so both searches must succeed.
            let first_byte = first_byte.expect("different rows contain a changed byte");
            let last_byte = this_row
                .iter()
                .zip(other_row)
                .rposition(|(this, other)| this != other)
                .unwrap_or(first_byte);

            let first_changed = this_row[first_byte] ^ other_row[first_byte];
            let last_changed = this_row[last_byte] ^ other_row[last_byte];
            let row_left = (first_byte * 2) as u32 + u32::from(first_changed & 0xf0 == 0);
            let row_right = (last_byte * 2) as u32 + if last_changed & 0x0f != 0 { 2 } else { 1 };
            let y = y as u32;
            left = left.min(row_left);
            right = right.max(row_right);
            top = top.min(y);
            bottom = bottom.max(y + 1);
        }

        (right > left && bottom > top)
            .then(|| DamageRect::new(left, top, right - left, bottom - top))
    }

    fn index(&self, point: Point) -> Option<(usize, bool)> {
        if point.x < 0
            || point.y < 0
            || point.x >= E1003_WIDTH as i32
            || point.y >= E1003_HEIGHT as i32
        {
            return None;
        }
        let x = point.x as usize;
        let index = point.y as usize * E1003_ROW_BYTES + x / 2;
        Some((index, x & 1 == 0))
    }
}

impl OriginDimensions for Gray4FrameBuffer {
    fn size(&self) -> Size {
        Size::new(E1003_WIDTH, E1003_HEIGHT)
    }
}

impl DrawTarget for Gray4FrameBuffer {
    type Color = Gray4;
    type Error = Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(point, color) in pixels {
            self.set_pixel(point, color);
        }
        Ok(())
    }

    fn clear(&mut self, color: Self::Color) -> Result<(), Self::Error> {
        let packed = color.luma() | (color.luma() << 4);
        self.pixels.fill(packed);
        Ok(())
    }

    fn fill_solid(&mut self, area: &Rectangle, color: Self::Color) -> Result<(), Self::Error> {
        // Most dashboard surfaces are large, solid rectangles. Writing packed
        // spans avoids a PSRAM read/modify/write for every individual pixel.
        // Use i64 for the exclusive edge calculation so an untrusted/custom
        // rectangle cannot overflow an i32 before it is clipped.
        let left = i64::from(area.top_left.x).clamp(0, i64::from(E1003_WIDTH));
        let top = i64::from(area.top_left.y).clamp(0, i64::from(E1003_HEIGHT));
        let right = (i64::from(area.top_left.x) + i64::from(area.size.width))
            .clamp(0, i64::from(E1003_WIDTH));
        let bottom = (i64::from(area.top_left.y) + i64::from(area.size.height))
            .clamp(0, i64::from(E1003_HEIGHT));
        if right <= left || bottom <= top {
            return Ok(());
        }

        let luma = color.luma() & 0x0f;
        let packed = luma | (luma << 4);
        let left = left as usize;
        let right = right as usize;
        for y in top as usize..bottom as usize {
            let row_start = y * E1003_ROW_BYTES;
            let mut first = left;
            let mut end = right;

            if first & 1 == 1 {
                let byte = &mut self.pixels[row_start + first / 2];
                *byte = (*byte & 0xf0) | luma;
                first += 1;
            }
            if end & 1 == 1 {
                end -= 1;
                let byte = &mut self.pixels[row_start + end / 2];
                *byte = (*byte & 0x0f) | (luma << 4);
            }
            if first < end {
                self.pixels[row_start + first / 2..row_start + end / 2].fill(packed);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embedded_graphics::prelude::DrawTarget;

    #[test]
    fn native_dimensions_and_default_packing_are_exact() {
        let frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        assert_eq!(frame.as_bytes().len(), 1_314_144);
        assert!(frame.as_bytes().iter().all(|byte| *byte == 0xff));
    }

    #[test]
    fn even_pixel_is_high_nibble_and_odd_pixel_is_low_nibble() {
        let mut frame = Gray4FrameBuffer::try_new(Gray4::BLACK).unwrap();
        frame.set_pixel(Point::new(0, 0), Gray4::new(3));
        frame.set_pixel(Point::new(1, 0), Gray4::new(5));
        assert_eq!(frame.as_bytes()[0], 0x35);
        assert_eq!(frame.pixel(Point::new(0, 0)), Some(Gray4::new(3)));
        assert_eq!(frame.pixel(Point::new(1, 0)), Some(Gray4::new(5)));
    }

    #[test]
    fn draw_target_clips_out_of_bounds_pixels() {
        let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        frame
            .draw_iter([
                Pixel(Point::new(-1, 0), Gray4::BLACK),
                Pixel(Point::new(1872, 0), Gray4::BLACK),
                Pixel(Point::new(10, 12), Gray4::new(7)),
            ])
            .unwrap();
        assert_eq!(frame.pixel(Point::new(10, 12)), Some(Gray4::new(7)));
    }

    #[test]
    fn solid_fill_writes_packed_spans_and_preserves_boundary_nibbles() {
        let mut frame = Gray4FrameBuffer::try_new(Gray4::new(2)).unwrap();
        frame
            .fill_solid(
                &Rectangle::new(Point::new(1, 1), Size::new(4, 2)),
                Gray4::new(9),
            )
            .unwrap();

        assert_eq!(&frame.row(0).unwrap()[..3], &[0x22, 0x22, 0x22]);
        assert_eq!(&frame.row(1).unwrap()[..3], &[0x29, 0x99, 0x92]);
        assert_eq!(&frame.row(2).unwrap()[..3], &[0x29, 0x99, 0x92]);
        assert_eq!(&frame.row(3).unwrap()[..3], &[0x22, 0x22, 0x22]);
    }

    #[test]
    fn solid_fill_clips_negative_and_oversized_rectangles() {
        let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        frame
            .fill_solid(
                &Rectangle::new(Point::new(-3, -2), Size::new(5, 4)),
                Gray4::BLACK,
            )
            .unwrap();
        assert_eq!(&frame.row(0).unwrap()[..2], &[0x00, 0xff]);
        assert_eq!(&frame.row(1).unwrap()[..2], &[0x00, 0xff]);
        assert_eq!(&frame.row(2).unwrap()[..2], &[0xff, 0xff]);

        frame
            .fill_solid(
                &Rectangle::new(
                    Point::new(E1003_WIDTH as i32 - 1, E1003_HEIGHT as i32 - 1),
                    Size::new(u32::MAX, u32::MAX),
                ),
                Gray4::BLACK,
            )
            .unwrap();
        assert_eq!(
            frame.pixel(Point::new(E1003_WIDTH as i32 - 1, E1003_HEIGHT as i32 - 1)),
            Some(Gray4::BLACK)
        );
    }

    #[test]
    fn identical_frames_have_no_damage() {
        let frame = Gray4FrameBuffer::try_new(Gray4::new(7)).unwrap();
        assert_eq!(frame.damage_against(&frame), None);
        assert_eq!(frame.damage_against(&frame.clone()), None);
    }

    #[test]
    fn damage_bounds_are_exact_to_individual_nibbles() {
        let front = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        let cases = [
            (Point::new(0, 0), DamageRect::new(0, 0, 1, 1)),
            (Point::new(1, 0), DamageRect::new(1, 0, 1, 1)),
            (Point::new(2, 17), DamageRect::new(2, 17, 1, 1)),
            (Point::new(3, 17), DamageRect::new(3, 17, 1, 1)),
            (
                Point::new(E1003_WIDTH as i32 - 2, E1003_HEIGHT as i32 - 1),
                DamageRect::new(E1003_WIDTH - 2, E1003_HEIGHT - 1, 1, 1),
            ),
            (
                Point::new(E1003_WIDTH as i32 - 1, E1003_HEIGHT as i32 - 1),
                DamageRect::new(E1003_WIDTH - 1, E1003_HEIGHT - 1, 1, 1),
            ),
        ];

        for (point, expected) in cases {
            let mut back = front.clone();
            back.set_pixel(point, Gray4::BLACK);
            assert_eq!(front.damage_against(&back), Some(expected), "{point:?}");
            assert_eq!(back.damage_against(&front), Some(expected), "{point:?}");
        }
    }

    #[test]
    fn damage_unions_distant_changes_without_under_reporting() {
        let front = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        let mut back = front.clone();
        let changed = [
            Point::new(101, 93),
            Point::new(1400, 700),
            Point::new(1869, 1201),
        ];
        for point in changed {
            back.set_pixel(point, Gray4::new(3));
        }

        let damage = front.damage_against(&back).unwrap();
        assert_eq!(damage, DamageRect::new(101, 93, 1769, 1109));
        for point in changed {
            assert!(damage.contains(point.x as u32, point.y as u32));
        }

        back.set_pixel(Point::new(0, 0), Gray4::BLACK);
        back.set_pixel(
            Point::new(E1003_WIDTH as i32 - 1, E1003_HEIGHT as i32 - 1),
            Gray4::BLACK,
        );
        assert_eq!(front.damage_against(&back), Some(DamageRect::FULL_SCREEN));
    }

    #[test]
    fn damage_detects_each_possible_bit_in_both_packed_nibbles() {
        let front = Gray4FrameBuffer::try_new(Gray4::BLACK).unwrap();
        for luma in 1..=15 {
            for x in [100, 101] {
                let mut back = front.clone();
                back.set_pixel(Point::new(x, 200), Gray4::new(luma));
                assert_eq!(
                    front.damage_against(&back),
                    Some(DamageRect::new(x as u32, 200, 1, 1))
                );
            }
        }
    }
}
