//! Image preparation for the Seeed Studio reTerminal E1003.
//!
//! The ED103TC2 panel is driven as an 1872 x 1404, 16-level grayscale
//! framebuffer. OpenDisplay calls this color scheme 6 and expects two palette
//! indices per byte, with the left pixel in the high nibble.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use epaper_dithering_core::composite::composite_rgba_on_white;
use epaper_dithering_core::palettes::ColorScheme;
use epaper_dithering_core::types::ImageBuffer as DitherImageBuffer;
use epaper_dithering_core::{DitherConfig, dither};
use image::imageops::{self, FilterType};
use image::{DynamicImage, Rgb, RgbImage, Rgba, RgbaImage};

/// Native landscape width reported by the E1003 OpenDisplay preset.
pub const E1003_WIDTH: u32 = 1872;
/// Native landscape height reported by the E1003 OpenDisplay preset.
pub const E1003_HEIGHT: u32 = 1404;
/// OpenDisplay panel IC value for ED103TC2 in 4bpp/16-gray mode.
pub const E1003_PANEL_IC: u16 = 3001;
/// OpenDisplay wire color scheme for 16-level grayscale.
pub const E1003_COLOR_SCHEME: u8 = 6;
/// Bits per pixel consumed by the FastEPD/IT8951 framebuffer.
pub const E1003_BITS_PER_PIXEL: u8 = 4;
/// Exact uncompressed size of one E1003 grayscale framebuffer.
pub const E1003_FRAME_BYTES: usize = (E1003_WIDTH as usize).div_ceil(2) * E1003_HEIGHT as usize;

const WHITE_RGBA: Rgba<u8> = Rgba([255, 255, 255, 255]);

/// How a source image is mapped to the display dimensions.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum FitMode {
    /// Distort the source to exactly fill the display.
    Stretch,
    /// Preserve aspect ratio and center the result on a white canvas.
    #[default]
    Contain,
    /// Preserve aspect ratio, fill the display, and center-crop overflow.
    Cover,
    /// Keep native resolution, center-cropping or padding without scaling.
    Crop,
}

impl fmt::Display for FitMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stretch => "stretch",
            Self::Contain => "contain",
            Self::Cover => "cover",
            Self::Crop => "crop",
        })
    }
}

impl FromStr for FitMode {
    type Err = ImageError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "stretch" => Ok(Self::Stretch),
            "contain" => Ok(Self::Contain),
            "cover" => Ok(Self::Cover),
            "crop" => Ok(Self::Crop),
            _ => Err(ImageError::InvalidFitMode(value.to_owned())),
        }
    }
}

/// Clockwise source-image rotation, applied before fitting.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Rotation {
    #[default]
    Rotate0 = 0,
    Rotate90 = 90,
    Rotate180 = 180,
    Rotate270 = 270,
}

impl fmt::Display for Rotation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", *self as u16)
    }
}

impl TryFrom<u16> for Rotation {
    type Error = ImageError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Rotate0),
            90 => Ok(Self::Rotate90),
            180 => Ok(Self::Rotate180),
            270 => Ok(Self::Rotate270),
            _ => Err(ImageError::InvalidRotation(value.to_string())),
        }
    }
}

impl FromStr for Rotation {
    type Err = ImageError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let degrees = value
            .parse::<u16>()
            .map_err(|_| ImageError::InvalidRotation(value.to_owned()))?;
        Self::try_from(degrees)
    }
}

/// Image processing controls used before an upload.
#[derive(Debug, Clone, PartialEq)]
pub struct ImageOptions {
    pub fit: FitMode,
    pub rotation: Rotation,
    /// Native `epaper-dithering-core` controls. The default is Burkes error
    /// diffusion with serpentine scanning and preprocessing disabled.
    pub dither: DitherConfig,
}

impl Default for ImageOptions {
    fn default() -> Self {
        Self {
            fit: FitMode::Contain,
            rotation: Rotation::Rotate0,
            dither: DitherConfig::default(),
        }
    }
}

/// A display-ready grayscale image and a viewable palette-index representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedImage {
    pub width: u32,
    pub height: u32,
    /// One grayscale palette index per pixel (`0` black through `15` white).
    pub indices: Vec<u8>,
    /// OpenDisplay/IT8951 4bpp bytes, row-major and high-nibble first.
    pub frame: Vec<u8>,
}

impl PreparedImage {
    /// Construct an RGB preview using the exact 16 display gray levels.
    #[must_use]
    pub fn preview(&self) -> RgbImage {
        let mut pixels = Vec::with_capacity(self.indices.len() * 3);
        for &index in &self.indices {
            let gray = index.saturating_mul(17);
            pixels.extend_from_slice(&[gray, gray, gray]);
        }

        RgbImage::from_raw(self.width, self.height, pixels)
            .expect("prepared image dimensions and palette index count are consistent")
    }

    /// Save a lossless view of the dithered pixels for inspection.
    pub fn save_preview(&self, path: impl AsRef<Path>) -> Result<(), ImageError> {
        self.preview().save(path).map_err(ImageError::Save)
    }

    /// Borrow the exact bytes that must be uploaded to OpenDisplay.
    #[must_use]
    pub fn frame_bytes(&self) -> &[u8] {
        &self.frame
    }
}

/// Errors raised while fitting, dithering, packing, or saving an image.
#[derive(Debug)]
pub enum ImageError {
    InvalidDimensions { width: u32, height: u32 },
    InvalidPixelCount { expected: usize, actual: usize },
    InvalidPaletteIndex { offset: usize, value: u8 },
    InvalidFitMode(String),
    InvalidRotation(String),
    Save(image::ImageError),
}

impl fmt::Display for ImageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDimensions { width, height } => {
                write!(
                    formatter,
                    "image dimensions must be non-zero, got {width}x{height}"
                )
            }
            Self::InvalidPixelCount { expected, actual } => {
                write!(
                    formatter,
                    "expected {expected} palette indices, got {actual}"
                )
            }
            Self::InvalidPaletteIndex { offset, value } => {
                write!(
                    formatter,
                    "palette index {value} at pixel {offset} exceeds 4bpp"
                )
            }
            Self::InvalidFitMode(value) => write!(formatter, "unknown image fit mode: {value}"),
            Self::InvalidRotation(value) => {
                write!(formatter, "unsupported clockwise rotation: {value}")
            }
            Self::Save(error) => write!(formatter, "failed to save image preview: {error}"),
        }
    }
}

impl std::error::Error for ImageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Save(error) => Some(error),
            _ => None,
        }
    }
}

/// Rotate, fit, dither, and encode a source image for the E1003.
pub fn prepare_e1003(
    source: &DynamicImage,
    options: &ImageOptions,
) -> Result<PreparedImage, ImageError> {
    prepare_grayscale16(source, E1003_WIDTH, E1003_HEIGHT, options)
}

/// Rotate, fit, dither, and encode a 16-level grayscale image.
///
/// This general form is useful for tests and for future OpenDisplay panels that
/// use the same wire format. E1003 callers should normally use
/// [`prepare_e1003`].
pub fn prepare_grayscale16(
    source: &DynamicImage,
    width: u32,
    height: u32,
    options: &ImageOptions,
) -> Result<PreparedImage, ImageError> {
    validate_dimensions(width, height)?;

    // Keep alpha through fitting, matching py-opendisplay. The dithering core's
    // shared compositor then flattens transparent pixels onto white.
    let source = source.to_rgba8();
    let rotated = rotate_image(&source, options.rotation);
    let fitted = fit_image(&rotated, width, height, options.fit)?;
    let rgb_bytes = composite_rgba_on_white(fitted.as_raw())
        .expect("an RgbaImage always contains complete four-byte pixels");
    let dither_source = DitherImageBuffer::new(&rgb_bytes, width as usize);
    let indices = dither(
        &dither_source,
        ColorScheme::Grayscale16,
        options.dither.clone(),
    );
    let frame = pack_4bpp(&indices, width, height)?;

    Ok(PreparedImage {
        width,
        height,
        indices,
        frame,
    })
}

/// Apply a clockwise source rotation.
#[must_use]
pub fn rotate_image(source: &RgbaImage, rotation: Rotation) -> RgbaImage {
    match rotation {
        Rotation::Rotate0 => source.clone(),
        Rotation::Rotate90 => imageops::rotate90(source),
        Rotation::Rotate180 => imageops::rotate180(source),
        Rotation::Rotate270 => imageops::rotate270(source),
    }
}

/// Fit an RGBA image to exact dimensions, padding with opaque white.
pub fn fit_image(
    source: &RgbaImage,
    width: u32,
    height: u32,
    mode: FitMode,
) -> Result<RgbaImage, ImageError> {
    validate_dimensions(width, height)?;
    validate_dimensions(source.width(), source.height())?;

    match mode {
        FitMode::Stretch => Ok(imageops::resize(
            source,
            width,
            height,
            FilterType::Lanczos3,
        )),
        FitMode::Contain => fit_contain(source, width, height),
        FitMode::Cover => fit_cover(source, width, height),
        FitMode::Crop => Ok(fit_crop(source, width, height)),
    }
}

fn fit_contain(source: &RgbaImage, width: u32, height: u32) -> Result<RgbaImage, ImageError> {
    let (scaled_width, scaled_height) =
        contain_dimensions(source.width(), source.height(), width, height);
    let resized = imageops::resize(source, scaled_width, scaled_height, FilterType::Lanczos3);
    let mut canvas = RgbaImage::from_pixel(width, height, WHITE_RGBA);
    let left = (width - scaled_width) / 2;
    let top = (height - scaled_height) / 2;
    imageops::replace(&mut canvas, &resized, i64::from(left), i64::from(top));
    Ok(canvas)
}

fn fit_cover(source: &RgbaImage, width: u32, height: u32) -> Result<RgbaImage, ImageError> {
    let (scaled_width, scaled_height) =
        cover_dimensions(source.width(), source.height(), width, height);
    let resized = imageops::resize(source, scaled_width, scaled_height, FilterType::Lanczos3);
    let left = (scaled_width - width) / 2;
    let top = (scaled_height - height) / 2;
    Ok(imageops::crop_imm(&resized, left, top, width, height).to_image())
}

fn fit_crop(source: &RgbaImage, width: u32, height: u32) -> RgbaImage {
    let crop_width = source.width().min(width);
    let crop_height = source.height().min(height);
    let source_left = (source.width() - crop_width) / 2;
    let source_top = (source.height() - crop_height) / 2;
    let cropped =
        imageops::crop_imm(source, source_left, source_top, crop_width, crop_height).to_image();

    if crop_width == width && crop_height == height {
        return cropped;
    }

    let mut canvas = RgbaImage::from_pixel(width, height, WHITE_RGBA);
    let left = (width - crop_width) / 2;
    let top = (height - crop_height) / 2;
    imageops::replace(&mut canvas, &cropped, i64::from(left), i64::from(top));
    canvas
}

fn contain_dimensions(
    source_width: u32,
    source_height: u32,
    width: u32,
    height: u32,
) -> (u32, u32) {
    let source_is_wider =
        u64::from(source_width) * u64::from(height) > u64::from(width) * u64::from(source_height);

    if source_is_wider {
        let scaled_height = rounded_ratio(source_height, width, source_width).clamp(1, height);
        (width, scaled_height)
    } else {
        let scaled_width = rounded_ratio(source_width, height, source_height).clamp(1, width);
        (scaled_width, height)
    }
}

fn cover_dimensions(source_width: u32, source_height: u32, width: u32, height: u32) -> (u32, u32) {
    let source_is_wider =
        u64::from(source_width) * u64::from(height) > u64::from(width) * u64::from(source_height);

    if source_is_wider {
        (
            ceil_ratio(source_width, height, source_height).max(width),
            height,
        )
    } else {
        (
            width,
            ceil_ratio(source_height, width, source_width).max(height),
        )
    }
}

fn rounded_ratio(value: u32, numerator: u32, denominator: u32) -> u32 {
    let product = u64::from(value) * u64::from(numerator);
    ((product + u64::from(denominator) / 2) / u64::from(denominator)) as u32
}

fn ceil_ratio(value: u32, numerator: u32, denominator: u32) -> u32 {
    let product = u64::from(value) * u64::from(numerator);
    product.div_ceil(u64::from(denominator)) as u32
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), ImageError> {
    if width == 0 || height == 0 {
        Err(ImageError::InvalidDimensions { width, height })
    } else {
        Ok(())
    }
}

/// Pack grayscale palette indices into OpenDisplay's 4bpp wire format.
///
/// Every row begins on a byte boundary. The first pixel occupies the high
/// nibble and the second the low nibble. As in py-opendisplay, an odd-width
/// row's unused low nibble is zero-filled.
pub fn pack_4bpp(indices: &[u8], width: u32, height: u32) -> Result<Vec<u8>, ImageError> {
    validate_dimensions(width, height)?;
    let expected = (width as usize)
        .checked_mul(height as usize)
        .ok_or(ImageError::InvalidDimensions { width, height })?;
    if indices.len() != expected {
        return Err(ImageError::InvalidPixelCount {
            expected,
            actual: indices.len(),
        });
    }

    if let Some((offset, &value)) = indices.iter().enumerate().find(|(_, value)| **value > 0x0f) {
        return Err(ImageError::InvalidPaletteIndex { offset, value });
    }

    let row_bytes = (width as usize).div_ceil(2);
    let mut packed = Vec::with_capacity(row_bytes * height as usize);
    let width = width as usize;
    for row in indices.chunks_exact(width) {
        let mut pixels = row.chunks_exact(2);
        for pair in &mut pixels {
            packed.push((pair[0] << 4) | pair[1]);
        }
        if let Some(&last) = pixels.remainder().first() {
            packed.push(last << 4);
        }
    }

    Ok(packed)
}

/// Build an exact-size E1003 test image containing all 16 native gray levels.
///
/// Since 1872 is divisible by 16, every vertical swatch is exactly 117 pixels
/// wide. The result is already palette-exact, so every dithering mode supported
/// by `epaper-dithering-core` preserves it when preprocessing is disabled.
#[must_use]
pub fn generate_e1003_test_pattern() -> RgbImage {
    RgbImage::from_fn(E1003_WIDTH, E1003_HEIGHT, |x, _| {
        let level = ((x * 16) / E1003_WIDTH).min(15) as u8;
        let gray = level * 17;
        Rgb([gray, gray, gray])
    })
}

/// Save a lossless preview of a prepared image.
pub fn save_preview(prepared: &PreparedImage, path: impl AsRef<Path>) -> Result<(), ImageError> {
    prepared.save_preview(path)
}

#[cfg(test)]
mod tests {
    use epaper_dithering_core::enums::DitherMode;
    use image::{GenericImageView, ImageFormat};
    use tempfile::tempdir;

    use super::*;

    fn pixel(gray: u8) -> Rgba<u8> {
        Rgba([gray, gray, gray, 255])
    }

    #[test]
    fn e1003_contract_constants_are_consistent() {
        assert_eq!(E1003_PANEL_IC, 3001);
        assert_eq!(E1003_COLOR_SCHEME, 6);
        assert_eq!(E1003_BITS_PER_PIXEL, 4);
        assert_eq!(E1003_FRAME_BYTES, 1_314_144);
        assert_eq!(
            E1003_FRAME_BYTES,
            E1003_WIDTH as usize * E1003_HEIGHT as usize / 2
        );
    }

    #[test]
    fn pack_4bpp_is_high_nibble_first_and_row_aligned() {
        let packed = pack_4bpp(&[3, 5, 15, 1, 2, 14], 3, 2).unwrap();
        assert_eq!(packed, [0x35, 0xf0, 0x12, 0xe0]);
    }

    #[test]
    fn pack_4bpp_rejects_bad_counts_and_indices() {
        assert!(matches!(
            pack_4bpp(&[0, 1, 2], 2, 2),
            Err(ImageError::InvalidPixelCount {
                expected: 4,
                actual: 3
            })
        ));
        assert!(matches!(
            pack_4bpp(&[0, 16], 2, 1),
            Err(ImageError::InvalidPaletteIndex {
                offset: 1,
                value: 16
            })
        ));
    }

    #[test]
    fn clockwise_rotation_matches_py_opendisplay() {
        let mut source = RgbaImage::new(2, 2);
        source.put_pixel(0, 0, Rgba([255, 0, 0, 255]));
        source.put_pixel(1, 0, Rgba([0, 255, 0, 255]));
        source.put_pixel(0, 1, Rgba([0, 0, 255, 255]));
        source.put_pixel(1, 1, Rgba([255, 255, 0, 255]));

        let clockwise = rotate_image(&source, Rotation::Rotate90);
        assert_eq!(clockwise.get_pixel(0, 0), &Rgba([0, 0, 255, 255]));
        assert_eq!(clockwise.get_pixel(1, 0), &Rgba([255, 0, 0, 255]));
        assert_eq!(clockwise.get_pixel(0, 1), &Rgba([255, 255, 0, 255]));
        assert_eq!(clockwise.get_pixel(1, 1), &Rgba([0, 255, 0, 255]));
    }

    #[test]
    fn contain_preserves_aspect_ratio_and_pads_white() {
        let source = RgbaImage::from_pixel(4, 2, pixel(0));
        let fitted = fit_image(&source, 4, 4, FitMode::Contain).unwrap();

        assert_eq!(fitted.dimensions(), (4, 4));
        assert_eq!(fitted.get_pixel(0, 0), &WHITE_RGBA);
        assert_eq!(fitted.get_pixel(0, 1), &pixel(0));
        assert_eq!(fitted.get_pixel(0, 2), &pixel(0));
        assert_eq!(fitted.get_pixel(0, 3), &WHITE_RGBA);
    }

    #[test]
    fn cover_preserves_aspect_ratio_and_center_crops() {
        let mut source = RgbaImage::from_pixel(4, 2, pixel(0));
        for y in 0..2 {
            source.put_pixel(0, y, pixel(51));
            source.put_pixel(3, y, pixel(204));
        }

        let fitted = fit_image(&source, 2, 2, FitMode::Cover).unwrap();
        assert_eq!(fitted.dimensions(), (2, 2));
        // The source already has the target height, so the outer columns are cropped.
        assert_eq!(fitted.get_pixel(0, 0), &pixel(0));
        assert_eq!(fitted.get_pixel(1, 0), &pixel(0));
    }

    #[test]
    fn crop_does_not_scale_and_pads_smaller_images() {
        let source = RgbaImage::from_pixel(2, 2, pixel(34));
        let fitted = fit_image(&source, 4, 4, FitMode::Crop).unwrap();

        assert_eq!(fitted.get_pixel(0, 0), &WHITE_RGBA);
        assert_eq!(fitted.get_pixel(1, 1), &pixel(34));
        assert_eq!(fitted.get_pixel(2, 2), &pixel(34));
        assert_eq!(fitted.get_pixel(3, 3), &WHITE_RGBA);
    }

    #[test]
    fn native_grayscale16_dither_and_pack_are_exact() {
        let source = RgbImage::from_fn(16, 1, |x, _| {
            let gray = x as u8 * 17;
            Rgb([gray, gray, gray])
        });
        let options = ImageOptions {
            fit: FitMode::Stretch,
            dither: DitherConfig {
                mode: DitherMode::None,
                ..DitherConfig::default()
            },
            ..ImageOptions::default()
        };
        let prepared =
            prepare_grayscale16(&DynamicImage::ImageRgb8(source), 16, 1, &options).unwrap();

        assert_eq!(prepared.indices, (0..16).collect::<Vec<_>>());
        assert_eq!(
            prepared.frame,
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
    }

    #[test]
    fn transparent_input_is_composited_on_white() {
        let source = DynamicImage::ImageRgba8(RgbaImage::from_pixel(1, 1, Rgba([0, 0, 0, 0])));
        let options = ImageOptions {
            fit: FitMode::Stretch,
            dither: DitherConfig {
                mode: DitherMode::None,
                ..DitherConfig::default()
            },
            ..ImageOptions::default()
        };
        let prepared = prepare_grayscale16(&source, 1, 1, &options).unwrap();

        assert_eq!(prepared.indices, [15]);
        assert_eq!(prepared.frame, [0xf0]);
    }

    #[test]
    fn generated_pattern_has_all_sixteen_levels() {
        let pattern = generate_e1003_test_pattern();
        assert_eq!(pattern.dimensions(), (E1003_WIDTH, E1003_HEIGHT));

        for level in 0..16u32 {
            let x = level * (E1003_WIDTH / 16);
            let expected = level as u8 * 17;
            assert_eq!(
                pattern.get_pixel(x, 0),
                &Rgb([expected, expected, expected])
            );
        }
    }

    #[test]
    fn preview_saves_lossless_palette_levels() {
        let prepared = PreparedImage {
            width: 2,
            height: 1,
            indices: vec![0, 15],
            frame: vec![0x0f],
        };
        let directory = tempdir().unwrap();
        let path = directory.path().join("preview.png");
        prepared.save_preview(&path).unwrap();

        let decoded = image::open(path).unwrap();
        assert_eq!(decoded.dimensions(), (2, 1));
        assert_eq!(decoded.to_rgb8().get_pixel(0, 0), &Rgb([0, 0, 0]));
        assert_eq!(decoded.to_rgb8().get_pixel(1, 0), &Rgb([255, 255, 255]));
        assert_eq!(
            ImageFormat::from_path("preview.png").unwrap(),
            ImageFormat::Png
        );
    }
}
