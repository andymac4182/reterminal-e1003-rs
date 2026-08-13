use std::{
    env,
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use e1003_ui::{
    DashboardModel, DashboardPreset, DashboardRenderer, E1003_HEIGHT, E1003_WIDTH, Gray4FrameBuffer,
};
use embedded_graphics::pixelcolor::{Gray4, GrayColor};
use png::{BitDepth, ColorType, Encoder};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [] => {
            let output = PathBuf::from("e1003-dashboard-preview.pgm");
            let pixels = render(&DashboardModel::default())?;
            write_pgm(&output, E1003_WIDTH, E1003_HEIGHT, &pixels)?;
            println!("wrote {}", output.display());
        }
        [flag, directory] if flag == "--all" => render_all(Path::new(directory))?,
        [flag, preset, output] if flag == "--preset" => {
            let slug = preset.to_string_lossy();
            let preset = DashboardPreset::from_slug(&slug)
                .ok_or_else(|| format!("unknown preset {slug:?}"))?;
            let pixels = render(&model_for_preset(preset))?;
            write_by_extension(Path::new(output), &pixels)?;
            println!("wrote {}", Path::new(output).display());
        }
        [flag, input, output] if flag == "--model" => {
            let bytes = fs::read(input)?;
            let model: DashboardModel = serde_json::from_slice(&bytes)?;
            if let Err(error) = model.validate() {
                return Err(error.to_string().into());
            }
            let pixels = render(&model)?;
            write_by_extension(Path::new(output), &pixels)?;
            println!("wrote {}", Path::new(output).display());
        }
        _ => {
            return Err(
                "usage: render_dashboard [--all DIR | --preset NAME OUTPUT.{pgm,png} | --model INPUT.json OUTPUT.{pgm,png}]"
                    .into(),
            );
        }
    }
    Ok(())
}

fn model_for_preset(preset: DashboardPreset) -> DashboardModel {
    let json = match preset {
        DashboardPreset::Classic => include_str!("../presets/classic.json"),
        DashboardPreset::Executive => include_str!("../presets/executive.json"),
        DashboardPreset::Industrial => include_str!("../presets/industrial.json"),
        DashboardPreset::Newspaper => include_str!("../presets/newspaper.json"),
        DashboardPreset::Terminal => include_str!("../presets/terminal.json"),
        DashboardPreset::Minimal => include_str!("../presets/minimal.json"),
        DashboardPreset::Blueprint => include_str!("../presets/blueprint.json"),
        DashboardPreset::Accessibility => include_str!("../presets/accessibility.json"),
    };
    serde_json::from_str(json).expect("checked-in preset JSON must be valid")
}

fn render(model: &DashboardModel) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE)?;
    DashboardRenderer::render(&mut frame, model).unwrap();
    let mut pixels = Vec::with_capacity((E1003_WIDTH * E1003_HEIGHT) as usize);
    for byte in frame.as_bytes() {
        pixels.push((byte >> 4) * 17);
        pixels.push((byte & 0x0f) * 17);
    }
    Ok(pixels)
}

fn render_all(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(directory)?;
    let mut rendered = Vec::with_capacity(DashboardPreset::ALL.len());
    for preset in DashboardPreset::ALL {
        let pixels = render(&model_for_preset(preset))?;
        let pgm = directory.join(format!("{}.pgm", preset.slug()));
        let png = directory.join(format!("{}.png", preset.slug()));
        write_pgm(&pgm, E1003_WIDTH, E1003_HEIGHT, &pixels)?;
        write_png(&png, E1003_WIDTH, E1003_HEIGHT, &pixels)?;
        println!("wrote {} and {}", pgm.display(), png.display());
        rendered.push(pixels);
    }
    let (width, height, contact) = contact_sheet(&rendered);
    let pgm = directory.join("all-presets-contact-sheet.pgm");
    let png = directory.join("all-presets-contact-sheet.png");
    write_pgm(&pgm, width, height, &contact)?;
    write_png(&png, width, height, &contact)?;
    println!("wrote {} and {}", pgm.display(), png.display());
    Ok(())
}

fn contact_sheet(frames: &[Vec<u8>]) -> (u32, u32, Vec<u8>) {
    const SCALE: u32 = 4;
    const COLUMNS: u32 = 4;
    let thumb_width = E1003_WIDTH / SCALE;
    let thumb_height = E1003_HEIGHT / SCALE;
    let rows = (frames.len() as u32).div_ceil(COLUMNS);
    let width = thumb_width * COLUMNS;
    let height = thumb_height * rows;
    let mut output = vec![255; (width * height) as usize];
    for (index, frame) in frames.iter().enumerate() {
        let origin_x = index as u32 % COLUMNS * thumb_width;
        let origin_y = index as u32 / COLUMNS * thumb_height;
        for y in 0..thumb_height {
            for x in 0..thumb_width {
                let source = ((y * SCALE) * E1003_WIDTH + x * SCALE) as usize;
                let target = ((origin_y + y) * width + origin_x + x) as usize;
                output[target] = frame[source];
            }
        }
    }
    (width, height, output)
}

fn write_by_extension(path: &Path, pixels: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("png") => write_png(path, E1003_WIDTH, E1003_HEIGHT, pixels),
        Some("pgm") => write_pgm(path, E1003_WIDTH, E1003_HEIGHT, pixels),
        _ => Err("output extension must be .pgm or .png".into()),
    }
}

fn write_pgm(
    path: &Path,
    width: u32,
    height: u32,
    pixels: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut writer = BufWriter::new(File::create(path)?);
    write!(writer, "P5\n{width} {height}\n255\n")?;
    writer.write_all(pixels)?;
    writer.flush()?;
    Ok(())
}

fn write_png(
    path: &Path,
    width: u32,
    height: u32,
    pixels: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = BufWriter::new(File::create(path)?);
    let mut encoder = Encoder::new(writer, width, height);
    encoder.set_color(ColorType::Grayscale);
    encoder.set_depth(BitDepth::Eight);
    encoder.write_header()?.write_image_data(pixels)?;
    Ok(())
}
