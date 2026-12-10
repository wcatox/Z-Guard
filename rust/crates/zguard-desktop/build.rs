#[cfg(windows)]
include!("src/brand_svg.rs");

fn main() {
    println!("cargo:rerun-if-changed=src/brand_svg.rs");
    println!("cargo:rerun-if-changed=app.manifest");

    #[cfg(windows)]
    {
        let out_dir = std::path::PathBuf::from(
            std::env::var_os("OUT_DIR").expect("OUT_DIR is set for build scripts"),
        );
        let ico_path = out_dir.join("zguard.ico");
        build_multi_size_ico(LOGO_ZGUARD_SVG, &ico_path)
            .expect("failed to generate multi-size zguard.ico");

        let mut resource = winres::WindowsResource::new();
        resource.set_icon(ico_path.to_str().expect("valid UTF-8 ico path"));
        if std::env::var("PROFILE").as_deref() == Ok("release") {
            resource.set_manifest_file("app.manifest");
        }
        resource
            .compile()
            .expect("failed to compile Windows resources");
    }
}

#[cfg(windows)]
fn build_multi_size_ico(svg: &str, dest: &std::path::Path) -> Result<(), String> {
    let opt = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(svg.as_bytes(), &opt).map_err(|e| e.to_string())?;
    let sizes: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];

    let mut payloads: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for size in sizes {
        let mut pixmap = resvg::tiny_skia::Pixmap::new(size, size)
            .ok_or_else(|| format!("pixmap alloc failed for {size}"))?;
        let sx = size as f32 / tree.size().width();
        let sy = size as f32 / tree.size().height();
        let transform = resvg::tiny_skia::Transform::from_scale(sx, sy);
        resvg::render(&tree, transform, &mut pixmap.as_mut());
        payloads.push((size, encode_ico_dib(size, pixmap.data())));
    }

    let count = payloads.len() as u16;
    let mut ico = Vec::new();
    // ICONDIR
    ico.extend_from_slice(&[0, 0, 1, 0]);
    ico.extend_from_slice(&count.to_le_bytes());

    let mut offset: u32 = 6 + (count as u32) * 16;
    for (size, data) in &payloads {
        let dim: u8 = if *size >= 256 { 0 } else { *size as u8 };
        ico.push(dim);
        ico.push(dim);
        ico.push(0); // palette
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bpp
        ico.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in payloads {
        ico.extend_from_slice(&data);
    }

    std::fs::write(dest, ico).map_err(|e| e.to_string())
}

#[cfg(windows)]
fn encode_ico_dib(size: u32, premul_rgba: &[u8]) -> Vec<u8> {
    let and_stride = size.div_ceil(32) * 4;
    let and_len = (and_stride * size) as usize;
    let mut out = Vec::with_capacity(40 + (size * size * 4) as usize + and_len);

    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(size as i32).to_le_bytes());
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    // Bottom-up BGRA un-premultiplied rows
    for y in (0..size).rev() {
        let row_start = (y * size * 4) as usize;
        for x in 0..size {
            let idx = row_start + (x * 4) as usize;
            let r = premul_rgba[idx];
            let g = premul_rgba[idx + 1];
            let b = premul_rgba[idx + 2];
            let a = premul_rgba[idx + 3];
            if a == 0 {
                out.extend_from_slice(&[0, 0, 0, 0]);
            } else if a == 255 {
                out.extend_from_slice(&[b, g, r, 255]);
            } else {
                let af = f32::from(a) / 255.0;
                let un = |c: u8| ((f32::from(c) / af).round().clamp(0.0, 255.0)) as u8;
                out.extend_from_slice(&[un(b), un(g), un(r), a]);
            }
        }
    }

    out.resize(out.len() + and_len, 0);
    out
}
