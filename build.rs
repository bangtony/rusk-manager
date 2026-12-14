use std::path::PathBuf;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;
const ICON_ID: u16 = 32512;
const LANG_EN_US: u16 = 0x0409;


fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

fn resource(out: &mut Vec<u8>, kind: u16, id: u16, flags: u16, lang: u16, data: &[u8]) {
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(32u32.to_le_bytes());
    out.extend([0xFF, 0xFF]);
    out.extend(kind.to_le_bytes());
    out.extend([0xFF, 0xFF]);
    out.extend(id.to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend(flags.to_le_bytes());
    out.extend(lang.to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend(data);
    pad4(out);
}

fn icon_resources(out: &mut Vec<u8>, ico: &[u8]) {
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    let mut group = Vec::new();
    group.extend(0u16.to_le_bytes());
    group.extend(1u16.to_le_bytes());
    group.extend((count as u16).to_le_bytes());
    for i in 0..count {
        let e = &ico[6 + i * 16..6 + (i + 1) * 16];
        let size = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let offset = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        let id = (i + 1) as u16;
        resource(out, RT_ICON, id, 0x1010, LANG_EN_US, &ico[offset..offset + size]);
        group.extend(&e[..12]);
        group.extend(id.to_le_bytes());
    }
    resource(out, RT_GROUP_ICON, ICON_ID, 0x1030, LANG_EN_US, &group);
}

fn version_node(key: &str, value: &[u8], value_len: u16, text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let mut node = vec![0, 0];
    node.extend(value_len.to_le_bytes());
    node.extend((text as u16).to_le_bytes());
    node.extend(utf16z(key));
    pad4(&mut node);
    node.extend(value);
    for child in children {
        pad4(&mut node);
        node.extend(child);
    }
    let len = node.len() as u16;
    node[..2].copy_from_slice(&len.to_le_bytes());
    node
}

fn version_info(version: &str) -> Vec<u8> {
    let parts: Vec<u16> = version.split('.').map(|p| p.parse().unwrap_or(0)).chain(std::iter::repeat(0)).take(4).collect();
    let ms = ((parts[0] as u32) << 16) | parts[1] as u32;
    let ls = ((parts[2] as u32) << 16) | parts[3] as u32;
    let mut fixed = Vec::new();
    for v in [0xFEEF04BDu32, 0x0001_0000, ms, ls, ms, ls, 0x3F, 0, 0x0004_0004, 1, 0, 0, 0] {
        fixed.extend(v.to_le_bytes());
    }
    let strings: Vec<Vec<u8>> = [
        ("FileDescription", "Rusk Manager"),
        ("FileVersion", version),
        ("InternalName", "rusk-manager"),
        ("OriginalFilename", "rusk-manager.exe"),
        ("ProductName", "Rusk Manager"),
        ("ProductVersion", version),
    ]
    .iter()
    .map(|(k, v)| version_node(k, &utf16z(v), (v.encode_utf16().count() + 1) as u16, true, &[]))
    .collect();
    let table = version_node("040904B0", &[], 0, true, &strings);
    let string_info = version_node("StringFileInfo", &[], 0, true, &[table]);
    let translation: Vec<u8> = [0x0409u16, 0x04B0].iter().flat_map(|v| v.to_le_bytes()).collect();
    let var = version_node("Translation", &translation, 4, false, &[]);
    let var_info = version_node("VarFileInfo", &[], 0, true, &[var]);
    version_node("VS_VERSION_INFO", &fixed, fixed.len() as u16, false, &[string_info, var_info])
}

fn main() {
    println!("cargo:rerun-if-changed=icons/icon.ico");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let ico = std::fs::read("icons/icon.ico").expect("icons/icon.ico");
    let mut res = Vec::new();
    resource(&mut res, 0, 0, 0, 0, &[]);
    icon_resources(&mut res, &ico);
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    resource(&mut res, RT_VERSION, 1, 0x0030, LANG_EN_US, &version_info(&version));
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("resources.res");
    std::fs::write(&out, res).expect("write resources.res");
    println!("cargo:rustc-link-arg-bins={}", out.display());
}
