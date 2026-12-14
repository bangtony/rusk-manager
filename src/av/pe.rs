//! A small, bounds-checked PE parser (guide §9.4): headers, sections with entropy, entry point,
//! imports, embedded signature directory, overlay. Malformed input yields `None`/partial data,
//! never a panic.

#[derive(Clone, Debug, Default)]
pub struct Section {
    pub name: String,
    pub vaddr: u32,
    pub vsize: u32,
    pub raw_ptr: u32,
    pub raw_size: u32,
    pub chars: u32,
    pub entropy: f32,
}

impl Section {
    pub fn exec(&self) -> bool {
        self.chars & 0x2000_0000 != 0 || self.chars & 0x20 != 0
    }
    pub fn write(&self) -> bool {
        self.chars & 0x8000_0000 != 0
    }
}

#[derive(Clone, Debug, Default)]
pub struct Pe {
    pub machine: u16,
    pub is64: bool,
    pub dll: bool,
    pub timestamp: u32,
    pub entry: u32,
    pub subsystem: u16,
    pub sections: Vec<Section>,
    pub imports: Vec<(String, Vec<String>)>,
    pub has_cert_dir: bool,
    pub overlay: u64,
    pub dotnet: bool,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap_or_default()))
}

pub fn entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f32;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f32 / n;
        -p * p.log2()
    }).sum()
}

fn cstr(b: &[u8], o: usize, max: usize) -> Option<String> {
    let s = b.get(o..)?;
    let end = s.iter().take(max).position(|&c| c == 0)?;
    Some(String::from_utf8_lossy(&s[..end]).to_string())
}

/// `data`: the file (or its first part); `file_len`: the real size (for the overlay).
pub fn parse(data: &[u8], file_len: u64) -> Option<Pe> {
    if data.get(..2)? != b"MZ" {
        return None;
    }
    let lfanew = u32_at(data, 0x3C)? as usize;
    if lfanew > data.len().saturating_sub(24) || data.get(lfanew..lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = lfanew + 4;
    let machine = u16_at(data, coff)?;
    let nsec = u16_at(data, coff + 2)? as usize;
    let timestamp = u32_at(data, coff + 4)?;
    let opt_size = u16_at(data, coff + 16)? as usize;
    let chars = u16_at(data, coff + 18)?;
    let opt = coff + 20;
    let magic = u16_at(data, opt)?;
    if magic != 0x10b && magic != 0x20b {
        return None;
    }
    let is64 = magic == 0x20b;
    let entry = u32_at(data, opt + 16)?;
    let subsystem = u16_at(data, opt + 68)?;
    let dd = opt + if is64 { 112 } else { 96 };
    let ndd = u32_at(data, opt + if is64 { 108 } else { 92 }).unwrap_or(0).min(16) as usize;
    let dir = |i: usize| -> (u32, u32) { if i < ndd { (u32_at(data, dd + i * 8).unwrap_or(0), u32_at(data, dd + i * 8 + 4).unwrap_or(0)) } else { (0, 0) } };
    let mut pe = Pe { machine, is64, dll: chars & 0x2000 != 0, timestamp, entry, subsystem, ..Default::default() };
    let sec_tab = opt + opt_size;
    let mut max_end = 0u64;
    for i in 0..nsec.min(96) {
        let s = sec_tab + i * 40;
        let raw = data.get(s..s + 40)?;
        let name = String::from_utf8_lossy(&raw[..8]).trim_end_matches('\0').to_string();
        let sec = Section {
            name,
            vsize: u32_at(raw, 8)?,
            vaddr: u32_at(raw, 12)?,
            raw_size: u32_at(raw, 16)?,
            raw_ptr: u32_at(raw, 20)?,
            chars: u32_at(raw, 36)?,
            entropy: 0.0,
        };
        max_end = max_end.max(sec.raw_ptr as u64 + sec.raw_size as u64);
        pe.sections.push(sec);
    }
    for sec in &mut pe.sections {
        let a = sec.raw_ptr as usize;
        let b = a.saturating_add(sec.raw_size as usize).min(data.len());
        if a < b {
            sec.entropy = entropy(&data[a..b]);
        }
    }
    let (cert_off, cert_size) = dir(4);
    pe.has_cert_dir = cert_off != 0 && cert_size != 0;
    let cert_end = if pe.has_cert_dir { (cert_off as u64).saturating_add(cert_size as u64) } else { 0 };
    pe.overlay = file_len.saturating_sub(max_end.max(cert_end));
    pe.dotnet = dir(14).0 != 0;
    // Imports.
    let rva_to_off = |rva: u32| -> Option<usize> {
        pe.sections.iter().find(|s| {
            let span = s.vsize.max(s.raw_size);
            rva >= s.vaddr && (rva - s.vaddr) < span
        }).and_then(|s| (rva - s.vaddr).checked_add(s.raw_ptr).map(|o| o as usize))
    };
    let (imp_rva, _) = dir(1);
    if imp_rva != 0 {
        if let Some(mut d) = rva_to_off(imp_rva) {
            let mut total = 0;
            for _ in 0..256 {
                let (Some(ilt), Some(name_rva), Some(iat)) = (u32_at(data, d), u32_at(data, d + 12), u32_at(data, d + 16)) else { break };
                if name_rva == 0 {
                    break;
                }
                let dll = rva_to_off(name_rva).and_then(|o| cstr(data, o, 256)).unwrap_or_default();
                let mut funcs = Vec::new();
                let thunk_rva = if ilt != 0 { ilt } else { iat };
                if let Some(mut t) = rva_to_off(thunk_rva) {
                    for _ in 0..4096 {
                        let v = if is64 { u64_at(data, t) } else { u32_at(data, t).map(u64::from) };
                        let Some(v) = v else { break };
                        if v == 0 {
                            break;
                        }
                        let ordinal = if is64 { v & (1 << 63) != 0 } else { v & (1 << 31) != 0 };
                        if !ordinal {
                            if let Some(name) = rva_to_off(v as u32).and_then(|o| cstr(data, o + 2, 256)) {
                                funcs.push(name);
                            }
                        }
                        t += if is64 { 8 } else { 4 };
                        total += 1;
                        if total > 20000 {
                            break;
                        }
                    }
                }
                pe.imports.push((dll, funcs));
                d += 20;
            }
        }
    }
    Some(pe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_pe_never_panics() {
        assert!(parse(b"not a pe", 8).is_none());
        // Valid MZ + PE\0\0 but bogus optional header magic 0x9999.
        let mut buf = vec![0u8; 256];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x58..0x5A].copy_from_slice(&0x9999u16.to_le_bytes());
        assert!(parse(&buf, 256).is_none());
    }
}
