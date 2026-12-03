//! Chip detection, in the spirit of STM32CubeProgrammer: read the debug ID register (its address depends on the
//! STM32 family) and the factory flash-size register, then look the result up in probe-rs's chip database.
//! Clone parts (GD32, CKS, Hitenx, ...) often copy these registers, so a hit is a strong hint, never a guarantee.
//! Everything raw we read is returned too, so an unknown part can still be identified by eye.

use anyhow::Result;
use probe_rs::config::{families, MemoryRegion};
use probe_rs::{Core, MemoryInterface, Session};
use serde_json::{json, Value};

type Ids = &'static [(u16, &'static str, &'static [&'static str])];
struct Group {
    id_addr: u64,
    fsize_addr: u64,
    ids: Ids,
}

const F1: &[&str] = &["STM32F101", "STM32F102", "STM32F103"];
const GROUPS: &[Group] = &[
    Group {
        id_addr: 0xE004_2000,
        fsize_addr: 0x1FFF_F7E0,
        ids: &[
            // STM32F1
            (0x410, "STM32F10x medium-density", F1),
            (0x412, "STM32F10x low-density", F1),
            (0x414, "STM32F10x high-density", F1),
            (0x430, "STM32F10x XL-density", F1),
            (
                0x418,
                "STM32F105/F107 connectivity",
                &["STM32F105", "STM32F107"],
            ),
            (0x420, "STM32F100 medium value-line", &["STM32F100"]),
            (0x428, "STM32F100 high value-line", &["STM32F100"]),
        ],
    },
    Group {
        id_addr: 0xE004_2000,
        fsize_addr: 0x1FFF_7A22,
        ids: &[
            // STM32F2 / F4
            (0x411, "STM32F2xx", &["STM32F2"]),
            (
                0x413,
                "STM32F405/407/415/417",
                &["STM32F405", "STM32F407", "STM32F415", "STM32F417"],
            ),
            (0x419, "STM32F42x/F43x", &["STM32F42", "STM32F43"]),
            (0x421, "STM32F446", &["STM32F446"]),
            (0x423, "STM32F401xB/C", &["STM32F401"]),
            (0x433, "STM32F401xD/E", &["STM32F401"]),
            (0x431, "STM32F411", &["STM32F411"]),
            (0x434, "STM32F469/F479", &["STM32F469", "STM32F479"]),
            (0x441, "STM32F412", &["STM32F412"]),
            (0x458, "STM32F410", &["STM32F410"]),
            (0x463, "STM32F413/F423", &["STM32F413", "STM32F423"]),
        ],
    },
    Group {
        id_addr: 0x4001_5800,
        fsize_addr: 0x1FFF_F7CC,
        ids: &[
            // STM32F0
            (0x440, "STM32F05x", &["STM32F05"]),
            (0x444, "STM32F03x", &["STM32F03"]),
            (0x445, "STM32F04x / F070x6", &["STM32F04", "STM32F070"]),
            (0x448, "STM32F07x / F070xB", &["STM32F07"]),
            (0x442, "STM32F09x", &["STM32F09"]),
        ],
    },
    Group {
        id_addr: 0xE004_2000,
        fsize_addr: 0x1FFF_F7CC,
        ids: &[
            // STM32F3
            (
                0x422,
                "STM32F302xB/C, F303xB/C, F358",
                &["STM32F302", "STM32F303", "STM32F358"],
            ),
            (0x432, "STM32F37x", &["STM32F37"]),
            (
                0x438,
                "STM32F303x6/8, F334, F328",
                &["STM32F303", "STM32F334", "STM32F328"],
            ),
            (
                0x439,
                "STM32F301, F302x6/8, F318",
                &["STM32F301", "STM32F302", "STM32F318"],
            ),
            (
                0x446,
                "STM32F302xD/E, F303xD/E, F398",
                &["STM32F302", "STM32F303", "STM32F398"],
            ),
        ],
    },
    Group {
        id_addr: 0x4001_5800,
        fsize_addr: 0x1FF8_004C,
        ids: &[
            // STM32L0
            (0x457, "STM32L011/L021", &["STM32L01", "STM32L02"]),
            (0x425, "STM32L031/L041", &["STM32L03", "STM32L04"]),
            (0x417, "STM32L05x/L06x", &["STM32L05", "STM32L06"]),
            (0x447, "STM32L07x/L08x", &["STM32L07", "STM32L08"]),
        ],
    },
    Group {
        id_addr: 0xE004_2000,
        fsize_addr: 0x1FF8_004C,
        ids: &[
            // STM32L1
            (0x416, "STM32L1xx cat.1", &["STM32L1"]),
            (0x429, "STM32L1xx cat.2", &["STM32L1"]),
            (0x427, "STM32L1xx cat.3", &["STM32L1"]),
            (0x436, "STM32L1xx cat.4", &["STM32L1"]),
            (0x437, "STM32L1xx cat.5", &["STM32L1"]),
        ],
    },
    Group {
        id_addr: 0x4001_5800,
        fsize_addr: 0x1FFF_75E0,
        ids: &[
            // STM32G0
            (0x460, "STM32G07x/G08x", &["STM32G07", "STM32G08"]),
            (0x466, "STM32G03x/G04x", &["STM32G03", "STM32G04"]),
            (0x467, "STM32G0B/G0C", &["STM32G0B", "STM32G0C"]),
        ],
    },
    Group {
        id_addr: 0x4001_5800,
        fsize_addr: 0x1FFF_75A0,
        ids: &[
            // STM32C0
            (0x44C, "STM32C031", &["STM32C031"]),
            (0x453, "STM32C011", &["STM32C011"]),
        ],
    },
    Group {
        id_addr: 0xE004_2000,
        fsize_addr: 0x1FFF_75E0,
        ids: &[
            // STM32G4 / L4 / WB / WL
            (0x468, "STM32G431/G441", &["STM32G431", "STM32G441"]),
            (0x469, "STM32G47x/G48x", &["STM32G47", "STM32G48"]),
            (0x479, "STM32G491/G4A1", &["STM32G491", "STM32G4A1"]),
            (0x435, "STM32L43x/L44x", &["STM32L43", "STM32L44"]),
            (0x462, "STM32L45x/L46x", &["STM32L45", "STM32L46"]),
            (0x415, "STM32L47x/L48x", &["STM32L47", "STM32L48"]),
            (0x461, "STM32L496/L4A6", &["STM32L496", "STM32L4A6"]),
            (0x464, "STM32L412/L422", &["STM32L412", "STM32L422"]),
            (0x470, "STM32L4Rx/L4Sx", &["STM32L4R", "STM32L4S"]),
            (0x471, "STM32L4Px/L4Qx", &["STM32L4P", "STM32L4Q"]),
            (0x495, "STM32WB5x", &["STM32WB5"]),
            (0x496, "STM32WB3x", &["STM32WB3"]),
            (0x497, "STM32WLEx/WL5x", &["STM32WL"]),
        ],
    },
    Group {
        id_addr: 0x5C00_1000,
        fsize_addr: 0x1FF1_E880,
        ids: &[
            // STM32H7
            (0x450, "STM32H742/743/750/753", &["STM32H74", "STM32H75"]),
            (0x480, "STM32H7A3/7B3/7B0", &["STM32H7A", "STM32H7B"]),
            (0x483, "STM32H72x/H73x", &["STM32H72", "STM32H73"]),
        ],
    },
    Group {
        id_addr: 0xE004_4000,
        fsize_addr: 0x0BFA_07A0,
        ids: &[
            // STM32U5
            (0x482, "STM32U575/U585", &["STM32U57", "STM32U58"]),
        ],
    },
];

#[derive(Default, Clone)]
pub struct Candidate {
    pub name: String,
    pub flash_kb: u64,
    pub ram_kb: u64,
}

#[derive(Default)]
pub struct Detection {
    pub cpuid: u32,
    pub raw: Vec<(u64, u32)>,
    pub dev_id: Option<u16>,
    pub rev_id: Option<u16>,
    pub family: Option<String>,
    pub flash_kb: Option<u32>,
    pub est_base: Option<u64>,
    pub est_end: Option<u64>,
    pub candidates: Vec<Candidate>,
    pub size_matched: bool,
    pub notes: Vec<String>,
}

impl Detection {
    pub fn to_json(&self) -> Value {
        json!({
            "cpuid": format!("{:08x}", self.cpuid), "core": crate::cpu_name(self.cpuid),
            "raw": self.raw.iter().map(|(a, v)| json!({ "addr": format!("{a:08x}"), "value": format!("{v:08x}") })).collect::<Vec<_>>(),
            "dev_id": self.dev_id.map(|d| format!("0x{d:03x}")), "rev_id": self.rev_id.map(|d| format!("0x{d:04x}")),
            "family": self.family, "flash_kb": self.flash_kb,
            "est_base": self.est_base.map(|a| format!("0x{a:08x}")), "est_end": self.est_end.map(|a| format!("0x{a:08x}")),
            "est_kb": self.est_base.zip(self.est_end).map(|(b, e)| (e - b) / 1024),
            "size_matched": self.size_matched,
            "candidates": self.candidates.iter().map(|c| json!({ "name": c.name, "flash_kb": c.flash_kb, "ram_kb": c.ram_kb })).collect::<Vec<_>>(),
            "notes": self.notes,
        })
    }

    pub fn print(&self) {
        println!(
            "core        : {} (CPUID {:08x})",
            crate::cpu_name(self.cpuid),
            self.cpuid
        );
        for (a, v) in &self.raw {
            println!("read @{a:08x} : {v:08x}");
        }
        match (&self.family, self.dev_id) {
            (Some(f), Some(d)) => println!(
                "identified  : {f} (DEV_ID 0x{d:03x}, rev 0x{:04x})",
                self.rev_id.unwrap_or(0)
            ),
            _ => println!("identified  : no known STM32 ID found"),
        }
        if let Some(k) = self.flash_kb {
            println!("flash size  : {k} KiB (factory register)");
        }
        if let (Some(b), Some(e)) = (self.est_base, self.est_end) {
            println!(
                "readable    : {b:#x}..{e:#x} ({} KiB) found by probing reads",
                (e - b) / 1024
            );
        }
        for n in &self.notes {
            println!("note        : {n}");
        }
        if !self.candidates.is_empty() {
            println!(
                "candidates{}:",
                if self.size_matched {
                    " (flash size matches)"
                } else {
                    ""
                }
            );
            for c in &self.candidates {
                println!(
                    "  {:<22} {:>5} KiB flash  {:>4} KiB RAM",
                    c.name, c.flash_kb, c.ram_kb
                );
            }
            println!("use one with:  swdpoke -c <name> ...   (or run `swdpoke gui` and pick from the list)");
        }
    }
}

fn rd32(core: &mut Core, a: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    core.read_8(a, &mut b).ok()?;
    Some(u32::from_le_bytes(b))
}

fn readable(core: &mut Core, a: u64) -> bool {
    rd32(core, a).is_some()
}

/// Contiguous flash starting at 0x0800_0000 (banks that touch are added together).
fn flash_chain(regions: &[MemoryRegion]) -> u64 {
    let mut r: Vec<(u64, u64)> = regions
        .iter()
        .filter_map(|m| {
            if let MemoryRegion::Nvm(n) = m {
                Some((n.range.start, n.range.end))
            } else {
                None
            }
        })
        .collect();
    r.sort();
    let Some(&(s, mut e)) = r.iter().find(|x| x.0 == 0x0800_0000) else {
        return 0;
    };
    for &(a, b) in &r {
        if a == e {
            e = b;
        }
    }
    e - s
}

fn ram_total(regions: &[MemoryRegion]) -> u64 {
    regions
        .iter()
        .filter_map(|m| {
            if let MemoryRegion::Ram(n) = m {
                Some(n.range.end - n.range.start)
            } else {
                None
            }
        })
        .sum()
}

/// Chips in probe-rs's database whose names start with one of `prefixes`; narrowed to those whose flash is `kb` KiB when possible.
pub fn candidates_for(prefixes: &[&str], kb: Option<u32>) -> (Vec<Candidate>, bool) {
    let mut all: Vec<Candidate> = Vec::new();
    for f in families() {
        for c in &f.variants {
            if prefixes.iter().any(|p| c.name.starts_with(p)) {
                all.push(Candidate {
                    name: c.name.clone(),
                    flash_kb: flash_chain(&c.memory_map) / 1024,
                    ram_kb: ram_total(&c.memory_map) / 1024,
                });
            }
        }
    }
    let mut matched = false;
    if let Some(k) = kb {
        let exact: Vec<Candidate> = all
            .iter()
            .filter(|c| c.flash_kb == k as u64)
            .cloned()
            .collect();
        if !exact.is_empty() {
            all = exact;
            matched = true;
        }
    }
    all.sort_by(|a, b| a.name.cmp(&b.name));
    all.dedup_by(|a, b| a.name == b.name);
    all.truncate(120);
    (all, matched)
}

/// Find the end of readable flash by probing reads (works when reads past the end fault).
fn estimate_flash(core: &mut Core) -> Option<(u64, u64)> {
    for base in [0x0800_0000u64, 0] {
        if !readable(core, base) {
            continue;
        }
        let mut size = 4096u64;
        while size <= (16 << 20) && readable(core, base + size - 4) {
            size *= 2;
        }
        if size > (16 << 20) {
            return None;
        } // never faulted: cannot tell
        let (mut lo, mut hi) = (if size == 4096 { 4 } else { size / 2 }, size);
        while hi - lo > 4 {
            let mid = ((lo + hi) / 2) & !3;
            if mid <= lo {
                break;
            }
            if readable(core, base + mid - 4) {
                lo = mid
            } else {
                hi = mid
            }
        }
        return Some((base, base + lo));
    }
    None
}

pub fn detect(session: &mut Session) -> Result<Detection> {
    let mut d = Detection::default();
    let mut core = session.core(0)?;
    d.cpuid = rd32(&mut core, 0xE000_ED00).unwrap_or(0);

    // 1. debug ID register: try each address the STM32 families use
    let mut addrs: Vec<u64> = GROUPS.iter().map(|g| g.id_addr).collect();
    addrs.dedup();
    let mut seen: Vec<u64> = Vec::new();
    let mut hit: Option<(&Group, u16, &'static str, &'static [&'static str])> = None;
    for a in addrs {
        if seen.contains(&a) {
            continue;
        }
        seen.push(a);
        let Some(v) = rd32(&mut core, a) else {
            continue;
        };
        if v == 0 || v == 0xFFFF_FFFF {
            continue;
        }
        d.raw.push((a, v));
        let dev = (v & 0xFFF) as u16;
        if hit.is_none() {
            for g in GROUPS.iter().filter(|g| g.id_addr == a) {
                if let Some(&(id, label, pre)) = g.ids.iter().find(|x| x.0 == dev) {
                    d.dev_id = Some(id);
                    d.rev_id = Some((v >> 16) as u16);
                    hit = Some((g, id, label, pre));
                    break;
                }
            }
        }
    }

    // 2. factory flash-size register for that family
    if let Some((g, _, label, _)) = hit {
        d.family = Some(label.to_string());
        let mut b = [0u8; 2];
        if core.read_8(g.fsize_addr, &mut b).is_ok() {
            let kb = u16::from_le_bytes(b) as u32;
            if kb != 0 && kb != 0xFFFF {
                d.flash_kb = Some(kb);
            } else {
                d.notes.push(format!(
                    "flash-size register at {:#x} reads {kb:#x} (not usable)",
                    g.fsize_addr
                ));
            }
        } else {
            d.notes.push(format!(
                "flash-size register at {:#x} is not readable",
                g.fsize_addr
            ));
        }
    } else if d.raw.is_empty() {
        d.notes
            .push("none of the known ID registers answered".into());
    } else {
        d.notes.push("an ID register answered but its value is not in the STM32 table; the raw values above may identify the part in its datasheet".into());
    }

    // 3. independent check: how far can flash actually be read?
    if let Some((b, e)) = estimate_flash(&mut core) {
        d.est_base = Some(b);
        d.est_end = Some(e);
    } else {
        d.notes
            .push("reads never fault, so the flash end cannot be found by probing".into());
    }
    if let (Some(kb), Some(b), Some(e)) = (d.flash_kb, d.est_base, d.est_end) {
        if (e - b) / 1024 != kb as u64 {
            d.notes.push(format!("size register says {kb} KiB but reads stop after {} KiB; the part may be a clone or a different density", (e - b) / 1024));
        }
    }
    drop(core);

    // 4. map to chips the programmer knows
    if let Some((_, _, _, pre)) = hit {
        let (c, m) = candidates_for(
            pre,
            d.flash_kb.or(d
                .est_base
                .zip(d.est_end)
                .map(|(b, e)| ((e - b) / 1024) as u32)),
        );
        d.candidates = c;
        d.size_matched = m;
        if d.candidates.is_empty() {
            d.notes
                .push("this family is not in the chip database".into());
        }
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_has_no_duplicate_ids_per_address() {
        for g in GROUPS {
            for (i, a) in g.ids.iter().enumerate() {
                for h in GROUPS.iter() {
                    for (j, b) in h.ids.iter().enumerate() {
                        if g.id_addr == h.id_addr && a.0 == b.0 && !std::ptr::eq(g, h) {
                            panic!("duplicate id {:#x} at {:#x}", a.0, g.id_addr);
                        }
                        if std::ptr::eq(g, h) && i != j && a.0 == b.0 {
                            panic!("duplicate id {:#x}", a.0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn f1_64k_lists_known_chips() {
        let (c, matched) = candidates_for(F1, Some(64));
        assert!(matched, "no 64 KiB STM32F10x in the database?");
        assert!(
            c.iter().any(|x| x.name.starts_with("STM32F103C8")),
            "{:?}",
            c.iter().map(|x| &x.name).collect::<Vec<_>>()
        );
        assert!(c.iter().all(|x| x.flash_kb == 64));
    }

    #[test]
    fn unmatched_size_falls_back_to_family() {
        let (c, matched) = candidates_for(F1, Some(999));
        assert!(!matched && !c.is_empty());
    }
}
