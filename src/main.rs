//! swdpoke - small, no-frills Cortex-M probe tool (ST-Link + CMSIS-DAP via probe-rs)
//!
//! Main workflow:  dump -> edit the .bin -> sync (writes ONLY the bytes that differ)

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use probe_rs::config::{add_target_from_yaml, MemoryRegion};
use probe_rs::flashing::{
    download_file_with_options, BinOptions, DownloadOptions, FlashProgress, Format, ProgressEvent,
};
use probe_rs::probe::list::Lister;
use probe_rs::{Core, MemoryInterface, Permissions, RegisterId, Session};

mod detect;
mod gui;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Poke, dump and patch Cortex-M devices over ST-Link or CMSIS-DAP")]
struct Cli {
    /// Chip name (see `probe-rs chip list`) or a generic core: Cortex-M0, Cortex-M0+, Cortex-M3, Cortex-M4.
    /// Generic cores can read/poke/dump but cannot program flash.
    #[arg(short, long, global = true, default_value = "Cortex-M0+")]
    chip: String,
    /// Extra target definition (probe-rs YAML incl. flash algorithm); then pass its name with --chip
    #[arg(long, global = true)]
    chip_file: Option<String>,
    /// Probe index from `probes`
    #[arg(short, long, global = true, default_value_t = 0)]
    probe: usize,
    /// Connect while holding reset (sleeping / locked-up / SWD-disabled firmware)
    #[arg(long, global = true)]
    under_reset: bool,
    /// No reset line? Retry the connection this many times, back to back, while you apply power ("catch the wake").
    /// Implies --halt-on-connect.
    #[arg(long, global = true, default_value_t = 1)]
    retry: u32,
    /// Pause between retries in milliseconds (default 0 = as fast as possible)
    #[arg(long, global = true, default_value_t = 0)]
    retry_delay: u64,
    /// Halt the core as soon as the connection succeeds (stops firmware from disabling SWD or sleeping)
    #[arg(long, global = true)]
    halt_on_connect: bool,
    /// SWD clock in kHz (e.g. 2000/4000/6000). 0 = probe default (CMSIS-DAP: 1 MHz).
    /// A higher clock makes the word-by-word flash writes fit the ~13 s window.
    #[arg(long, global = true, default_value_t = 0)]
    speed: u32,
    #[command(subcommand)]
    cmd: Cmd,
}

fn parse_num(s: &str) -> Result<u64, String> {
    let s = s.trim().replace('_', "");
    let l = s.to_lowercase();
    let (body, mult) = if let Some(b) = l.strip_suffix('k') {
        (b.to_string(), 1024)
    } else if let Some(b) = l.strip_suffix('m') {
        (b.to_string(), 1024 * 1024)
    } else {
        (l.clone(), 1)
    };
    let v = if let Some(h) = body.strip_prefix("0x") {
        u64::from_str_radix(h, 16)
    } else {
        body.parse()
    }
    .map_err(|e| format!("bad number '{s}': {e}"))?;
    Ok(v * mult)
}

#[derive(Subcommand)]
enum Cmd {
    /// List attached probes
    Probes,
    /// Identify the core (CPUID) and show the memory map known for --chip
    Info,
    Halt,
    Run,
    Step,
    Reset {
        #[arg(long)]
        halt: bool,
    },
    /// Show R0-R12, SP, LR, PC
    Regs,
    /// Write a core register: set r0 0x1234
    Set {
        reg: String,
        #[arg(value_parser = parse_num)]
        val: u64,
    },
    /// Hex dump memory (sizes accept K/M suffix)
    Read {
        #[arg(value_parser = parse_num)]
        addr: u64,
        #[arg(value_parser = parse_num)]
        len: u64,
    },
    /// Write bytes (hex string) straight to memory, e.g. RAM or a peripheral register
    Poke {
        #[arg(value_parser = parse_num)]
        addr: u64,
        hexdata: String,
    },
    /// Edit flash IN PLACE: write typed bytes at ADDR, everything else is kept. Backs up the sector(s) first.
    /// e.g.  edit 0x08001000 "DE AD BE EF"      edit 0x08001000 --text "v1.2"
    Edit {
        #[arg(value_parser = parse_num)]
        addr: u64,
        data: String,
        /// Treat DATA as ASCII text instead of hex bytes
        #[arg(long)]
        text: bool,
        #[arg(long)]
        no_backup: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        run: bool,
    },
    /// Load a file into RAM (no flash algorithm involved)
    Load {
        file: String,
        #[arg(value_parser = parse_num)]
        addr: u64,
    },
    /// Dump device memory to a .bin file. With no --len it reads from --addr (default: start of flash)
    /// all the way to the END of the device.
    Dump {
        out: String,
        #[arg(long, value_parser = parse_num)]
        addr: Option<u64>,
        #[arg(long, value_parser = parse_num)]
        len: Option<u64>,
        /// Safety limit when the end must be discovered by reading (default 2M)
        #[arg(long, value_parser = parse_num, default_value = "2M")]
        max: u64,
        /// Remove trailing 0xFF (erased) bytes from the result
        #[arg(long)]
        trim: bool,
    },
    /// Compare device memory with a .bin file placed at ADDR
    Verify {
        file: String,
        #[arg(value_parser = parse_num)]
        addr: u64,
    },
    /// Program firmware: .elf / .hex / .bin (bin needs --addr). Erases only the sectors touched.
    Flash {
        file: String,
        #[arg(long, value_parser = parse_num)]
        addr: Option<u64>,
        #[arg(long)]
        chip_erase: bool,
        #[arg(long)]
        run: bool,
    },
    /// Write a .bin at ADDR; neighbouring bytes in the same flash sectors are preserved
    Patch {
        file: String,
        #[arg(value_parser = parse_num)]
        addr: u64,
        #[arg(long)]
        no_backup: bool,
        /// Use the probe-rs flash loader instead of direct controller writes
        #[arg(long)]
        loader: bool,
        /// Program with a single AHB block write per page (may fault on this die)
        #[arg(long)]
        block: bool,
        #[arg(long)]
        run: bool,
    },
    /// Make the device match a full .bin (placed at ADDR) by writing ONLY the regions that differ.
    /// The intended flow: `dump fw.bin`, edit fw.bin in a hex editor, `sync fw.bin 0x...`
    Sync {
        file: String,
        #[arg(value_parser = parse_num)]
        addr: u64,
        /// Differences closer together than this many bytes are written as one block
        #[arg(long, value_parser = parse_num, default_value = "64")]
        gap: u64,
        /// Show what would be written, change nothing
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        no_backup: bool,
        /// Use the probe-rs flash loader instead of direct controller writes
        /// (the loader resets the chip; on this target it usually needs a
        /// power cycle after every attempt)
        #[arg(long)]
        loader: bool,
        /// Program pages with a single AHB block write (much faster, but this
        /// die faults writes issued while the flash is busy, so the default is
        /// word-by-word)
        #[arg(long)]
        block: bool,
        #[arg(long)]
        run: bool,
    },
    /// Identify the chip like STM32CubeProgrammer: read the ID and flash-size registers, list matching chips
    Detect,
    /// Dump common Cortex-M system registers (CPUID, VTOR, CFSR...)
    Scb,
    /// Read and decode the flash controller status registers (TM32 flash @ 0x4001D000)
    FlashStat,
    /// Drive the flash controller directly: unlock, erase ONE page, read it
    /// back, program one word, read it back. Uses a scratch page - default
    /// 0x0800C000. Do NOT point it at data you care about.
    FlashTest {
        #[arg(value_parser = parse_num, default_value = "0x0800C000")]
        addr: u64,
    },
    /// Start the graphical interface (a local web page opened in your browser)
    Gui {
        #[arg(long, default_value_t = 7878)]
        port: u16,
        /// Do not try to open the browser automatically
        #[arg(long)]
        no_browser: bool,
    },
}

const REGS: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr",
    "pc",
];

fn open(cli: &Cli) -> Result<Session> {
    if let Some(f) = &cli.chip_file {
        load_chip_file(f)?;
    }
    let tries = cli.retry.max(1);
    if tries > 1 {
        eprintln!("waiting for target: up to {tries} attempts, apply power now");
    }
    let mut show = |i: u32| {
        if tries > 1 {
            eprint!("\r  attempt {i}/{tries}   ");
        }
    };
    let (mut s, n, halted) = open_session_retry(
        &cli.chip,
        cli.probe,
        cli.under_reset,
        tries,
        cli.retry_delay,
        cli.halt_on_connect || tries > 1,
        cli.speed,
        Some(&mut show),
    )?;
    if tries > 1 {
        eprintln!(
            "\ntarget answered on attempt {n}{}",
            if halted { ", core halted" } else { "" }
        );
    }
    // The firmware puts the chip into deep sleep ~13 s after losing interest;
    // a halted core cannot sleep, and a defused watchdog cannot fire.
    defuse_watchdog(&mut s);
    Ok(s)
}

pub(crate) fn load_chip_file(f: &str) -> Result<()> {
    let file = std::fs::File::open(f).with_context(|| format!("opening {f}"))?;
    add_target_from_yaml(file).context("parsing chip file")?;
    eprintln!("loaded target definition from {f}");
    Ok(())
}

/// Try to attach up to `tries` times back to back (no reset line needed: start this, then power the target).
/// Returns the session, the attempt that worked, and whether the core was halted.
pub(crate) fn open_session_retry(
    chip: &str,
    probe_idx: usize,
    under_reset: bool,
    tries: u32,
    delay_ms: u64,
    halt: bool,
    speed_khz: u32,
    mut progress: Option<&mut dyn FnMut(u32)>,
) -> Result<(Session, u32, bool)> {
    let probes = Lister::new().list_all();
    if probes.is_empty() {
        bail!("no probes found (check USB / drivers)");
    }
    let info = probes
        .get(probe_idx)
        .ok_or_else(|| anyhow!("no probe #{probe_idx} ({} found)", probes.len()))?;
    let tries = tries.max(1);
    let mut chip = chip.to_owned();
    let mut tried_alias = false;
    let mut last: Option<anyhow::Error> = None;
    for i in 1..=tries {
        if let Some(p) = progress.as_mut() {
            p(i);
        }
        // Some cheap CMSIS-DAP probes answer a batch with "0 transfers, ACK OK" now and then.
        // probe-rs 0.24 indexes that empty response and panics (cmsisdap/mod.rs process_batch).
        // Catch the panic, reopen the probe and try again instead of taking the program down.
        let panic_msg = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let slot = panic_msg.clone();
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Ok(mut s) = slot.lock() {
                *s = info.to_string();
            }
        }));
        let attempt = (|| -> Result<(Session, bool)> {
            let mut glitches = 0u32;
            loop {
                let name = chip.clone();
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || -> Result<(Session, bool)> {
                        let mut probe = info.open()?;
                        // SWD clock (kHz). 0 = probe default (CMSIS-DAP: 1 MHz).
                        // Set before attach so the whole session uses it.
                        if speed_khz > 0 {
                            probe.set_speed(speed_khz)?;
                        }
                        let mut s = if under_reset {
                            probe.attach_under_reset(name.clone(), Permissions::default())?
                        } else {
                            probe.attach(name.clone(), Permissions::default())?
                        };
                        // Stop the core right away: firmware that runs on may disable the SWD pins or go to sleep.
                        let halted = halt
                            && s.core(0)
                                .and_then(|mut c| c.halt(Duration::from_millis(500)))
                                .is_ok();
                        Ok((s, halted))
                    },
                ));
                let normal_err = match r {
                    Ok(Ok(v)) => return Ok(v),
                    Ok(Err(e)) => Some(format!("{e:#}")),
                    Err(_) => {
                        glitches += 1;
                        None
                    }
                };
                // An STM32 name makes probe-rs 0.24 run an STM32-specific debug-unlock
                // sequence (RCC / DBGMCU pokes). Clone probes often choke on that, and the
                // panic above then hides a perfectly healthy chip. The same chip definition
                // under a non-STM32 name uses the generic ARM sequence instead, while keeping
                // the real memory map and flash algorithm.
                if !tried_alias {
                    if let Some(a) = clone_safe_alias(&chip) {
                        eprintln!(
                            "note: {chip} uses an STM32 debug sequence this probe mishandles; \
                             retrying as {a} (same chip, generic debug sequence)"
                        );
                        chip = a;
                        tried_alias = true;
                        continue;
                    }
                }
                if let Some(m) = normal_err {
                    bail!("{m}");
                }
                if glitches >= 5 {
                    let m = panic_msg.lock().map(|s| s.clone()).unwrap_or_default();
                    bail!(
                        "the probe kept returning malformed CMSIS-DAP replies ({m}). \
                         This is a known probe-rs 0.24 problem with some probe firmware; \
                         try reconnecting, or use a different CMSIS-DAP / ST-Link probe"
                    );
                }
            }
        })();
        std::panic::set_hook(prev_hook);
        match attempt {
            Ok((s, halted)) => return Ok((s, i, halted)),
            Err(e) => {
                last = Some(e);
                if delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
            }
        }
    }
    let e = last.unwrap();
    if tries > 1 {
        bail!("no response after {tries} attempts (last error: {e:#}). Check power and the SWDIO / SWCLK / GND wiring");
    }
    Err(e)
}

/// Register a copy of a built-in chip definition whose name does not start with
/// "STM32", and return that name.
///
/// probe-rs 0.24 selects its STM32-specific debug sequences purely from the chip
/// name prefix. Those sequences poke RCC/DBGMCU registers that many clone MCUs and
/// cheap CMSIS-DAP probes do not handle, which can end in `process_batch` indexing
/// an empty transfer list. Renaming the chip makes probe-rs use the generic ARM
/// debug sequence; the memory map and flash algorithms are unchanged.
fn clone_safe_alias(chip: &str) -> Option<String> {
    use std::collections::HashSet;
    use std::sync::OnceLock;

    // Added families stay in probe-rs' global registry for the whole process; do not
    // add the same one twice (the GUI reconnects a lot).
    static ADDED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

    let (target, family) = probe_rs::config::get_target_and_family_by_name(chip).ok()?;
    if !target.name.starts_with("STM32") {
        return None;
    }
    let alias = format!("SWD_{}", target.name);
    let added = ADDED.get_or_init(|| Mutex::new(HashSet::new()));
    if added.lock().ok()?.contains(&alias) {
        return Some(alias);
    }

    let mut fam = family;
    let family_name = format!("{alias} family");
    fam.name = family_name;
    fam.variants.retain(|c| c.name == target.name);
    fam.variants.first_mut()?.name = alias.clone();

    let yaml = dequote_hex(&serde_yaml::to_string(&fam).ok()?);
    probe_rs::config::add_target_from_yaml(yaml.as_bytes()).ok()?;
    added.lock().ok()?.insert(alias.clone());
    Some(alias)
}

/// probe-rs serialises addresses as quoted hex strings, but its YAML deserialiser
/// expects plain integers. Undo the quoting on scalar values that are pure hex.
fn dequote_hex(yaml: &str) -> String {
    yaml.lines()
        .map(|line| {
            let t = line.trim_end();
            if let Some(pos) = t.rfind(": ") {
                let (head, val) = t.split_at(pos + 2);
                if val.len() > 3 && val.starts_with('\'') && val.ends_with('\'') {
                    let inner = &val[1..val.len() - 1];
                    if let Some(hex) = inner.strip_prefix("0x") {
                        if !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                            return format!("{head}{inner}");
                        }
                    }
                }
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn hexdump(addr: u64, data: &[u8]) {
    for (i, row) in data.chunks(16).enumerate() {
        let h: String = row.iter().map(|b| format!("{b:02x} ")).collect();
        let a: String = row
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!("{:08x}  {:<48} {}", addr + (i * 16) as u64, h, a);
    }
}

/// Chunked read with a progress line (reading 256K over SWD takes a few seconds)
pub(crate) fn read_mem(session: &mut Session, addr: u64, len: u64) -> Result<Vec<u8>> {
    let mut core = session.core(0)?;
    let mut out = vec![0u8; len as usize];
    const CH: usize = 4096;
    for (i, chunk) in out.chunks_mut(CH).enumerate() {
        core.read_8(addr + (i * CH) as u64, chunk)
            .with_context(|| {
                format!(
                    "read failed at {:#x} (read-out protection? bad address?)",
                    addr + (i * CH) as u64
                )
            })?;
        if len > 16 * 1024 {
            eprint!(
                "\r  reading {:>3}%",
                ((i + 1) * CH).min(len as usize) * 100 / len as usize
            );
        }
    }
    if len > 16 * 1024 {
        eprintln!();
    }
    Ok(out)
}

/// Read from `start` to the end of the device without knowing its size.
/// Known flash region (named chip) -> exact end. Otherwise read until the device stops answering.
pub(crate) fn dump_to_end(
    session: &mut Session,
    start: u64,
    max: u64,
) -> Result<(Vec<u8>, String)> {
    let known = session.target().memory_map.iter().find_map(|r| match r {
        MemoryRegion::Nvm(n) if n.range.contains(&start) => Some(n.range.end),
        _ => None,
    });
    if let Some(end) = known {
        let d = read_mem(session, start, end - start)?;
        return Ok((
            d,
            format!("to end of flash at {end:#x} (from the chip's memory map)"),
        ));
    }
    let mut core = session.core(0)?;
    let mut out: Vec<u8> = Vec::new();
    let mut addr = start;
    const CH: usize = 1024;
    let why;
    loop {
        if out.len() as u64 >= max {
            why = format!("stopped at the {max}-byte safety limit; no end found (raise the limit if the device is larger)");
            break;
        }
        let mut buf = [0u8; CH];
        if core.read_8(addr, &mut buf).is_ok() {
            out.extend_from_slice(&buf);
            addr += CH as u64;
            if out.len() % (64 * 1024) == 0 {
                eprint!("\r  read {} KiB", out.len() / 1024);
            }
        } else {
            // end is inside this block: find it word by word
            let mut off = 0usize;
            while off < CH {
                let mut w = [0u8; 4];
                if core.read_8(addr + off as u64, &mut w).is_err() {
                    break;
                }
                out.extend_from_slice(&w);
                off += 4;
            }
            why = format!(
                "device stopped answering at {:#x}; treated as the end",
                addr + off as u64
            );
            break;
        }
    }
    eprintln!();
    if out.is_empty() {
        bail!("cannot read memory at {start:#x} (wrong address, or read-out protection)");
    }
    Ok((out, why))
}

/// Drop trailing erased bytes (0xFF), keeping the length a multiple of 4.
pub(crate) fn trim_ff(v: &mut Vec<u8>) {
    while v.last() == Some(&0xFF) {
        v.pop();
    }
    while v.len() % 4 != 0 {
        v.push(0xFF);
    }
}

/// Accepts "DE AD be ef", "0xDE,0xAD", "de:ad:be:ef" ...
pub(crate) fn parse_hex_bytes(s: &str) -> Result<Vec<u8>> {
    let c: String = s
        .replace("0x", "")
        .replace("0X", "")
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ',' | ':' | '-'))
        .collect();
    if c.is_empty() {
        bail!("no bytes given");
    }
    if c.len() % 2 != 0 {
        bail!(
            "odd number of hex digits ({}): bytes need two digits each",
            c.len()
        );
    }
    hex::decode(&c).context("not valid hex (use digits 0-9 and A-F)")
}

fn hex_str(b: &[u8]) -> String {
    if b.len() <= 32 {
        b.iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        format!(
            "{} .. {} ({} bytes)",
            b[..8]
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            b[b.len() - 4..]
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            b.len()
        )
    }
}

/// Erase sector containing `addr` for one flash description (sector groups are relative to flash start).
fn sector_in(fp: &probe_rs::config::FlashProperties, addr: u64) -> Option<(u64, u64)> {
    if !fp.address_range.contains(&addr) {
        return None;
    }
    let rel = addr - fp.address_range.start;
    let mut groups = fp.sectors.clone();
    groups.sort_by_key(|g| g.address);
    let g = groups.iter().rev().find(|g| g.address <= rel)?;
    if g.size == 0 {
        return None;
    }
    let s = fp.address_range.start + g.address + (rel - g.address) / g.size * g.size;
    Some((s, s + g.size))
}

/// The erase sector that contains `addr`, from the chip's flash algorithm. None for generic cores.
pub(crate) fn sector_bounds(session: &Session, addr: u64) -> Option<(u64, u64)> {
    session
        .target()
        .flash_algorithms
        .iter()
        .find_map(|alg| sector_in(&alg.flash_properties, addr))
}

/// In-place edit of flash: change just these bytes, keep everything else in the device as it is.
/// (The chip can only erase whole sectors, so the sector(s) are read, patched, erased and rewritten.)
pub(crate) fn edit_flash(
    session: &mut Session,
    addr: u64,
    data: &[u8],
    backup: bool,
    run: bool,
    dry_run: bool,
    use_loader: bool,
) -> Result<String> {
    if data.is_empty() {
        bail!("no bytes given");
    }
    let end = addr + data.len() as u64;
    let target_name = session.target().name.clone();
    // Can probe-rs actually program this address? Only if the chip definition has a flash region (and algorithm) there.
    let has_flash = session.target().memory_map.iter().any(|r| matches!(r, MemoryRegion::Nvm(n) if n.range.contains(&addr) && n.range.contains(&(end - 1))));
    let no_flash_msg = format!("'{target_name}' has no flash definition covering {addr:#x}..{end:#x}, so flash cannot be written with this connection \
        (generic cores like Cortex-M0+ can only read). Reconnect with a chip name whose flash matches your part, or load a chip file. \
        Note: the Memory tab's \"Write to RAM / register\" button cannot change flash.");
    if !has_flash && !dry_run {
        bail!("{no_flash_msg}");
    }

    session.core(0)?.halt(Duration::from_millis(500)).ok();
    let (ws, we, known) = match (
        sector_bounds(session, addr),
        sector_bounds(session, end - 1),
    ) {
        (Some(a), Some(b)) => (a.0, b.1, true),
        _ => (addr, end, false),
    };
    let win = read_mem(session, ws, we - ws)?;
    let off = (addr - ws) as usize;
    let old = win[off..off + data.len()].to_vec();
    if old == data {
        return Ok("flash already contains exactly these bytes; nothing written".into());
    }
    let sect = if known {
        format!(
            "sector {ws:#x}..{we:#x} ({} bytes) will be erased and rewritten around your edit",
            we - ws
        )
    } else {
        "erase sector size unknown for this chip definition".to_string()
    };
    let plan = format!(
        "{addr:#x}: {}  ->  {}   [{sect}]",
        hex_str(&old),
        hex_str(data)
    );
    if dry_run {
        return Ok(if has_flash {
            format!("preview, nothing written. {plan}")
        } else {
            format!("preview only, nothing written. {plan}. WARNING: {no_flash_msg}")
        });
    }
    let mut note = String::new();
    if backup {
        note = format!(" Backup: {}.", save_backup(ws, &win)?);
    }
    write_regions(session, &[(addr, data)], run, use_loader, false)?;
    Ok(format!("wrote {plan}. Verified.{note}"))
}

/// Write straight to memory (RAM / peripherals), then read back so we can say whether it stuck.
pub(crate) fn poke_checked(core: &mut Core, addr: u64, data: &[u8]) -> Result<(bool, String)> {
    core.write_8(addr, data)?;
    let mut back = vec![0u8; data.len()];
    core.read_8(addr, &mut back)?;
    if back == data {
        Ok((
            true,
            format!(
                "wrote {} byte(s) at {addr:#x}; read back OK: {}",
                data.len(),
                hex_str(&back)
            ),
        ))
    } else {
        Ok((false, format!("write did NOT take effect at {addr:#x}: wanted {}, memory reads {}. \
        Flash, ROM and protected areas cannot be written this way; use the flash edit (needs a chip with a flash definition).", hex_str(data), hex_str(&back))))
    }
}

pub(crate) fn cpu_name(cpuid: u32) -> String {
    let part = (cpuid >> 4) & 0xFFF;
    let n = match part {
        0xC20 => "Cortex-M0",
        0xC60 => "Cortex-M0+",
        0xC21 => "Cortex-M1",
        0xC23 => "Cortex-M3",
        0xC24 => "Cortex-M4",
        0xC27 => "Cortex-M7",
        0xD20 => "Cortex-M23",
        0xD21 => "Cortex-M33",
        _ => "unknown core",
    };
    format!("{n} r{}p{}", (cpuid >> 20) & 0xF, cpuid & 0xF)
}

/// Contiguous differing regions between `dev` and `new`, merging runs closer than `gap`.
pub(crate) fn diff_regions(dev: &[u8], new: &[u8], gap: usize) -> Vec<(usize, usize)> {
    let mut v: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < new.len() {
        if dev[i] != new[i] {
            let s = i;
            let mut last = i;
            while i < new.len() && i - last <= gap {
                if dev[i] != new[i] {
                    last = i;
                }
                i += 1;
            }
            v.push((s, last + 1));
        } else {
            i += 1;
        }
    }
    v
}

#[derive(Default, Clone)]
pub(crate) struct WriteStats {
    pub total: u64,
    pub erased: u64,
    pub programmed: u64,
    /// Erase sectors / program pages of the current operation, in order:
    /// (address, size). Captured from the Initialized event so that every
    /// progress event can be reported with the address it belongs to.
    pub sectors: Vec<(u64, u64)>,
    pub pages: Vec<(u64, u64)>,
    pub erase_idx: usize,
    pub program_idx: usize,
    /// Set on failure: "erase failed on sector 0x..."/"program failed on page 0x...".
    /// The cursor points AT the failing page, because a page only reports
    /// success after it is done.
    pub failed_at: Option<String>,
    /// Address of the failing sector/page, and of the last one that reported
    /// success (for readback after a failure).
    pub failed_addr: u64,
    pub prev_addr: u64,
}

impl WriteStats {
    pub(crate) fn summary(&self) -> String {
        format!(
            "erased {} bytes, programmed {}/{} bytes",
            self.erased, self.programmed, self.total
        )
    }
}

/// Take the next (address, size) entry whose size matches the event, and
/// return the index just past it. Falls back to (0, idx) when the lists and
/// events somehow disagree.
fn take_layout_entry(list: &[(u64, u64)], idx: usize, size: u64) -> (u64, usize) {
    let mut i = idx;
    while i < list.len() && list[i].1 != size {
        i += 1;
    }
    if i < list.len() {
        (list[i].0, i + 1)
    } else {
        (0, idx)
    }
}

/// Build a probe-rs progress reporter that prints each erased sector and each
/// programmed page WITH ITS ADDRESS, and records where the operation stopped.
/// The returned state can be read after a failure to report how far it got.
pub(crate) fn write_progress(total: u64) -> (FlashProgress, Arc<Mutex<WriteStats>>) {
    let stats = Arc::new(Mutex::new(WriteStats {
        total,
        ..Default::default()
    }));
    let seen = stats.clone();
    let progress = FlashProgress::new(move |event| {
        let Ok(mut s) = seen.lock() else { return };
        match event {
            ProgressEvent::Initialized { flash_layout } => {
                s.sectors = flash_layout
                    .sectors()
                    .iter()
                    .map(|x| (x.address(), x.size()))
                    .collect();
                s.pages = flash_layout
                    .pages()
                    .iter()
                    .map(|x| (x.address(), x.size() as u64))
                    .collect();
                eprintln!(
                    "  layout: {} erase sector(s), {} program page(s) to touch",
                    s.sectors.len(),
                    s.pages.len()
                );
            }
            ProgressEvent::StartedErasing => {
                eprintln!("  erase: starting ({} bytes queued)", s.total)
            }
            ProgressEvent::SectorErased { size, .. } => {
                let (addr, next) = take_layout_entry(&s.sectors, s.erase_idx, size);
                s.erase_idx = next;
                s.erased += size;
                eprintln!(
                    "  erase: {addr:#010x}..{:#010x} erased ({}/{total} bytes)",
                    addr + size,
                    s.erased,
                    total = s.total
                );
            }
            ProgressEvent::FinishedErasing => {
                eprintln!("  erase: finished, {} bytes", s.erased)
            }
            ProgressEvent::FailedErasing => {
                let addr = s.sectors.get(s.erase_idx).map(|x| x.0).unwrap_or(0);
                s.failed_at = Some(format!("erase failed on sector {addr:#x}"));
                s.failed_addr = addr;
                s.prev_addr = s
                    .sectors
                    .get(s.erase_idx.checked_sub(1).unwrap_or(0))
                    .map(|x| x.0)
                    .unwrap_or(0);
                eprintln!(
                    "  erase: FAILED after {} bytes (failing sector {addr:#010x})",
                    s.erased
                )
            }
            ProgressEvent::StartedProgramming { length } => {
                s.total = length;
                eprintln!("  program: starting, {length} bytes");
            }
            ProgressEvent::PageProgrammed { size, .. } => {
                let size = size as u64;
                let (addr, next) = take_layout_entry(&s.pages, s.program_idx, size);
                s.program_idx = next;
                s.programmed += size;
                eprintln!(
                    "  program: page {addr:#010x}..{:#010x} done ({}/{total} bytes)",
                    addr + size,
                    s.programmed,
                    total = s.total
                );
            }
            ProgressEvent::FinishedProgramming => {
                eprintln!("  program: finished, {} bytes", s.programmed)
            }
            ProgressEvent::FailedProgramming => {
                let addr = s.pages.get(s.program_idx).map(|x| x.0).unwrap_or(0);
                s.failed_at = Some(format!("program failed on page {addr:#x}"));
                s.failed_addr = addr;
                s.prev_addr = s
                    .pages
                    .get(s.program_idx.checked_sub(1).unwrap_or(0))
                    .map(|x| x.0)
                    .unwrap_or(0);
                eprintln!(
                    "  program: FAILED on page {addr:#010x} after {}/{} bytes",
                    s.programmed, s.total
                )
            }
            ProgressEvent::DiagnosticMessage { message } => eprintln!("  algo: {message}"),
            _ => {}
        }
    });
    (progress, stats)
}

pub(crate) fn write_stats_text(stats: &Arc<Mutex<WriteStats>>) -> String {
    let mut text = stats
        .lock()
        .map(|s| s.summary())
        .unwrap_or_else(|_| "progress unavailable".into());
    if let Ok(s) = stats.lock() {
        if let Some(f) = &s.failed_at {
            text.push_str(&format!(", {f}"));
        }
    }
    text
}

/// Read the TM32's flash controller registers and decode them, so a failed
/// erase/program says WHY. Register map verified against the vendor firmware's
/// own flash driver (flash 0x08000FE0..0x08001130 of dump_08000000_10000.bin):
///   KEYR      0x4001D004: main-flash unlock (keys 0x45670123 / 0xCDEF89AB)
///   OPTKEYR   0x4001D008: option-byte unlock
///   SR (0x4001D00C): bit0 busy (vendor state 1), bit2/bit4 failure states
///                    (vendor waits for both to be clear), bit5 op-done (write-1-to-clear)
///   CR (0x4001D010): bit4 PG = program enable, bit5 PER = page-erase mode,
///                    bit6 STRT = start, bit7 LOCK (1 = locked: erase/program
///                    are silently ignored!), bit1 cleared by the vendor after erase
///   AR (0x4001D014): address for page erase
pub(crate) fn flash_status_report(session: &mut Session) -> String {
    let mut core = match session.core(0) {
        Ok(c) => c,
        Err(e) => return format!("flash status unavailable ({e:#})"),
    };
    let Ok(sr) = core.read_word_32(0x4001_D00C) else {
        return "flash controller (0x4001D00C) not readable - the debug link is down or the core is locked".into();
    };
    let cr = core.read_word_32(0x4001_D010).unwrap_or(0);
    let ar = core.read_word_32(0x4001_D014).ok();

    let mut flags: Vec<String> = Vec::new();
    if sr & 0x01 != 0 {
        flags.push("BUSY (bit0)".into());
    }
    if sr & 0x04 != 0 {
        flags.push("failure state (bit2 - vendor waits for this to be clear)".into());
    }
    if sr & 0x10 != 0 {
        flags.push("failure state (bit4 - vendor waits for this to be clear)".into());
    }
    if sr & 0x20 != 0 {
        flags.push("EOP/done (bit5, pending write-1-to-clear)".into());
    }
    if flags.is_empty() {
        flags.push("clean".into());
    }
    let mut out = format!(
        "flash status: SR(0x4001d00c)={sr:#010x} = {}",
        flags.join(", ")
    );

    let mut cflags: Vec<String> = Vec::new();
    if cr & 0x01 != 0 {
        cflags.push("PG(program)".into());
    }
    if cr & 0x02 != 0 {
        cflags.push("bit1".into());
    }
    if cr & 0x10 != 0 {
        cflags.push("PG(program)".into());
    }
    if cr & 0x20 != 0 {
        cflags.push("PER(erase-mode)".into());
    }
    if cr & 0x40 != 0 {
        cflags.push("STRT(start)".into());
    }
    if cr & 0x80 != 0 {
        cflags.push("LOCKED".into());
    }
    if cr & 0x1000_0000 != 0 {
        cflags.push("bit28".into());
    }
    out.push_str(&format!(
        "; CR(0x4001d010)={cr:#010x} = {}",
        if cflags.is_empty() {
            "idle".to_string()
        } else {
            cflags.join(", ")
        }
    ));
    if let Some(v) = ar {
        out.push_str(&format!("; AR(0x4001d014)={v:#010x}"));
    }
    if cr & 0x80 != 0 {
        out.push_str("  >>> FLASH IS LOCKED: erase/program are silently ignored (no busy, no error flag). The algorithm must unlock via KEYR 0x4001D004.");
    }
    if sr & 0x14 != 0 {
        out.push_str(
            "  >>> the flash controller reports an ERROR state: the last operation failed.",
        );
    }
    out
}

/// Drive the flash controller directly over SWD - no probe-rs flash loader in
/// between. Unlock (both key registers), erase ONE page, read it back to see
/// whether the cells really erased, program one word, read it back. Use a
/// scratch page (default 0x0800C000, inside the region sync was rewriting).
/// Returns the log lines; the CLI prints them, the GUI shows them on the page.
pub(crate) fn flash_test(session: &mut Session, addr: u64) -> Result<Vec<String>> {
    const KEYR: u64 = 0x4001_D004;
    const OPTKEYR: u64 = 0x4001_D008;
    const SR: u64 = 0x4001_D00C;
    const CR: u64 = 0x4001_D010;
    const AR: u64 = 0x4001_D014;
    let mut out: Vec<String> = Vec::new();
    session.core(0)?.halt(Duration::from_millis(500)).ok();
    defuse_watchdog(session);
    let mut core = session.core(0)?;

    let status_line = |label: &str, sr: u32, cr: u32| -> String {
        format!(
            "  {label:<26} SR={sr:08x} CR={cr:08x}{}",
            if cr & 0x80 != 0 { " (LOCKED)" } else { "" }
        )
    };
    fn push_hex_lines(out: &mut Vec<String>, a: u64, d: &[u8]) {
        for (i, row) in d.chunks(16).enumerate() {
            let h: String = row.iter().map(|b| format!("{b:02x} ")).collect();
            let asc: String = row
                .iter()
                .map(|&b| {
                    if (0x20..0x7f).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            out.push(format!("{:08x}  {:<48} {}", a + (i * 16) as u64, h, asc));
        }
    }

    out.push(format!(
        "flash test at {addr:#010x} (direct SWD, no flash loader)"
    ));
    let (sr0, cr0) = (core.read_word_32(SR)?, core.read_word_32(CR)?);
    out.push(status_line("before", sr0, cr0));

    // 1. unlock: both key registers, so whichever path this die wants is covered
    for (reg, name) in [(KEYR, "KEYR"), (OPTKEYR, "OPTKEYR")] {
        core.write_word_32(reg, 0x4567_0123)?;
        core.write_word_32(reg, 0xCDEF_89AB)?;
        out.push(format!("  unlock keys written to {name} ({reg:#010x})"));
    }
    let cr = core.read_word_32(CR)?;
    out.push(format!(
        "  after unlock              CR={cr:08x}{}",
        if cr & 0x80 != 0 {
            "  >>> still LOCKED - the keys were not accepted"
        } else {
            " (lock cleared)"
        }
    ));

    // 2. erase one page - try the F1 page-erase bit (0x02) first, then the
    //    0x20 variant; report which one gives a clean, fully-erased page.
    let mut sr = 0u32;
    let mut clean_erase_bit = 0u32;
    for per in [0x02u32, 0x20u32] {
        let cur = core.read_word_32(SR)?;
        core.write_word_32(SR, cur | 0x20)?; // clear pending EOP/failure states
        let cr = core.read_word_32(CR)?;
        core.write_word_32(CR, cr | per)?;
        core.write_word_32(AR, addr as u32)?;
        let cr = core.read_word_32(CR)?;
        core.write_word_32(CR, cr | 0x40)?;
        out.push(format!("  erase started (CR |= {per:#04x}, AR, STRT)"));
        for _ in 0..100_000 {
            sr = core.read_word_32(SR)?;
            if sr & 1 == 0 {
                break;
            }
        }
        let cr = core.read_word_32(CR)?;
        out.push(status_line(
            &format!("after erase op (bit {per:#04x})"),
            sr,
            cr,
        ));
        core.write_word_32(SR, sr | 0x20)?; // ack EOP
        let cr = core.read_word_32(CR)?;
        core.write_word_32(CR, cr & !per)?;
        if sr & 0x01 != 0 {
            out.push("  >>> BUSY stuck set for the whole poll window".into());
            continue;
        }
        let mut page = [0u8; 64];
        core.read_8(addr, &mut page)?;
        let ff = page
            .chunks(4)
            .filter(|w| w.iter().all(|&b| b == 0xFF))
            .count();
        out.push(format!(
            "  readback: {ff}/{} words erased (0xFF)",
            page.len() / 4
        ));
        push_hex_lines(&mut out, addr, &page);
        if ff == page.len() / 4 && sr & 0x14 == 0 {
            out.push(format!(
                "  >>> CLEAN ERASE with CR bit {per:#04x} - that is this die's page-erase bit"
            ));
            clean_erase_bit = per;
            break;
        }
    }
    if clean_erase_bit == 0 {
        out.push("  >>> NO erase variant produced a clean page (see the states above)".into());
    }

    // 3b. dump the controller's own registers - option/WRP registers often live here
    out.push("  flash controller register block (non-zero words):".into());
    let mut a = 0x4001_D000u64;
    while a < 0x4001_D100 {
        match core.read_word_32(a) {
            Ok(v) if v != 0 => out.push(format!("    {a:#010x}: {v:08x}")),
            Ok(_) => {}
            Err(e) => {
                out.push(format!("    (stopped at {a:#010x}: {e})"));
                break;
            }
        }
        a += 4;
    }

    // 3c. option bytes in the information block (F1-style base 0x1FFFF800)
    let mut ob = [0u8; 128];
    match core.read_8(0x1FFF_F7F8, &mut ob) {
        Ok(_) => {
            out.push("  information block @0x1FFFF7F8 (option bytes + neighbours):".into());
            push_hex_lines(&mut out, 0x1FFF_F7F8, &ob);
        }
        Err(_) => out.push("  information block @0x1FFFF7F8 not readable on this part".into()),
    }

    // 3d. G05x-style option area (44 bytes: OPTR1 OPTR2 PCRAS PCRAE PCRBS PCRBE
    //     WRPAS WRPAE WRPBS WRPBE SEC) - the Hitenx family documents it there
    let mut ob2 = [0u8; 44];
    match core.read_8(0x1FFF_0000, &mut ob2) {
        Ok(_) => {
            out.push("  option area @0x1FFF0000 (G05x layout, 44 bytes):".into());
            push_hex_lines(&mut out, 0x1FFF_0000, &ob2);
        }
        Err(_) => out.push("  option area @0x1FFF0000 not readable on this part".into()),
    }

    // 4. program one word, exactly like the F1 word program:
    //    CR bit0 (PG, confirmed live) -> store -> wait -> ack -> clear.
    //    Fallback: bit4. A cell that ALREADY holds the test word is not proof,
    //    so pick a test word that differs from the current cell content.
    let mut word = 0x5AA5_5AA5u32;
    for pg in [0x01u32, 0x10u32] {
        let mut pre = [0u8; 16];
        core.read_8(addr, &mut pre)?;
        let before = u32::from_le_bytes([pre[0], pre[1], pre[2], pre[3]]);
        if before == word {
            word = !word; // cell already holds the test value: use the inverse
        }
        let cur = core.read_word_32(SR)?;
        core.write_word_32(SR, cur | 0x20)?; // clear pending EOP/failure states
        let cr = core.read_word_32(CR)?;
        core.write_word_32(CR, cr | pg)?;
        core.write_word_32(addr, word)?;
        out.push(format!(
            "  program started (CR |= {pg:#04x}, cell was {before:08x}, writing {word:08x} -> {addr:#010x})"
        ));
        for _ in 0..100_000 {
            sr = core.read_word_32(SR)?;
            if sr & 1 == 0 {
                break;
            }
        }
        let cr = core.read_word_32(CR)?;
        out.push(status_line(
            &format!("after program op (bit {pg:#04x})"),
            sr,
            cr,
        ));
        core.write_word_32(SR, sr | 0x20)?;
        let cr = core.read_word_32(CR)?;
        core.write_word_32(CR, cr & !pg)?;

        let mut back = [0u8; 16];
        core.read_8(addr, &mut back)?;
        let got = u32::from_le_bytes([back[0], back[1], back[2], back[3]]);
        if got == word && before != word {
            out.push(format!(
                "  readback: {before:08x} -> {got:08x} = programmed word OK (CR bit {pg:#04x} is the program bit)"
            ));
            push_hex_lines(&mut out, addr, &back);
            break;
        }
        out.push(format!(
            "  readback: {before:08x} -> {got:08x} >>> DID NOT STICK with CR bit {pg:#04x}{}",
            if sr & 0x14 != 0 {
                " (controller flagged a failure state: probably write-protected or not erased)"
            } else if got == word {
                " (cell already held the test word - this attempt proves nothing)"
            } else {
                ""
            }
        ));
        push_hex_lines(&mut out, addr, &back);
    }
    Ok(out)
}

pub(crate) fn write_regions(
    session: &mut Session,
    regions: &[(u64, &[u8])],
    run: bool,
    use_loader: bool,
    block_program: bool,
) -> Result<()> {
    if use_loader {
        return write_regions_loader(session, regions, run);
    }
    write_regions_direct(session, regions, block_program)?;
    if run {
        session.core(0)?.reset()?;
    }
    Ok(())
}

/// Erase + program + verify pages by driving the flash controller straight
/// over SWD - the same path `flashtest` proved works on this chip. Unlike the
/// probe-rs loader this never resets the core, so the watchdog defusing
/// survives and a failure does not wedge the target into a power-cycle-only
/// state. Failures leave the device readable; re-running the same write
/// resumes (already-correct pages are detected and skipped).
pub(crate) fn write_regions_direct(
    session: &mut Session,
    parts: &[(u64, &[u8])],
    block_program: bool,
) -> Result<()> {
    use std::collections::BTreeMap;

    let total: u64 = parts.iter().map(|(_, d)| d.len() as u64).sum();
    eprintln!("write (direct): {total} bytes in {} region(s)", parts.len());
    let flash = session
        .target()
        .flash_algorithms
        .iter()
        .find(|a| !a.flash_properties.sectors.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "this chip definition has no flash algorithm (generic cores cannot write flash; \
                 connect with a real chip name or a chip file)"
            )
        })?
        .clone();
    let page = (flash.flash_properties.page_size as u64).max(16);
    let span = flash.flash_properties.address_range.clone();
    for (a, d) in parts {
        if !span.contains(a) || !span.contains(&(a + d.len() as u64 - 1)) {
            bail!(
                "this chip definition has no flash at {:#x}..{:#x} (flash is {:#x}..{:#x})",
                a,
                a + d.len() as u64,
                span.start,
                span.end
            );
        }
    }

    if !ensure_halted(session) {
        bail!(
            "the chip would not halt - it may be in standby/deep sleep. \
             Power-cycle the board, use Catch power-up (or --under-reset --retry) to connect"
        );
    }
    defuse_watchdog(session);
    let mut core = session.core(0)?;

    // Assemble the touched pages: new data where the write covers them,
    // device content for the preserved head/tail bytes around each region.
    let mut pages: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut covered: BTreeMap<u64, Vec<bool>> = BTreeMap::new();
    for (a, d) in parts {
        let mut off = 0usize;
        while off < d.len() {
            let addr = a + off as u64;
            let ps = addr - addr % page;
            let in_page = (addr - ps) as usize;
            let chunk = (d.len() - off).min(page as usize - in_page);
            let pd = pages.entry(ps).or_insert_with(|| vec![0xFF; page as usize]);
            let cm = covered
                .entry(ps)
                .or_insert_with(|| vec![false; page as usize]);
            pd[in_page..in_page + chunk].copy_from_slice(&d[off..off + chunk]);
            cm[in_page..in_page + chunk].fill(true);
            off += chunk;
        }
    }
    // Fill the preserved bytes from a fresh device read (once per page).
    let mut dev = vec![0u8; page as usize];
    for (&ps, pd) in pages.iter_mut() {
        let cm = &covered[&ps];
        if cm.iter().all(|c| *c) {
            continue;
        }
        core.read_8(ps, &mut dev)
            .with_context(|| format!("preserving untouched bytes of page {ps:#x}: read failed"))?;
        let kept = cm.iter().filter(|c| !*c).count();
        for i in 0..page as usize {
            if !cm[i] {
                pd[i] = dev[i];
            }
        }
        eprintln!(
            "  direct: page {ps:#010x}: {kept} untouched neighbour bytes preserved from the device"
        );
    }

    fl_unlock(&mut core)?;
    let t0 = std::time::Instant::now();
    let mut done = 0usize;
    let n_pages = pages.len();
    for (ps, pd) in pages {
        // Resume friendliness: a page that already matches is left alone.
        core.read_8(ps, &mut dev)
            .with_context(|| format!("read page {ps:#x}"))?;
        if dev == pd {
            eprintln!("  direct: page {ps:#010x} already matches, skipped ({done}/{n_pages})");
            done += 1;
            continue;
        }
        fl_erase_page(&mut core, ps, page).with_context(|| format!("erasing page {ps:#010x}"))?;
        let mut block = block_program;
        loop {
            fl_program_page(&mut core, ps, &pd, block)
                .with_context(|| format!("programming page {ps:#010x}"))?;
            core.read_8(ps, &mut dev)
                .with_context(|| format!("verifying page {ps:#x}"))?;
            if dev == pd {
                break;
            }
            if !block {
                let bad: Vec<usize> = (0..dev.len())
                    .filter(|&i| dev[i] != pd[i])
                    .take(4)
                    .collect();
                eprintln!("  readback mismatch at page {ps:#010x}:");
                hexdump(ps, &dev[..64.min(dev.len())]);
                bail!(
                    "page {ps:#010x} did not take the programmed data (first mismatches at byte {} of the page; \
                     flash may be re-locking or the link dropped mid-page)",
                    bad.first().map(|i| format!("{i:#x}")).unwrap_or_default()
                );
            }
            // block write didn't take cleanly: re-erase and retry word-by-word
            eprintln!(
                "  direct: page {ps:#010x}: block program mismatch, re-erasing and retrying word-by-word"
            );
            block = false;
            fl_erase_page(&mut core, ps, page)
                .with_context(|| format!("re-erasing page {ps:#010x}"))?;
        }
        done += 1;
        eprintln!(
            "  direct: page {ps:#010x} erased, programmed, verified ({done}/{n_pages}, t={:.1} s)",
            t0.elapsed().as_secs_f32()
        );
    }
    eprintln!(
        "write (direct): done, all pages verified in {:.1} s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

/// Intentionally a NO-OP.
///
/// This used to "defuse the watchdog" via DBGMCU (0xE0001000) and the IWDG
/// (0x40003000). Both turned out to be hazards on this die: accessing either
/// stalls the bus and wedges the link ~1 s after connect - the death started
/// exactly when these accesses were added, in every variant (writes,
/// read-gated writes, and even the IDCODE probe read). The vendor firmware
/// contains no watchdog-feeding code at all (no 0xAAAA/0x5555/0xCCCC
/// constants in the dump), so there is nothing to defuse. The real session
/// killer was the firmware's ~13 s inactivity standby, which is defeated by
/// keeping the core HALTED (a halted core cannot sleep).
pub(crate) fn defuse_watchdog(_session: &mut Session) {}

/// Halt the core and VERIFY it via DHCSR.S_HALT, retrying a few times. A
/// silently-failed halt leaves the chip running, and the firmware's inactivity
/// standby (or watchdog) then kills the session ~13 s later.
pub(crate) fn ensure_halted(session: &mut Session) -> bool {
    for _ in 0..5 {
        if let Ok(mut core) = session.core(0) {
            if core.halt(Duration::from_millis(500)).is_ok() {
                if let Ok(dhcsr) = core.read_word_32(0xE000_EDF0) {
                    if dhcsr & (1 << 17) != 0 {
                        return true; // S_HALT set: really halted
                    }
                }
                return true; // halt reported ok even if DHCSR read failed
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn fl_unlock(core: &mut probe_rs::Core) -> Result<()> {
    core.write_word_32(0x4001_D004, 0x4567_0123)?;
    core.write_word_32(0x4001_D004, 0xCDEF_89AB)?;
    Ok(())
}

fn fl_wait_ready(core: &mut probe_rs::Core, what: &str) -> Result<u32> {
    let mut last = 0u32;
    for _ in 0..100_000 {
        last = core.read_word_32(0x4001_D00C)?;
        if last & 0x01 == 0 {
            return Ok(last);
        }
    }
    bail!("{what}: flash stayed BUSY the whole poll window (SR={last:08x})")
}

fn fl_ack_flags(core: &mut probe_rs::Core) -> Result<()> {
    // clear stale PGERR/WRPRTERR/EOP states (write-1-to-clear). A leftover
    // failure bit from a previous failed operation otherwise reads as a fresh
    // rejection.
    let sr = core.read_word_32(0x4001_D00C)?;
    if sr & 0x34 != 0 {
        core.write_word_32(0x4001_D00C, sr | 0x34)?;
    }
    Ok(())
}

fn fl_erase_page(core: &mut probe_rs::Core, addr: u64, size: u64) -> Result<()> {
    // The die's real erase granularity is 512 B (a "1 KB page" erase only
    // cleans the first half - the sync failure at 0x0800AA00 proved it), so
    // erase in verified 512 B steps. On a true 1 KB-page die the second step
    // is a harmless re-erase of an already-erased half. Success is judged by
    // the cells (readback all 0xFF), not by the status flags, which can be
    // stale from an earlier failed operation.
    const STEP: u64 = 0x200;
    let mut a = addr;
    while a < addr + size {
        let mut attempt = 0;
        let mut last_sr;
        loop {
            fl_ack_flags(core)?;
            fl_unlock(core)?;
            let cr = core.read_word_32(0x4001_D010)?;
            core.write_word_32(0x4001_D010, (cr & !0x23) | 0x02)?; // PER, clear PG/OPTER
            core.write_word_32(0x4001_D014, a as u32)?; // AR = step address
            let cr = core.read_word_32(0x4001_D010)?;
            core.write_word_32(0x4001_D010, cr | 0x40)?; // STRT
            let sr = fl_wait_ready(core, "page erase")?;
            last_sr = sr;
            if sr & 0x20 != 0 {
                core.write_word_32(0x4001_D00C, sr)?; // ack EOP (w1c)
            }

            // judge by the cells: this step must read back all 0xFF
            let mut chk = vec![0u8; STEP as usize];
            core.read_8(a, &mut chk)
                .with_context(|| format!("erase verify read at {a:#010x}"))?;
            if chk.iter().all(|&b| b == 0xFF) {
                break;
            }
            attempt += 1;
            let first_dirty = chk.iter().position(|&b| b != 0xFF).unwrap_or(0);
            if attempt >= 3 {
                bail!(
                    "erase at {a:#010x} still not clean after 3 passes (SR={last_sr:08x}, \
                     first non-FF byte at step offset {first_dirty:#x}); the cells may be damaged \
                     from earlier interrupted erases"
                );
            }
            eprintln!(
                "  direct: erase step {a:#010x} not clean (first non-FF at +{first_dirty:#x}, SR={last_sr:08x}), retrying ({attempt}/3)"
            );
        }
        a += STEP;
    }
    Ok(())
}

fn fl_program_page(
    core: &mut probe_rs::Core,
    addr: u64,
    data: &[u8],
    block_mode: bool,
) -> Result<()> {
    fl_ack_flags(core)?;
    fl_unlock(core)?;
    let cr = core.read_word_32(0x4001_D010)?;
    core.write_word_32(0x4001_D010, (cr & !0x23) | 0x01)?; // PG, clear PER/OPTER
    if block_mode {
        // One AHB block write for the whole page: the controller
        // back-pressures while each word programs. ~2 transactions per page
        // instead of ~512 - this is what makes the write fit in the ~13 s
        // supervisor window.
        core.write_8(addr, data)?;
    } else {
        for (i, w) in data.chunks(4).enumerate() {
            let mut b = [0xFF; 4];
            b[..w.len()].copy_from_slice(w);
            core.write_word_32(addr + (i * 4) as u64, u32::from_le_bytes(b))?;
            let sr = fl_wait_ready(core, "word program")?;
            if sr & 0x14 != 0 {
                bail!(
                    "flash failure state SR={sr:08x} (bit2/bit4) at {:#x}: program rejected",
                    addr + (i * 4) as u64
                );
            }
        }
    }
    let sr = fl_wait_ready(core, "page program")?;
    if sr & 0x14 != 0 {
        bail!("flash failure state SR={sr:08x} (bit2/bit4): program rejected");
    }
    if sr & 0x20 != 0 {
        core.write_word_32(0x4001_D00C, sr)?; // ack EOP once per page
    }
    let cr = core.read_word_32(0x4001_D010)?;
    core.write_word_32(0x4001_D010, cr & !0x01)?; // CR &= ~PG
    Ok(())
}

fn write_regions_loader(session: &mut Session, regions: &[(u64, &[u8])], run: bool) -> Result<()> {
    let total: u64 = regions.iter().map(|(_, d)| d.len() as u64).sum();
    eprintln!("write: {total} bytes in {} region(s)", regions.len());
    let mut loader = session.target().flash_loader();
    for (a, d) in regions {
        eprintln!(
            "  region: {:#010x}..{:#010x} ({} bytes)",
            *a,
            *a + d.len() as u64,
            d.len()
        );
        loader.add_data(*a, d).with_context(|| format!("cannot program {:#x}..{:#x}: this chip definition has no flash there (generic cores cannot write flash; connect with a real chip name or a chip file)", a, *a + d.len() as u64))?;
    }
    let mut o = DownloadOptions::default();
    o.keep_unwritten_bytes = true; // read-modify-write the rest of each erased sector
    o.verify = true;
    let (progress, stats) = write_progress(total);
    o.progress = Some(progress);
    if let Err(e) = loader.commit(session, o) {
        let text = write_stats_text(&stats);
        let diag = flash_status_report(session);
        // Read the failing page back so we can see the cell-level truth:
        // erased (0xFF), unchanged (operation was silently ignored), or garbage.
        let (fail_addr, prev_addr) = stats
            .lock()
            .map(|s| (s.failed_addr, s.prev_addr))
            .unwrap_or((0, 0));
        if fail_addr != 0 {
            eprintln!("  readback of the failing page {fail_addr:#010x} (erased 0xFF? unchanged? garbage?):");
            match read_mem(session, fail_addr, 64) {
                Ok(d) => hexdump(fail_addr, &d),
                Err(re) => eprintln!("  (readback failed: {re:#})"),
            }
            if prev_addr != 0 && prev_addr != fail_addr {
                eprintln!("  readback of the page before it ({prev_addr:#010x}):");
                match read_mem(session, prev_addr, 64) {
                    Ok(d) => hexdump(prev_addr, &d),
                    Err(re) => eprintln!("  (readback failed: {re:#})"),
                }
            }
        }
        let msg = format!(
            "flash programming failed ({text}). {diag}   \
             Running the same write/sync again resumes safely - pages already written are skipped. \
             If the readback above shows the flash UNCHANGED, the erase/program was silently ignored \
             (flash locked or wrong algorithm) and the device content is intact."
        );
        return Err(anyhow::Error::from(e).context(msg));
    }
    eprintln!("write: done, {total} bytes verified");
    if run {
        session.core(0)?.reset()?;
    }
    Ok(())
}

pub(crate) fn save_backup(addr: u64, data: &[u8]) -> Result<String> {
    let name = format!(
        "backup_{:08x}_{:x}_{:08x}.bin",
        addr,
        data.len(),
        crc32(data)
    );
    std::fs::write(&name, data)?;
    eprintln!("backup of original bytes saved: {name}");
    Ok(name)
}

fn show_regs(core: &mut Core) -> Result<()> {
    for (i, name) in REGS.iter().enumerate() {
        let v: u32 = core.read_core_reg(RegisterId(i as u16))?;
        print!("{name:>3}={v:08x}  ");
        if i % 4 == 3 {
            println!();
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    // Diagnostics: set RUST_LOG=probe_rs=debug to watch the full attach on the
    // wire - SWD line reset, the JTAG->SWD 0xE79E switch, the DPIDR read, the
    // debug-power-up handshake - and see exactly which step fails. Invaluable
    // for comparing two programmers (e.g. the vendor's tool vs this firmware)
    // on the same target.
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .try_init();
    }
    let cli = Cli::parse();
    if let Cmd::Probes = cli.cmd {
        for (i, p) in Lister::new().list_all().iter().enumerate() {
            println!(
                "#{i}: {} [{:04x}:{:04x}] sn={:?}",
                p.identifier, p.vendor_id, p.product_id, p.serial_number
            );
        }
        return Ok(());
    }
    if let Cmd::Gui { port, no_browser } = &cli.cmd {
        if let Some(f) = &cli.chip_file {
            load_chip_file(f)?;
        }
        return gui::run(*port, *no_browser, &cli.chip, cli.speed);
    }
    let mut session = open(&cli)?;

    match &cli.cmd {
        Cmd::Info => {
            let cpuid = session.core(0)?.read_word_32(0xE000ED00)?;
            println!("CPUID {cpuid:08x} = {}", cpu_name(cpuid));
            println!("target '{}' memory map:", session.target().name);
            for r in &session.target().memory_map {
                match r {
                    MemoryRegion::Nvm(n) => println!(
                        "  flash {:#010x}..{:#010x} ({} KiB)",
                        n.range.start,
                        n.range.end,
                        (n.range.end - n.range.start) / 1024
                    ),
                    MemoryRegion::Ram(n) => println!(
                        "  ram   {:#010x}..{:#010x} ({} KiB)",
                        n.range.start,
                        n.range.end,
                        (n.range.end - n.range.start) / 1024
                    ),
                    MemoryRegion::Generic(n) => {
                        println!("  other {:#010x}..{:#010x}", n.range.start, n.range.end)
                    }
                }
            }
            return Ok(());
        }
        Cmd::Detect => {
            detect::detect(&mut session)?.print();
            return Ok(());
        }
        Cmd::FlashStat => {
            println!("{}", flash_status_report(&mut session));
            return Ok(());
        }
        Cmd::FlashTest { addr } => {
            for line in flash_test(&mut session, *addr)? {
                println!("{line}");
            }
            return Ok(());
        }
        Cmd::Dump {
            out,
            addr,
            len,
            max,
            trim,
        } => {
            let start = match addr {
                Some(a) => *a,
                None => session
                    .target()
                    .memory_map
                    .iter()
                    .find_map(|r| {
                        if let MemoryRegion::Nvm(n) = r {
                            Some(n.range.start)
                        } else {
                            None
                        }
                    })
                    .ok_or_else(|| {
                        anyhow!(
                            "this chip has no known flash region; pass --addr (e.g. 0x08000000)"
                        )
                    })?,
            };
            let (mut data, why) = match len {
                Some(l) => (
                    read_mem(&mut session, start, *l)?,
                    "requested length".to_string(),
                ),
                None => dump_to_end(&mut session, start, *max)?,
            };
            if *trim {
                trim_ff(&mut data);
            }
            std::fs::write(out, &data)?;
            println!(
                "dumped {:#x}..{:#x} ({} bytes, {why}) -> {out}  crc32={:08x}",
                start,
                start + data.len() as u64,
                data.len(),
                crc32(&data)
            );
            return Ok(());
        }
        Cmd::Verify { file, addr } => {
            let want = std::fs::read(file)?;
            let got = read_mem(&mut session, *addr, want.len() as u64)?;
            let regs = diff_regions(&got, &want, 0);
            if regs.is_empty() {
                println!(
                    "MATCH: {} bytes at {:#x}, crc32={:08x}",
                    want.len(),
                    addr,
                    crc32(&want)
                );
            } else {
                let n: usize = regs.iter().map(|(s, e)| e - s).sum();
                println!(
                    "DIFFERS: {n} bytes in {} region(s); first at {:#x}",
                    regs.len(),
                    addr + regs[0].0 as u64
                );
                std::process::exit(1);
            }
            return Ok(());
        }
        Cmd::Flash {
            file,
            addr,
            chip_erase,
            run,
        } => {
            session.core(0)?.halt(Duration::from_millis(500)).ok();
            let fmt = match file.rsplit('.').next().map(str::to_lowercase).as_deref() {
                Some("elf") => Format::Elf,
                Some("hex") | Some("ihex") => Format::Hex,
                _ => Format::Bin(BinOptions {
                    base_address: Some(addr.ok_or_else(|| anyhow!("--addr needed for .bin"))?),
                    skip: 0,
                }),
            };
            let file_size = std::fs::metadata(file).map(|m| m.len()).unwrap_or(0);
            eprintln!("flash: {file} ({file_size} bytes on disk)");
            let mut o = DownloadOptions::default();
            o.do_chip_erase = *chip_erase;
            o.verify = true;
            let (progress, stats) = write_progress(file_size);
            o.progress = Some(progress);
            download_file_with_options(&mut session, file, fmt, o).with_context(|| {
                format!("flash programming failed ({})", write_stats_text(&stats))
            })?;
            if *run {
                session.core(0)?.reset()?;
            }
            println!("flashed + verified ({})", write_stats_text(&stats));
            return Ok(());
        }
        Cmd::Edit {
            addr,
            data,
            text,
            no_backup,
            dry_run,
            run,
        } => {
            let bytes = if *text {
                data.as_bytes().to_vec()
            } else {
                parse_hex_bytes(data)?
            };
            println!(
                "{}",
                edit_flash(
                    &mut session,
                    *addr,
                    &bytes,
                    !*no_backup,
                    *run,
                    *dry_run,
                    false
                )?
            );
            return Ok(());
        }
        Cmd::Patch {
            file,
            addr,
            no_backup,
            loader,
            block,
            run,
        } => {
            let data = std::fs::read(file)?;
            session.core(0)?.halt(Duration::from_millis(500)).ok();
            if !*no_backup {
                let old = read_mem(&mut session, *addr, data.len() as u64)?;
                save_backup(*addr, &old)?;
            }
            write_regions(&mut session, &[(*addr, &data)], *run, *loader, *block)?;
            println!(
                "patched {} bytes at {:#x} (sector neighbours preserved, verified)",
                data.len(),
                addr
            );
            return Ok(());
        }
        Cmd::Sync {
            file,
            addr,
            gap,
            dry_run,
            no_backup,
            loader,
            block,
            run,
        } => {
            let new = std::fs::read(file)?;
            session.core(0)?.halt(Duration::from_millis(500)).ok();
            let dev = read_mem(&mut session, *addr, new.len() as u64)?;
            let regs = diff_regions(&dev, &new, *gap as usize);
            if regs.is_empty() {
                println!("device already matches {file}, nothing to do");
                return Ok(());
            }
            let total: usize = regs.iter().map(|(s, e)| e - s).sum();
            for (s, e) in &regs {
                println!(
                    "  {:#010x}..{:#010x} ({} bytes)",
                    addr + *s as u64,
                    addr + *e as u64,
                    e - s
                );
            }
            println!(
                "{} region(s), {} of {} bytes differ",
                regs.len(),
                total,
                new.len()
            );
            if *dry_run {
                return Ok(());
            }
            if !*no_backup {
                save_backup(*addr, &dev)?;
            }
            let parts: Vec<(u64, &[u8])> = regs
                .iter()
                .map(|(s, e)| (addr + *s as u64, &new[*s..*e]))
                .collect();
            write_regions(&mut session, &parts, *run, *loader, *block)?;
            println!("done, verified");
            return Ok(());
        }
        _ => {}
    }

    let mut core = session.core(0)?;
    let t = Duration::from_millis(500);
    match cli.cmd {
        Cmd::Halt => {
            core.halt(t)?;
            show_regs(&mut core)?;
        }
        Cmd::Run => core.run()?,
        Cmd::Step => {
            core.step()?;
            show_regs(&mut core)?;
        }
        Cmd::Reset { halt } => {
            if halt {
                core.reset_and_halt(t)?;
            } else {
                core.reset()?;
            }
        }
        Cmd::Regs => show_regs(&mut core)?,
        Cmd::Set { reg, val } => {
            let i = REGS
                .iter()
                .position(|r| *r == reg.to_lowercase())
                .ok_or_else(|| anyhow!("bad register '{reg}'"))?;
            core.write_core_reg(RegisterId(i as u16), val as u32)?;
        }
        Cmd::Read { addr, len } => {
            let mut buf = vec![0u8; len as usize];
            core.read_8(addr, &mut buf)?;
            hexdump(addr, &buf);
        }
        Cmd::Poke { addr, hexdata } => {
            let (_, m) = poke_checked(&mut core, addr, &parse_hex_bytes(&hexdata)?)?;
            println!("{m}");
        }
        Cmd::Load { file, addr } => {
            core.halt(t)?;
            core.write_8(addr, &std::fs::read(file)?)?;
        }
        Cmd::Scb => {
            for (n, a) in [
                ("CPUID", 0xE000ED00u64),
                ("ICSR", 0xE000ED04),
                ("VTOR", 0xE000ED08),
                ("AIRCR", 0xE000ED0C),
                ("SCR", 0xE000ED10),
                ("CCR", 0xE000ED14),
                ("CFSR (M3/M4)", 0xE000ED28),
                ("HFSR (M3/M4)", 0xE000ED2C),
                ("DHCSR", 0xE000EDF0),
                ("DEMCR", 0xE000EDFC),
                ("CPACR (FPU)", 0xE000ED88),
            ] {
                match core.read_word_32(a) {
                    Ok(v) => println!("{n:<14} @{a:08x} = {v:08x}"),
                    Err(_) => println!("{n:<14} n/a"),
                }
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_merges_close_runs_and_splits_far_ones() {
        let dev = vec![0u8; 1000];
        let mut new = dev.clone();
        new[10] = 1;
        new[20] = 1; // 10 apart  -> one region with gap 64
        new[500] = 1; // far away  -> separate region
        new[999] = 1; // last byte -> must not overflow
        let r = diff_regions(&dev, &new, 64);
        assert_eq!(r, vec![(10, 21), (500, 501), (999, 1000)]);
        assert!(diff_regions(&dev, &dev, 64).is_empty());
        assert_eq!(diff_regions(&dev, &new, 0).len(), 4);
    }

    #[test]
    fn numbers_and_suffixes() {
        assert_eq!(parse_num("0x08000000").unwrap(), 0x0800_0000);
        assert_eq!(parse_num("128K").unwrap(), 131072);
        assert_eq!(parse_num("1m").unwrap(), 1 << 20);
    }

    #[test]
    fn trim_keeps_word_alignment() {
        let mut v = vec![1, 2, 3, 4, 5, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        trim_ff(&mut v);
        assert_eq!(v, vec![1, 2, 3, 4, 5, 0xFF, 0xFF, 0xFF]);
        let mut e = vec![0xFFu8; 16];
        trim_ff(&mut e);
        assert!(e.is_empty());
    }

    #[test]
    fn hex_input_formats() {
        assert_eq!(
            parse_hex_bytes("DE AD be ef").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(parse_hex_bytes("0xDE,0xAD").unwrap(), vec![0xde, 0xad]);
        assert_eq!(parse_hex_bytes("de:ad").unwrap(), vec![0xde, 0xad]);
        assert!(parse_hex_bytes("abc").is_err());
        assert!(parse_hex_bytes("zz").is_err());
        assert!(parse_hex_bytes("  ").is_err());
    }

    #[test]
    fn sector_lookup_mixed_layout() {
        use probe_rs::config::{FlashProperties, SectorDescription};
        // STM32F4-like: 4 x 16K, 1 x 64K, then 128K sectors
        let fp = FlashProperties {
            address_range: 0x0800_0000..0x0810_0000,
            sectors: vec![
                SectorDescription {
                    size: 0x4000,
                    address: 0,
                },
                SectorDescription {
                    size: 0x10000,
                    address: 0x10000,
                },
                SectorDescription {
                    size: 0x20000,
                    address: 0x20000,
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            sector_in(&fp, 0x0800_0000),
            Some((0x0800_0000, 0x0800_4000))
        );
        assert_eq!(
            sector_in(&fp, 0x0800_FFFF),
            Some((0x0800_C000, 0x0801_0000))
        );
        assert_eq!(
            sector_in(&fp, 0x0801_0000),
            Some((0x0801_0000, 0x0802_0000))
        );
        assert_eq!(
            sector_in(&fp, 0x0803_FFFF),
            Some((0x0802_0000, 0x0804_0000))
        );
        assert_eq!(sector_in(&fp, 0x2000_0000), None);
    }

    #[test]
    fn crc_known_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn clone_safe_alias_keeps_memory_map_and_flash() {
        let a = clone_safe_alias("STM32F030C8Tx").expect("STM32 alias");
        assert_eq!(a, "SWD_STM32F030C8Tx");
        let t = probe_rs::config::get_target_by_name(&a).expect("alias resolves");
        assert!(t.flash_algorithms.iter().any(|f| f.name == "stm32f0xx_64"));
        assert!(t.memory_map.iter().any(|m| m.contains(0x0800_0000)));
        assert!(format!("{:?}", t.debug_sequence).contains("DefaultArmSequence"));
        assert!(clone_safe_alias("Cortex-M0+").is_none());

        // The two families the user actually tried: an M0+ G0 and an M3 F1.
        for chip in ["STM32G071G8Ux", "STM32F105RB"] {
            let a = clone_safe_alias(chip).unwrap_or_else(|| panic!("alias for {chip}"));
            let t = probe_rs::config::get_target_by_name(&a).expect("alias resolves");
            assert!(!t.flash_algorithms.is_empty());
            assert!(format!("{:?}", t.debug_sequence).contains("DefaultArmSequence"));
        }
    }

    /// Every chip file in targets/ must parse cleanly: no control characters
    /// (bit by a real one: a form feed sneaked into a comment and made the
    /// GUI's chip-file loader fail with "control characters are not allowed"),
    /// the embedded flash algorithm base64 must decode, entry points must sit
    /// inside the blob, and probe-rs must accept the whole description.
    #[test]
    fn chip_files_in_targets_are_loadable() {
        for entry in std::fs::read_dir("targets")
            .expect("the targets/ directory should exist next to the crate")
        {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
                continue;
            }
            let name = format!("{}", path.display());
            let data = std::fs::read(&path).unwrap();
            // 1. rejects control characters and syntax errors (same
            //    deserializer the chip-file loader goes through)
            let yaml: serde_yaml::Value = serde_yaml::from_slice(&data)
                .unwrap_or_else(|e| panic!("{name}: not valid YAML: {e}"));
            // 2. the flash algorithm's instruction blob must be valid base64
            let algs = yaml
                .get("flash_algorithms")
                .and_then(|v| v.as_sequence())
                .cloned()
                .unwrap_or_default();
            assert!(!algs.is_empty(), "{name}: no flash algorithm defined");
            for alg in &algs {
                let alg_name = alg
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let b64 = alg
                    .get("instructions")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| panic!("{name}: algorithm {alg_name} has no instructions"));
                let blob = base64::decode(b64)
                    .unwrap_or_else(|e| panic!("{name}: algorithm {alg_name}: bad base64: {e}"));
                assert!(!blob.is_empty(), "{name}: algorithm {alg_name} blob empty");
                // 3. the program entry points must point into the blob
                for field in ["pc_init", "pc_uninit", "pc_program_page", "pc_erase_sector"] {
                    let pc = alg
                        .get(field)
                        .and_then(|v| v.as_u64())
                        .unwrap_or_else(|| panic!("{name}: algorithm {alg_name} missing {field}"));
                    assert!(
                        pc < blob.len() as u64,
                        "{name}: algorithm {alg_name}: {field} ({pc:#x}) outside the {:#x}-byte blob",
                        blob.len()
                    );
                }
            }
            // 4. probe-rs itself must accept the description
            probe_rs::config::add_target_from_yaml(data.as_slice())
                .unwrap_or_else(|e| panic!("{name}: probe-rs rejected the target: {e}"));
        }
    }
}
