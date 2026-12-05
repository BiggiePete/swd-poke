//! Minimal GUI: a tiny local HTTP server + one embedded HTML page.
//! Single-threaded on purpose: the probe session lives here and requests run one at a time.

use crate::{
    cpu_name, crc32, diff_regions, dump_to_end, edit_flash, load_chip_file, open_session_retry,
    parse_hex_bytes, parse_num, poke_checked, read_mem, save_backup, trim_ff, write_regions,
};
use anyhow::{anyhow, bail, Context, Result};
use probe_rs::config::{families, MemoryRegion};
use probe_rs::flashing::{
    download_file_with_options, erase_all, BinOptions, DownloadOptions, Format,
};
use probe_rs::probe::list::Lister;
use probe_rs::{CoreStatus, MemoryInterface, RegisterId, Session};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;
use tiny_http::{Header, Response, Server};

const INDEX: &str = include_str!("index.html");
const REGS: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr",
    "pc",
];
const T: Duration = Duration::from_millis(500);

struct State {
    session: Option<Session>,
    chip: String,
    /// When the current session was connected, for the session-lifetime log.
    connected_at: Option<std::time::Instant>,
}
enum Reply {
    Json(Value),
    File(Vec<u8>, String, String),
}

fn token() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let a = RandomState::new().build_hasher().finish();
    let b = RandomState::new().build_hasher().finish();
    format!("{a:016x}{b:016x}")
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                o.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = h {
                    o.push(v);
                    i += 3;
                } else {
                    o.push(b'%');
                    i += 1;
                }
            }
            c => {
                o.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&o).into_owned()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (pct_decode(k), pct_decode(v))
        })
        .collect()
}

fn open_browser(url: &str) {
    #[cfg(windows)]
    let r = {
        use std::os::windows::process::CommandExt;
        // cmd.exe treats an unquoted `&` as a command separator, so a URL like
        // `/?t=...&chip=...` gets truncated and `chip=...` is run as a second
        // command ("'chip' is not recognized..."). raw_arg passes the already
        // quoted command line through verbatim, so `start` receives the whole
        // URL and the chip parameter is not lost.
        std::process::Command::new("cmd")
            .arg("/C")
            .raw_arg(format!("start \"\" \"{url}\""))
            .spawn()
    };
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(url).spawn();
    if r.is_err() {
        eprintln!("could not open a browser; open the URL above manually");
    }
}

pub fn run(port: u16, no_browser: bool, default_chip: &str, default_speed: u32) -> Result<()> {
    let server = Server::http(("127.0.0.1", port))
        .map_err(|e| anyhow!("cannot listen on 127.0.0.1:{port}: {e}"))?;
    let tok = token();
    let mut url = format!(
        "http://127.0.0.1:{port}/?t={tok}&chip={}",
        default_chip.replace('+', "%2B")
    );
    if default_speed > 0 {
        url.push_str(&format!("&speed={default_speed}"));
    }
    println!("swdpoke GUI running at:\n  {url}\nPress Ctrl+C to quit.");
    if !no_browser {
        open_browser(&url);
    }
    let mut st = State {
        session: None,
        chip: default_chip.to_string(),
        connected_at: None,
    };

    for mut req in server.incoming_requests() {
        let full = req.url().to_string();
        let (path, query) = full.split_once('?').unwrap_or((&full, ""));
        let q = parse_query(query);
        let json_h = Header::from_bytes("Content-Type", "application/json").unwrap();
        if q.get("t").map(String::as_str) != Some(tok.as_str()) {
            let _ = req.respond(
                Response::from_string("forbidden: open the URL printed by swdpoke")
                    .with_status_code(403),
            );
            continue;
        }
        if path == "/" {
            let _ = req.respond(Response::from_string(INDEX).with_header(
                Header::from_bytes("Content-Type", "text/html; charset=utf-8").unwrap(),
            ));
            continue;
        }
        let mut body = Vec::new();
        let _ = req.as_reader().read_to_end(&mut body);
        match handle(&mut st, path, &q, body) {
            Ok(Reply::Json(v)) => {
                let _ = req.respond(Response::from_string(v.to_string()).with_header(json_h));
            }
            Ok(Reply::File(b, name, info)) => {
                let _ = req.respond(
                    Response::from_data(b)
                        .with_header(
                            Header::from_bytes("Content-Type", "application/octet-stream").unwrap(),
                        )
                        .with_header(
                            Header::from_bytes(
                                "Content-Disposition",
                                format!("attachment; filename=\"{name}\""),
                            )
                            .unwrap(),
                        )
                        .with_header(Header::from_bytes("X-Dump-Info", info).unwrap())
                        .with_header(Header::from_bytes("X-Filename", name).unwrap()),
                );
            }
            Err(e) => {
                let mut msg = format!("{e:#}");
                // The cheap CMSIS-DAP probes drop the link now and then
                // (JtagNoDeviceConnected / SwdDpError). A dead session stays
                // dead: drop it so the next request reconnects cleanly.
                if msg.contains("JtagNoDeviceConnected")
                    || msg.contains("NoDeviceConnected")
                    || msg.contains("SwdDpError")
                    || msg.contains("probe does not support")
                    || msg.contains("USB")
                {
                    st.session = None;
                    msg.push_str(
                        "  -- the probe lost the target: check power and the SWDIO/SWCLK/GND \
                         wiring, then press Connect again; sync resumes where it stopped",
                    );
                }
                eprintln!("error on {path}: {msg}");
                let _ = req.respond(
                    Response::from_string(json!({ "error": msg }).to_string())
                        .with_status_code(500)
                        .with_header(json_h),
                );
            }
        }
    }
    Ok(())
}

fn status_str(s: CoreStatus) -> String {
    match s {
        CoreStatus::Running => "running".into(),
        CoreStatus::Halted(_) => "halted".into(),
        CoreStatus::LockedUp => "locked up".into(),
        CoreStatus::Sleeping => "sleeping".into(),
        CoreStatus::Unknown => "unknown".into(),
    }
}

fn ok() -> Result<Reply> {
    Ok(Reply::Json(json!({ "ok": true })))
}

fn handle(st: &mut State, path: &str, q: &HashMap<String, String>, body: Vec<u8>) -> Result<Reply> {
    let num = |k: &str| -> Result<u64> {
        let v = q.get(k).ok_or_else(|| anyhow!("missing parameter '{k}'"))?;
        parse_num(v).map_err(|e| anyhow!(e))
    };
    let flag = |k: &str| q.get(k).map(|v| v == "1" || v == "true").unwrap_or(false);

    // ---- calls that don't need a connection ----
    match path {
        "/api/probes" => {
            let v: Vec<Value> = Lister::new().list_all().iter().enumerate()
                .map(|(i, p)| json!({ "index": i, "name": format!("#{i} {} [{:04x}:{:04x}]", p.identifier, p.vendor_id, p.product_id) })).collect();
            return Ok(Reply::Json(json!(v)));
        }
        "/api/chips" => {
            let mut v: Vec<String> = families()
                .iter()
                .flat_map(|f| f.variants.iter().map(|c| c.name.clone()))
                .collect();
            v.sort();
            v.dedup();
            return Ok(Reply::Json(json!(v)));
        }
        "/api/chipfile" => {
            let path = std::env::temp_dir().join("swdpoke_target.yaml");
            std::fs::write(&path, &body)?;
            load_chip_file(path.to_str().unwrap())?;
            return ok();
        }
        "/api/connect" => {
            st.session = None; // drop any old session first so the probe is free
            let chip = q.get("chip").cloned().unwrap_or_default();
            if chip.is_empty() {
                bail!("enter a chip name (e.g. Cortex-M0+ for a generic connection)");
            }
            let tries = q
                .get("tries")
                .and_then(|t| t.parse::<u32>().ok())
                .unwrap_or(1)
                .clamp(1, 1000);
            match open_session_retry(
                &chip,
                q.get("probe")
                    .and_then(|p| parse_num(p).ok())
                    .unwrap_or(0) as usize,
                flag("under_reset"),
                tries,
                0,
                flag("halt"),
                q.get("speed")
                    .and_then(|p| parse_num(p).ok())
                    .unwrap_or(0) as u32,
                None,
            ) {
                Ok((mut s, n, halted)) => {
                    // The firmware deep-sleeps ~13 s after losing interest and
                    // SWD dies with it; a halted core cannot sleep. Verify the
                    // halt took, and say so loudly if it did not.
                    if !halted {
                        let _ = s.core(0).and_then(|mut c| c.halt(T));
                    }
                    let really = crate::ensure_halted(&mut s);
                    eprintln!(
                        "connect: session #{:?} halted={} (DHCSR-verified={really})",
                        std::process::id(),
                        really
                    );
                    crate::defuse_watchdog(&mut s);
                    st.session = Some(s);
                    st.chip = chip;
                    st.connected_at = Some(std::time::Instant::now());
                    return Ok(Reply::Json(
                        json!({ "ok": true, "attempts": n, "halted": really }),
                    ));
                }
                // a failed multi-try chunk is not an error: the page keeps trying until its total is used up
                Err(e) if tries > 1 && e.to_string().starts_with("no response after") => {
                    return Ok(Reply::Json(
                        json!({ "ok": false, "attempts": tries, "error": format!("{e:#}") }),
                    ))
                }
                Err(e) => return Err(e),
            }
        }
        "/api/disconnect" => {
            st.session = None;
            return ok();
        }
        "/api/status" => {
            let Some(s) = st.session.as_mut() else {
                return Ok(Reply::Json(json!({ "connected": false })));
            };
            let age = st
                .connected_at
                .map(|t| format!("{} s", t.elapsed().as_secs()))
                .unwrap_or_else(|| "?".into());
            let out = (|| -> Result<String> {
                let mut c = s.core(0)?;
                let status = c.status()?;
                Ok(status_str(status))
            })();
            match out {
                Ok(state) => {
                    eprintln!("  status at t={age}: {state}");
                    return Ok(Reply::Json(
                        json!({ "connected": true, "chip": st.chip, "state": state }),
                    ));
                }
                Err(e) => {
                    eprintln!("  status at t={age}: FAILED ({e:#})");
                    return Err(e).context("status poll failed");
                }
            }
        }
        _ => {}
    }

    let s = st
        .session
        .as_mut()
        .ok_or_else(|| anyhow!("not connected"))?;
    match path {
        "/api/detect" => Ok(Reply::Json(crate::detect::detect(s)?.to_json())),
        "/api/info" => {
            let cpuid = s.core(0)?.read_word_32(0xE000ED00)?;
            let regions: Vec<Value> = s
                .target()
                .memory_map
                .iter()
                .map(|r| match r {
                    MemoryRegion::Nvm(n) => {
                        json!({ "kind": "flash", "start": n.range.start, "end": n.range.end })
                    }
                    MemoryRegion::Ram(n) => {
                        json!({ "kind": "ram", "start": n.range.start, "end": n.range.end })
                    }
                    MemoryRegion::Generic(n) => {
                        json!({ "kind": "other", "start": n.range.start, "end": n.range.end })
                    }
                })
                .collect();
            Ok(Reply::Json(
                json!({ "cpuid": format!("{cpuid:08x}"), "core": cpu_name(cpuid), "target": s.target().name, "regions": regions }),
            ))
        }
        "/api/halt" => {
            s.core(0)?.halt(T)?;
            ok()
        }
        "/api/run" => {
            s.core(0)?.run()?;
            ok()
        }
        "/api/step" => {
            s.core(0)?.step()?;
            ok()
        }
        "/api/reset" => {
            let mut c = s.core(0)?;
            if flag("halt") {
                c.reset_and_halt(T)?;
            } else {
                c.reset()?;
            }
            ok()
        }
        "/api/regs" => {
            let mut c = s.core(0)?;
            let mut out = Vec::new();
            for (i, n) in REGS.iter().enumerate() {
                let v: u32 = c.read_core_reg(RegisterId(i as u16))?;
                out.push(json!({ "name": n, "value": format!("{v:08x}") }));
            }
            for (n, id) in [("xpsr", 16u16), ("msp", 17), ("psp", 18)] {
                if let Ok(v) = c.read_core_reg::<u32>(RegisterId(id)) {
                    out.push(json!({ "name": n, "value": format!("{v:08x}") }));
                }
            }
            Ok(Reply::Json(json!(out)))
        }
        "/api/setreg" => {
            let name = q
                .get("name")
                .ok_or_else(|| anyhow!("missing name"))?
                .to_lowercase();
            let id = match name.as_str() {
                "xpsr" => 16,
                "msp" => 17,
                "psp" => 18,
                n => REGS
                    .iter()
                    .position(|r| *r == n)
                    .ok_or_else(|| anyhow!("unknown register '{n}'"))? as u16,
            };
            s.core(0)?
                .write_core_reg(RegisterId(id), num("value")? as u32)?;
            ok()
        }
        "/api/read" => {
            let (a, l) = (num("addr")?, num("len")?);
            if l > 1 << 20 {
                bail!("view is limited to 1 MiB; use Dump to file for more");
            }
            let d = read_mem(s, a, l)?;
            Ok(Reply::Json(json!({ "addr": a, "hex": hex::encode(d) })))
        }
        "/api/write" => {
            // straight to memory (RAM / peripherals) - NOT for flash
            let data = parse_hex_bytes(q.get("hex").map(String::as_str).unwrap_or(""))
                .context("hex bytes expected, e.g. DE AD BE EF")?;
            let (stuck, msg) = poke_checked(&mut s.core(0)?, num("addr")?, &data)?;
            Ok(Reply::Json(json!({ "stuck": stuck, "message": msg })))
        }
        "/api/editflash" => {
            // typed bytes -> flash, in place
            let raw = q.get("hex").map(String::as_str).unwrap_or("");
            let data = if flag("text") {
                raw.as_bytes().to_vec()
            } else {
                parse_hex_bytes(raw)?
            };
            let msg = edit_flash(
                s,
                num("addr")?,
                &data,
                !flag("no_backup"),
                flag("run"),
                flag("dry_run"),
                flag("loader"),
            )?;
            Ok(Reply::Json(json!({ "message": msg })))
        }
        "/api/dump" => {
            let (a, l) = (num("addr")?, num("len")?);
            let d = read_mem(s, a, l)?;
            Ok(Reply::File(
                d,
                format!("dump_{a:08x}_{l:x}.bin"),
                format!("{l} bytes at {a:#x}"),
            ))
        }
        "/api/dumpbin" => {
            // start address -> end of device
            let a = num("addr")?;
            let max = q
                .get("max")
                .map(|m| parse_num(m).unwrap_or(2 << 20))
                .unwrap_or(2 << 20);
            let (mut d, why) = dump_to_end(s, a, max)?;
            if flag("trim") {
                trim_ff(&mut d);
            }
            let info = format!(
                "{} bytes from {a:#x} to {:#x}; {why}; crc32 {:08x}",
                d.len(),
                a + d.len() as u64,
                crc32(&d)
            );
            Ok(Reply::File(
                d.clone(),
                format!("dump_{a:08x}_{:x}.bin", d.len()),
                info,
            ))
        }
        "/api/scb" => {
            let mut c = s.core(0)?;
            let regs = [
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
            ];
            let v: Vec<Value> = regs.iter().map(|(n, a)| match c.read_word_32(*a) {
                Ok(x) => json!({ "name": n, "addr": format!("{a:08x}"), "value": format!("{x:08x}") }),
                Err(_) => json!({ "name": n, "addr": format!("{a:08x}"), "value": "n/a" }) }).collect();
            Ok(Reply::Json(json!(v)))
        }
        "/api/flashstat" => {
            // TM32 flash controller: KEYR 0x4001D004, OPTKEYR 0x4001D008,
            // SR 0x4001D00C, CR 0x4001D010 (bit7 = LOCK), AR 0x4001D014.
            let text = crate::flash_status_report(s);
            let mut c = s.core(0)?;
            let sr = c.read_word_32(0x4001_D00C).ok();
            let cr = c.read_word_32(0x4001_D010).ok();
            let ar = c.read_word_32(0x4001_D014).ok();
            Ok(Reply::Json(json!({
                "text": text,
                "sr": sr.map(|v| format!("{v:08x}")),
                "cr": cr.map(|v| format!("{v:08x}")),
                "ar": ar.map(|v| format!("{v:08x}")),
                "locked": cr.map(|v| v & 0x80 != 0),
            })))
        }
        "/api/flashtest" => {
            let addr = q
                .get("addr")
                .map(|v| parse_num(v).unwrap_or(0x0800_C000))
                .unwrap_or(0x0800_C000);
            let lines = crate::flash_test(s, addr)?;
            Ok(Reply::Json(json!({
                "log": lines,
                "message": format!("flash test finished at {addr:#x} - see the log below the button"),
            })))
        }
        "/api/word" => {
            let v = s.core(0)?.read_word_32(num("addr")?)?;
            Ok(Reply::Json(json!({ "value": format!("{v:08x}") })))
        }
        "/api/setword" => {
            s.core(0)?
                .write_word_32(num("addr")?, num("value")? as u32)?;
            ok()
        }
        "/api/erase_all" => {
            erase_all(s, None)?;
            ok()
        }

        // ---- body = file contents ----
        "/api/load" => {
            // file -> RAM (or any memory), no flash algorithm
            let mut c = s.core(0)?;
            c.halt(T).ok();
            c.write_8(num("addr")?, &body)?;
            Ok(Reply::Json(
                json!({ "message": format!("wrote {} bytes at {:#x}", body.len(), num("addr")?) }),
            ))
        }
        "/api/verify" => {
            let a = num("addr")?;
            let dev = read_mem(s, a, body.len() as u64)?;
            let d = diff_regions(&dev, &body, 0);
            let n: usize = d.iter().map(|(x, y)| y - x).sum();
            let msg = if d.is_empty() {
                format!(
                    "MATCH: {} bytes at {a:#x}, crc32 {:08x}",
                    body.len(),
                    crc32(&body)
                )
            } else {
                format!(
                    "DIFFERS: {n} bytes in {} region(s); first at {:#x}",
                    d.len(),
                    a + d[0].0 as u64
                )
            };
            Ok(Reply::Json(
                json!({ "match": d.is_empty(), "message": msg }),
            ))
        }
        "/api/flash" => {
            // elf / hex / bin
            let name = q
                .get("name")
                .cloned()
                .unwrap_or_else(|| "fw.bin".into())
                .to_lowercase();
            let ext = name.rsplit('.').next().unwrap_or("bin").to_string();
            let size = body.len() as u64;
            let tmp = std::env::temp_dir().join(format!("swdpoke_upload.{ext}"));
            std::fs::write(&tmp, &body)?;
            eprintln!("flash: {} ({size} bytes uploaded)", tmp.display());
            s.core(0)?.halt(T).ok();
            let fmt = match ext.as_str() {
                "elf" => Format::Elf,
                "hex" | "ihex" => Format::Hex,
                _ => Format::Bin(BinOptions {
                    base_address: Some(num("addr").context("a .bin needs a start address")?),
                    skip: 0,
                }),
            };
            let mut o = DownloadOptions::default();
            o.verify = true;
            o.do_chip_erase = flag("chip_erase");
            let (progress, stats) = crate::write_progress(size);
            o.progress = Some(progress);
            download_file_with_options(s, &tmp, fmt, o).with_context(|| {
                format!(
                    "programming {size} bytes failed ({})",
                    crate::write_stats_text(&stats)
                )
            })?;
            if flag("run") {
                s.core(0)?.reset()?;
            }
            Ok(Reply::Json(json!({
                "message": format!("programmed and verified {size} bytes ({})", crate::write_stats_text(&stats))
            })))
        }
        "/api/patch" => {
            let a = num("addr")?;
            s.core(0)?.halt(T).ok();
            let mut msg = String::new();
            if !flag("no_backup") {
                let old = read_mem(s, a, body.len() as u64)?;
                msg = format!(" Backup: {}.", save_backup(a, &old)?);
            }
            write_regions(s, &[(a, &body)], flag("run"), flag("loader"), flag("block"))?;
            Ok(Reply::Json(
                json!({ "message": format!("patched {} bytes at {a:#x}, verified.{msg}", body.len()) }),
            ))
        }
        "/api/sync" => {
            let a = num("addr")?;
            let gap = q
                .get("gap")
                .map(|g| parse_num(g).unwrap_or(64))
                .unwrap_or(64) as usize;
            s.core(0)?.halt(T).ok();
            let dev = read_mem(s, a, body.len() as u64)?;
            let regs = diff_regions(&dev, &body, gap);
            let total: usize = regs.iter().map(|(x, y)| y - x).sum();
            let list: Vec<Value> = regs
                .iter()
                .map(|(x, y)| json!({ "start": a + *x as u64, "end": a + *y as u64 }))
                .collect();
            if regs.is_empty() {
                return Ok(Reply::Json(
                    json!({ "regions": list, "message": "device already matches this file; nothing to write" }),
                ));
            }
            if flag("dry_run") {
                return Ok(Reply::Json(
                    json!({ "regions": list, "message": format!("{} region(s), {total} of {} bytes differ (dry run, nothing written)", regs.len(), body.len()) }),
                ));
            }
            let mut extra = String::new();
            if !flag("no_backup") {
                extra = format!(" Backup: {}.", save_backup(a, &dev)?);
            }
            let parts: Vec<(u64, &[u8])> = regs
                .iter()
                .map(|(x, y)| (a + *x as u64, &body[*x..*y]))
                .collect();
            write_regions(s, &parts, flag("run"), flag("loader"), flag("block"))?;
            Ok(Reply::Json(
                json!({ "regions": list, "message": format!("wrote {} region(s), {total} bytes, verified.{extra}", regs.len()) }),
            ))
        }
        _ => bail!("unknown endpoint {path}"),
    }
}
