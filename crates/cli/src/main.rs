mod analysis;
mod original_stream;

use protocol_analyzer_core::Capture;
use std::{
    env,
    io::{self, Write},
    process,
};
const USAGE:&str="Usage: protocol-analyzer-cli interfaces | analyze <capture> | inspect <capture> | attribution <capture> | query <capture> <start-ns> <end-ns> [section] | export-original <capture> <destination> | export-range <capture> <start-ns> <end-ns> <destination> [--section <section>] | capture <interface> <seconds> <output.pcap>";
fn run(out: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    if args.len() == 2 && args[1] == "interfaces" {
        #[cfg(target_os = "linux")]
        {
            for i in protocol_analyzer_core::linux::list_interfaces()? {
                writeln!(
                    out,
                    "{}\ttype={}\tstate={}\t{}",
                    i.name,
                    i.hardware_type.map_or("unknown".into(), |v| v.to_string()),
                    i.state.unwrap_or("unknown".into()),
                    if i.supported {
                        "supported"
                    } else {
                        "unsupported"
                    }
                )?;
            }
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err("interface listing is only implemented for Linux".into());
        }
    }
    if args.len() < 3 {
        return Err(USAGE.into());
    }
    if args[1] == "capture" {
        if args.len() != 5 {
            return Err(USAGE.into());
        }
        #[cfg(target_os = "linux")]
        {
            let seconds = args[3].parse::<u64>().map_err(|e| e.to_string())?;
            let (path, mut sidecar) = reserve_metadata(std::path::Path::new(&args[4]))?;
            let result =
                protocol_analyzer_core::linux::capture_to_pcap(&args[2], seconds, &args[4])
                    .map_err(|e| {
                        format!(
                            "{e}; {} is an incomplete reservation, not capture provenance",
                            path.display()
                        )
                    })?;
            let metadata=format!("backend=linux-af-packet\ninterface={:?}\nlinktype=1\nsnaplen=65535\ntimestamp=kernel-so-timestampns-realtime\npackets={}\ntruncated={}\nkernel_dropped={:?}\nfiltered=unknown\ndirection=not-recorded\nstop=duration-complete\nstate=complete\n",args[2],result.packets,result.truncated,result.dropped);
            sidecar
                .write_all(metadata.as_bytes())
                .and_then(|_| sidecar.flush())
                .map_err(|e| {
                    format!(
                        "capture saved to {}; metadata {} is incomplete: {e}",
                        args[4],
                        path.display()
                    )
                })?;
            writeln!(
                out,
                "captured={} kernel_dropped={:?} truncated={} metadata={}",
                result.packets,
                result.dropped,
                result.truncated,
                path.display()
            )?;
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err("live capture backend is only implemented for Linux".into());
        }
    }
    if args[1] == "analyze" && args.len() == 3 {
        return analysis::analyze(out, &args[2]);
    }
    if args[1] == "export-original" && args.len() == 4 {
        original_stream::export(&args[2], &args[3])?;
        writeln!(out, "exported original capture")?;
        return Ok(());
    }
    let cap = Capture::open(&args[2])?;
    match args[1].as_str() {
        "attribution" if args.len() == 3 => print_attribution(out, &cap)?,
        "inspect" if args.len() == 3 => {
            writeln!(
                out,
                "format={} packets={} truncated={} dropped={:?} filtered={:?}",
                cap.format,
                cap.packets.len(),
                cap.quality.truncated,
                cap.quality.dropped,
                cap.quality.filtered
            )?;
            for p in &cap.packets {
                print_packet(out, p)?;
            }
        }
        "query" if args.len() == 5 || args.len() == 6 => {
            let a = number(&args[3])?;
            let b = number(&args[4])?;
            if a > b {
                return Err("start must be <= end".into());
            }
            let ids = if args.len() == 6 {
                cap.query_time_in_section(args[5].parse().map_err(|_| "invalid section")?, a, b)
            } else {
                cap.query_time(a, b)
            };
            for i in ids {
                print_packet(out, &cap.packets[i])?;
            }
        }
        "export-range" if args.len() == 6 || args.len() == 8 => {
            let a = number(&args[3])?;
            let b = number(&args[4])?;
            if a > b {
                return Err("start must be <= end".into());
            }
            let section = if args.len() == 8 {
                if args[6] != "--section" {
                    return Err(USAGE.into());
                }
                Some(args[7].parse().map_err(|_| "invalid section")?)
            } else {
                None
            };
            export_range(out, &cap, a, b, section, &args[5])?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
fn export_range(
    out: &mut impl Write,
    cap: &Capture,
    start_ns: i128,
    end_ns: i128,
    section: Option<u32>,
    destination: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let sections: std::collections::BTreeSet<_> = cap.packets.iter().map(|p| p.section).collect();
    if section.is_none() && sections.len() > 1 {
        return Err(
            "capture has multiple sections; specify --section to query one clock domain".into(),
        );
    }
    if let Some(section) = section {
        if !sections.contains(&section) {
            return Err(format!("section {section} is not present in this capture").into());
        }
    }
    let ids = match section {
        Some(section) => cap.query_time_in_section(section, start_ns, end_ns),
        None => cap.query_time(start_ns, end_ns),
    };
    cap.export_selection(&ids, destination)?;
    writeln!(out, "exported={} format={}", ids.len(), cap.format)?;
    Ok(())
}
fn print_attribution(out: &mut impl Write, cap: &Capture) -> io::Result<()> {
    let mut direct = 0usize;
    let mut effective = 0usize;
    let mut unknown = 0usize;
    for (i, p) in cap.packets.iter().enumerate() {
        let attr = cap.attribution(i);
        let direction = match cap.packet_direction(i) {
            Some(protocol_analyzer_core::PacketDirection::Inbound) => "inbound",
            Some(protocol_analyzer_core::PacketDirection::Outbound) => "outbound",
            None => "unknown",
        };
        let (proc, eff) = attr.as_ref().map_or((None, None), |a| {
            (a.process.as_ref(), a.effective_process.as_ref())
        });
        direct += usize::from(proc.is_some());
        effective += usize::from(eff.is_some());
        if proc.is_none() && eff.is_none() {
            unknown += 1;
        }
        writeln!(out,
            "{{\"type\":\"frame\",\"frame_id\":{},\"time_ns\":{},\"section\":{},\"interface_id\":{},\"linktype\":{},\"interface_direction\":\"{}\",\"attribution_availability\":\"{}\",\"direct\":{},\"effective\":{}}}",
            p.arrival,
            p.timestamp_ns.map_or("null".to_owned(), |n| n.to_string()),
            p.section, p.interface_id, p.linktype, direction,
            if attr.is_some() { "recorded" } else { "unknown" },
            identity_json(proc), identity_json(eff))?;
    }
    writeln!(out, "{{\"type\":\"summary\",\"frames\":{},\"direct_available\":{},\"effective_available\":{},\"unknown\":{}}}", cap.packets.len(), direct, effective, unknown)
}
fn identity_json(id: Option<&protocol_analyzer_core::pktap::ProcessIdentity>) -> String {
    let Some(id) = id else { return "null".into() };
    let pid = id.pid.map_or("null".to_owned(), |p| p.to_string());
    let name = id
        .name
        .as_ref()
        .map_or("null".to_owned(), |s| format!("\"{}\"", json_escape(s)));
    format!("{{\"pid\":{pid},\"name\":{name}}}")
}
fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
#[cfg(any(target_os = "linux", test))]
fn reserve_metadata(
    output: &std::path::Path,
) -> Result<(std::path::PathBuf, std::fs::File), String> {
    let mut name = output.as_os_str().to_os_string();
    name.push(".meta.txt");
    let path = std::path::PathBuf::from(name);
    let mut sidecar = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| {
            format!(
                "cannot reserve metadata {}: {e}; no capture started",
                path.display()
            )
        })?;
    sidecar
        .write_all(b"protocol-analyzer-capture-metadata-v1\nstate=incomplete\n")
        .and_then(|_| sidecar.flush())
        .map_err(|e| {
            format!(
                "metadata reservation {} failed: {e}; no capture started",
                path.display()
            )
        })?;
    Ok((path, sidecar))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_reservation_preserves_existing_files() {
        let root = std::env::temp_dir().join(format!("pa-cli-sidecar-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let out = root.join("old.pcap");
        let meta = root.join("old.pcap.meta.txt");
        std::fs::write(&meta, b"old metadata").unwrap();
        assert!(reserve_metadata(&out).is_err());
        assert!(!out.exists());
        assert_eq!(std::fs::read(&meta).unwrap(), b"old metadata");
        std::fs::remove_file(&meta).unwrap();
        std::fs::write(&out, b"old capture").unwrap();
        let (path, file) = reserve_metadata(&out).unwrap();
        drop(file);
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out)
            .is_err());
        assert_eq!(std::fs::read(&out).unwrap(), b"old capture");
        assert!(std::fs::read_to_string(path)
            .unwrap()
            .contains("state=incomplete"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn range_export_requires_section_for_mixed_clock_capture_and_preserves_half_open_range() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/timeline_edge_cases.pcapng");
        let cap = Capture::open(root).unwrap();
        let dir = std::env::temp_dir().join(format!("pa-cli-range-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();

        let mut output = Vec::new();
        assert!(export_range(
            &mut output,
            &cap,
            1_500_000_000,
            2_000_000_000,
            None,
            dir.join("ambiguous.pcapng").to_str().unwrap()
        )
        .is_err());
        assert!(!dir.join("ambiguous.pcapng").exists());

        export_range(
            &mut output,
            &cap,
            1_500_000_000,
            2_000_000_000,
            Some(0),
            dir.join("selected.pcapng").to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "exported=1 format=pcapng\n"
        );
        let exported = Capture::open(dir.join("selected.pcapng")).unwrap();
        assert_eq!(exported.packets.len(), 1);
        assert_eq!(exported.packets[0].timestamp_ns, Some(1_500_000_000));
        assert_eq!(exported.packets[0].section, 0);

        let existing = dir.join("existing.pcapng");
        std::fs::write(&existing, b"keep").unwrap();
        assert!(export_range(
            &mut Vec::new(),
            &cap,
            1_500_000_000,
            2_000_000_000,
            Some(0),
            existing.to_str().unwrap()
        )
        .is_err());
        assert_eq!(std::fs::read(existing).unwrap(), b"keep");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
fn number(s: &str) -> Result<i128, String> {
    s.parse()
        .map_err(|_| "invalid timestamp in nanoseconds".into())
}
fn print_packet(out: &mut impl Write, p: &protocol_analyzer_core::Packet) -> io::Result<()> {
    writeln!(
        out,
        "{}\t{}\tsection={} interface={} linktype={}\t{}/{}\t{}\t{}",
        p.arrival,
        p.timestamp_ns.map_or("unknown".into(), |n| n.to_string()),
        p.section,
        p.interface_id,
        p.linktype,
        p.data.len(),
        p.original_len,
        p.protocol,
        p.summary
    )
}
fn main() {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if let Err(e) = run(&mut out) {
        if e.downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
        {
            return;
        }
        eprintln!("{e}");
        process::exit(1);
    }
}
