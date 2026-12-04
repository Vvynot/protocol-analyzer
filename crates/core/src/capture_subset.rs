//! Project packet records from an original PCAP or a supported PCAPNG stream.
//! Keep index-defining tables and record bytes in their original order.

use crate::{parse_metadata, pktap};
use pcap_file::{
    pcap::PcapHeader,
    pcapng::blocks::{
        ENHANCED_PACKET_BLOCK, INTERFACE_DESCRIPTION_BLOCK, INTERFACE_STATISTIC_BLOCK,
        NAME_RESOLUTION_BLOCK, PACKET_BLOCK, SECTION_HEADER_BLOCK, SIMPLE_PACKET_BLOCK,
        SYSTEMD_JOURNAL_EXPORT_BLOCK,
    },
    Endianness, TsResolution,
};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, BufReader, BufWriter, ErrorKind, Read, Write},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

pub(super) const SUBSET_COMMENT: &str =
    "protocol-analyzer-subset-v1: session counters describe the original recording";
const PCAPNG_MAGIC: [u8; 4] = SECTION_HEADER_BLOCK.to_be_bytes();
const MAX_BLOCK_SIZE: usize = 16 * 1024 * 1024;
const MAX_SECTION_HEADER_SIZE: usize = 64 * 1024;
const MAX_INTERFACES: usize = 65_536;

/// An immutable original capture and a selection frozen in source arrival order.
pub struct CaptureSubset {
    original: Arc<Vec<u8>>,
    indices: Vec<usize>,
}

impl CaptureSubset {
    pub(super) fn new(original: Arc<Vec<u8>>, indices: Vec<usize>) -> Result<Self, String> {
        validate_indices(&indices)?;
        Ok(Self { original, indices })
    }

    /// Write to a new filename, publishing it only once the complete input was
    /// validated and the output was written and synced.
    pub fn write_new(&self, destination: impl AsRef<Path>) -> Result<(), String> {
        export_recording_selection(self.original.as_slice(), &self.indices, destination)
    }
}

fn validate_indices(indices: &[usize]) -> Result<(), String> {
    if indices.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("selection indices must be unique and in original arrival order".into());
    }
    Ok(())
}

/// Export zero-based packet ordinals from an immutable original recording, read
/// from its beginning. The caller must ensure the ordinals refer to this exact
/// stream, including any records the caller did not ingest. The input is scanned
/// to EOF and the destination is published atomically without overwriting.
/// For PCAPNG, the original section headers, interface descriptions, and
/// recognized Apple process tables retain their numbering, even in sections
/// with no selected packets. The writer rejects metadata whose scope or
/// dependencies it cannot preserve. An empty selection writes no packets.
pub fn export_recording_selection(
    recording: impl Read,
    indices: &[usize],
    destination: impl AsRef<Path>,
) -> Result<(), String> {
    validate_indices(indices)?;
    let destination = destination.as_ref();
    match destination.symlink_metadata() {
        Ok(_) => {
            return Err("Cannot create destination (choose a new filename): file exists".into())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(format!("Cannot inspect destination: {e}")),
    }
    write_new(destination, |output| {
        project(BufReader::new(recording), indices, output)
    })
}

/// Stream a PCAPNG selection without retaining a packet-ID vector. The input
/// is scanned once, and `select` receives each packet's validated metadata and
/// raw bytes in source-arrival order. The expected count binds source ordinals
/// to the caller's index domain before the destination is published.
pub fn export_pcapng_selection_by(
    recording: impl Read,
    expected_records: usize,
    destination: impl AsRef<Path>,
    select: impl for<'a> FnMut(usize, PcapngRecordView<'a>) -> Result<bool, String>,
) -> Result<usize, String> {
    let destination = destination.as_ref();
    match destination.symlink_metadata() {
        Ok(_) => {
            return Err("Cannot create destination (choose a new filename): file exists".into())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(format!("Cannot inspect destination: {e}")),
    }
    let mut selected = 0;
    write_new(destination, |output| {
        let mut selector = StreamSelection {
            select,
            expected_records,
            visited: 0,
            selected: 0,
        };
        let mut choose = |view: Option<PcapngRecordView<'_>>| {
            selector.next_record(view.ok_or("PCAPNG packet record is missing")?)
        };
        project_pcapng_selected(BufReader::new(recording), &mut choose, output)?;
        drop(choose);
        selector.finish()?;
        selected = selector.selected;
        Ok(())
    })?;
    Ok(selected)
}

#[derive(Clone, Copy)]
pub struct PcapngRecordView<'a> {
    pub section: u32,
    pub interface_id: u32,
    pub linktype: u32,
    pub ticks: u64,
    pub frequency: u64,
    pub timestamp_offset_seconds: i64,
    pub captured_len: u32,
    pub original_len: u32,
    pub data: &'a [u8],
}

fn write_new(
    destination: &Path,
    write: impl FnOnce(&mut BufWriter<fs::File>) -> Result<(), String>,
) -> Result<(), String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut dir_builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    let dir = loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!(".pa-subset-{}-{id}.tmp", std::process::id()));
        match dir_builder.create(&dir) {
            Ok(()) => break dir,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Cannot create temporary directory: {e}")),
        }
    };
    let tmp = dir.join("capture");
    let result = (|| {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("Cannot create temporary capture: {e}"))?;
        let mut output = BufWriter::new(file);
        write(&mut output)?;
        output
            .flush()
            .and_then(|_| output.get_ref().sync_all())
            .map_err(|e| format!("Cannot sync temporary capture: {e}"))?;
        drop(output);
        fs::hard_link(&tmp, destination)
            .map_err(|e| format!("Cannot create destination (choose a new filename): {e}"))
    })();
    let _ = fs::remove_file(&tmp);
    let _ = fs::remove_dir(&dir);
    result
}

struct Selection<'a> {
    remaining: &'a [usize],
    arrival: usize,
}

impl Selection<'_> {
    fn next_record(&mut self) -> Result<bool, String> {
        let chosen = self.remaining.first() == Some(&self.arrival);
        if chosen {
            self.remaining = &self.remaining[1..];
        }
        self.arrival = self
            .arrival
            .checked_add(1)
            .ok_or("too many packet records")?;
        Ok(chosen)
    }
}

struct StreamSelection<F> {
    select: F,
    expected_records: usize,
    visited: usize,
    selected: usize,
}

impl<F> StreamSelection<F>
where
    F: for<'a> FnMut(usize, PcapngRecordView<'a>) -> Result<bool, String>,
{
    fn next_record(&mut self, view: PcapngRecordView<'_>) -> Result<bool, String> {
        if self.visited >= self.expected_records {
            return Err("PCAPNG contains more records than the indexed snapshot".into());
        }
        let id = self.visited;
        self.visited += 1;
        let chosen = (self.select)(id, view)?;
        if chosen {
            self.selected += 1;
        }
        Ok(chosen)
    }

    fn finish(&self) -> Result<(), String> {
        if self.visited != self.expected_records {
            return Err("PCAPNG record count does not match the indexed snapshot".into());
        }
        Ok(())
    }
}

fn project(mut input: impl Read, indices: &[usize], output: &mut impl Write) -> Result<(), String> {
    let mut magic = [0; 4];
    read_exact(&mut input, &mut magic, "capture signature")?;
    let mut selection = Selection {
        remaining: indices,
        arrival: 0,
    };
    if magic == PCAPNG_MAGIC {
        let mut select = |_view: Option<PcapngRecordView<'_>>| selection.next_record();
        project_pcapng(input, magic, &mut select, output)?;
        return if let Some(id) = selection.remaining.first() {
            Err(format!(
                "selection index {id} is outside the original recording"
            ))
        } else {
            Ok(())
        };
    } else {
        project_pcap(input, magic, &mut selection, output)?;
    }
    if let Some(id) = selection.remaining.first() {
        return Err(format!(
            "selection index {id} is outside the original recording"
        ));
    }
    Ok(())
}

fn project_pcapng_selected(
    mut input: impl Read,
    selection: &mut impl FnMut(Option<PcapngRecordView<'_>>) -> Result<bool, String>,
    output: &mut impl Write,
) -> Result<(), String> {
    let mut magic = [0; 4];
    read_exact(&mut input, &mut magic, "capture signature")?;
    if magic != PCAPNG_MAGIC {
        return Err("indexed range export requires a PCAPNG source".into());
    }
    project_pcapng(input, magic, selection, output)
}

fn project_pcap(
    mut input: impl Read,
    magic: [u8; 4],
    selection: &mut Selection<'_>,
    output: &mut impl Write,
) -> Result<(), String> {
    let mut header = [0; 24];
    header[..4].copy_from_slice(&magic);
    read_exact(&mut input, &mut header[4..], "PCAP header")?;
    let (_, parsed) = PcapHeader::from_slice(&header).map_err(|e| e.to_string())?;
    let resolution = match parsed.ts_resolution {
        TsResolution::MicroSecond => 1_000_000,
        TsResolution::NanoSecond => 1_000_000_000,
    };
    write_bytes(output, &header)?;
    let mut record = [0; 16];
    while read_header(&mut input, &mut record, "PCAP record header")? {
        let endian = parsed.endianness;
        let fractional_ticks = word(&record[4..8], endian);
        let captured = word(&record[8..12], endian);
        let original = word(&record[12..16], endian);
        if fractional_ticks >= resolution || captured > original || captured > parsed.snaplen {
            return Err("invalid PCAP packet timestamp or length".into());
        }
        let selected = selection.next_record()?;
        let mut data = (&mut input).take(u64::from(captured));
        let written = if selected {
            write_bytes(output, &record)?;
            io::copy(&mut data, output)
        } else {
            io::copy(&mut data, &mut io::sink())
        }
        .map_err(|e| format!("Cannot copy PCAP packet: {e}"))?;
        if written != u64::from(captured) {
            return Err("truncated PCAP packet data".into());
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct InterfaceInfo {
    linktype: u32,
    snaplen: u32,
    frequency: u64,
    timestamp_offset_seconds: i64,
}

#[derive(Default)]
struct Section {
    interfaces: Vec<InterfaceInfo>,
    process_count: usize,
    apple: bool,
}

fn project_pcapng(
    mut input: impl Read,
    magic: [u8; 4],
    selection: &mut impl FnMut(Option<PcapngRecordView<'_>>) -> Result<bool, String>,
    output: &mut impl Write,
) -> Result<(), String> {
    let mut endian = Endianness::Big;
    let mut section = Section::default();
    let mut section_number: Option<u32> = None;
    let mut block = Vec::new();
    let mut prefix = magic;
    loop {
        let is_section = prefix == PCAPNG_MAGIC;
        let mut fields = [0; 8];
        let prefix_len = if is_section { 8 } else { 4 };
        read_exact(&mut input, &mut fields[..prefix_len], "PCAPNG block header")?;
        if is_section {
            endian = match fields[4..] {
                [0x1a, 0x2b, 0x3c, 0x4d] => Endianness::Big,
                [0x4d, 0x3c, 0x2b, 0x1a] => Endianness::Little,
                _ => return Err("invalid PCAPNG section byte-order magic".into()),
            };
        }
        let length = word(&fields[..4], endian) as usize;
        let max = if is_section {
            MAX_SECTION_HEADER_SIZE
        } else {
            MAX_BLOCK_SIZE
        };
        if !(12..=max).contains(&length) || length % 4 != 0 {
            return Err("invalid or oversized PCAPNG block length".into());
        }
        block
            .try_reserve_exact(length.saturating_sub(block.len()))
            .map_err(|e| format!("Cannot allocate PCAPNG block buffer: {e}"))?;
        block.resize(length, 0);
        block[..4].copy_from_slice(&prefix);
        block[4..4 + prefix_len].copy_from_slice(&fields[..prefix_len]);
        read_exact(&mut input, &mut block[4 + prefix_len..], "PCAPNG block")?;
        if word(&block[length - 4..], endian) as usize != length {
            return Err("PCAPNG block length mismatch".into());
        }
        let kind = word(&prefix, endian);
        let body = &block[8..length - 4];
        let copy = match kind {
            SECTION_HEADER_BLOCK => {
                section_number = Some(match section_number {
                    Some(number) => number.checked_add(1).ok_or("too many PCAPNG sections")?,
                    None => 0,
                });
                section = Section::default();
                if inspect_section(body, endian, &mut section)? {
                    write_session_subset_header(output, &block, endian)?;
                    false
                } else {
                    true
                }
            }
            INTERFACE_DESCRIPTION_BLOCK => {
                add_interface(body, endian, &mut section)?;
                true
            }
            pktap::APPLE_PIB_BLOCK => {
                inspect_process(body, endian)?;
                section.process_count = section
                    .process_count
                    .checked_add(1)
                    .ok_or("too many PCAPNG process descriptions")?;
                section.apple = true;
                true
            }
            ENHANCED_PACKET_BLOCK => {
                let view = epb_view(
                    body,
                    endian,
                    section_number.ok_or("PCAPNG packet before section header")?,
                    &section,
                )?;
                let chosen = selection(Some(view))?;
                inspect_epb(body, endian, &section, chosen, view.captured_len)?;
                chosen
            }
            SIMPLE_PACKET_BLOCK => {
                inspect_spb(body, endian, &section)?;
                selection(None)?
            }
            PACKET_BLOCK => return Err("obsolete PCAPNG packet blocks are unsupported".into()),
            NAME_RESOLUTION_BLOCK => {
                return Err("PCAPNG subset would include the original name-resolution table".into())
            }
            INTERFACE_STATISTIC_BLOCK => {
                return Err("PCAPNG interface statistics describe the original recording".into())
            }
            SYSTEMD_JOURNAL_EXPORT_BLOCK => {
                return Err(
                    "PCAPNG subset cannot preserve the scope of systemd journal records".into(),
                )
            }
            0x0000_000a => {
                return Err("PCAPNG subset cannot preserve the scope of decryption secrets".into())
            }
            _ => return Err(format!("unsupported PCAPNG block 0x{kind:08x}")),
        };
        if copy {
            write_bytes(output, &block)?;
        }
        if !read_header(&mut input, &mut prefix, "PCAPNG block type")? {
            break;
        }
    }
    Ok(())
}

fn inspect_section(body: &[u8], endian: Endianness, section: &mut Section) -> Result<bool, String> {
    if body.len() < 16 {
        return Err("truncated PCAPNG section header".into());
    }
    if half(&body[4..6], endian) != 1 || half(&body[6..8], endian) != 0 {
        return Err("unsupported PCAPNG section version".into());
    }
    if body[8..16] != [0xff; 8] {
        return Err("PCAPNG subset requires an unspecified section length".into());
    }
    let mut session_metadata = false;
    let mut subset_marker = false;
    options(&body[16..], endian, |code, value| {
        if !(1..=4).contains(&code) {
            return Err("the section option may depend on omitted records");
        }
        let text = std::str::from_utf8(value).map_err(|_| "invalid section text")?;
        if code == 1 {
            session_metadata |= parse_metadata(text).is_some();
            subset_marker |= text == SUBSET_COMMENT;
        }
        if code == 3 {
            section.apple |= text.starts_with("Darwin") || text.starts_with("macOS");
        }
        Ok(())
    })?;
    Ok(session_metadata && !subset_marker)
}

fn write_session_subset_header(
    output: &mut impl Write,
    block: &[u8],
    endian: Endianness,
) -> Result<(), String> {
    // Keep the original comment bytes and add an explicit scope marker in the
    // same Section Header. Original session totals are not subset totals.
    let without_end = block.len() - 8; // replace end-of-options and length trailer
    let padding = (4 - SUBSET_COMMENT.len() % 4) % 4;
    let total_length = block.len() + 4 + SUBSET_COMMENT.len() + padding;
    if total_length > MAX_SECTION_HEADER_SIZE {
        return Err("PCAPNG section header cannot fit the subset scope comment".into());
    }
    let total_length = encoded_word(total_length as u32, endian);
    let header = match endian {
        Endianness::Little => [
            1u16.to_le_bytes(),
            (SUBSET_COMMENT.len() as u16).to_le_bytes(),
        ],
        Endianness::Big => [
            1u16.to_be_bytes(),
            (SUBSET_COMMENT.len() as u16).to_be_bytes(),
        ],
    };
    write_bytes(output, &block[..4])?;
    write_bytes(output, &total_length)?;
    write_bytes(output, &block[8..without_end])?;
    write_bytes(output, &header[0])?;
    write_bytes(output, &header[1])?;
    write_bytes(output, SUBSET_COMMENT.as_bytes())?;
    write_bytes(output, &[0; 7][..padding + 4])?;
    write_bytes(output, &total_length)
}

fn add_interface(body: &[u8], endian: Endianness, section: &mut Section) -> Result<(), String> {
    if body.len() < 8 || body[2..4] != [0, 0] {
        return Err("invalid PCAPNG interface description".into());
    }
    section.apple |= u32::from(half(&body[..2], endian)) == pktap::DLT_PKTAP;
    let mut frequency = 1_000_000u64;
    let mut timestamp_offset_seconds = 0i64;
    options(&body[8..], endian, |code, value| match code {
        1..=3 | 12 | 15 | 18 => text_option(value),
        4 | 7 | 8 | 16 | 17 => fixed_option(value, 8),
        14 => {
            fixed_option(value, 8)?;
            timestamp_offset_seconds = qword(value, endian) as i64;
            Ok(())
        }
        5 => fixed_option(value, 17),
        6 => fixed_option(value, 6),
        9 if value.len() == 1 => {
            frequency = crate::rate(value[0]).ok_or("unsupported timestamp resolution")?;
            Ok(())
        }
        9 => Err("unsupported timestamp resolution"),
        11 if !value.is_empty() => Ok(()),
        13 => fixed_option(value, 1),
        _ => Err("the interface option may depend on omitted records"),
    })?;
    if section.interfaces.len() >= MAX_INTERFACES {
        return Err("too many PCAPNG interfaces in one section".into());
    }
    section.interfaces.push(InterfaceInfo {
        linktype: u32::from(half(&body[..2], endian)),
        snaplen: word(&body[4..8], endian),
        frequency,
        timestamp_offset_seconds,
    });
    Ok(())
}

fn inspect_process(body: &[u8], endian: Endianness) -> Result<(), String> {
    let opts = body.get(4..).ok_or("truncated Apple process block")?;
    options(opts, endian, |code, value| match code {
        1..=3 => text_option(value),
        4 => fixed_option(value, 16),
        _ => Err("the Apple process option may depend on omitted records"),
    })
}

fn epb_view<'a>(
    body: &'a [u8],
    endian: Endianness,
    section_number: u32,
    section: &Section,
) -> Result<PcapngRecordView<'a>, String> {
    let prefix = body
        .get(..20)
        .ok_or("truncated PCAPNG enhanced packet header")?;
    let interface_id = word(&prefix[..4], endian) as usize;
    let interface = *section
        .interfaces
        .get(interface_id)
        .ok_or("PCAPNG packet references an unknown interface")?;
    let captured = word(&prefix[12..16], endian);
    let original = word(&prefix[16..20], endian);
    if captured > original || (interface.snaplen != 0 && captured > interface.snaplen) {
        return Err("invalid PCAPNG enhanced packet length".into());
    }
    let data = body.get(20..).unwrap();
    let packet_data = data
        .get(..captured as usize)
        .ok_or("truncated PCAPNG enhanced packet data")?;
    let ticks =
        (u64::from(word(&prefix[4..8], endian)) << 32) | u64::from(word(&prefix[8..12], endian));
    Ok(PcapngRecordView {
        section: section_number,
        interface_id: interface_id as u32,
        linktype: interface.linktype,
        ticks,
        frequency: interface.frequency,
        timestamp_offset_seconds: interface.timestamp_offset_seconds,
        captured_len: captured,
        original_len: original,
        data: packet_data,
    })
}

fn inspect_epb(
    body: &[u8],
    endian: Endianness,
    section: &Section,
    chosen: bool,
    captured: u32,
) -> Result<(), String> {
    let data = body.get(20..).ok_or("truncated PCAPNG packet body")?;
    let opts = data
        .get(padded(captured).ok_or("PCAPNG packet length overflow")?..)
        .ok_or("truncated PCAPNG enhanced packet data")?;
    options(opts, endian, |code, value| match code {
        1 => text_option(value),
        2 | 6 => fixed_option(value, 4),
        3 | 7 if !value.is_empty() => Ok(()),
        4 if chosen => Err("the packet drop count refers to a preceding original packet"),
        4 | 5 | 8 => fixed_option(value, 8),
        pktap::APPLE_EPB_PIB_INDEX | pktap::APPLE_EPB_EFFECTIVE_PIB_INDEX if section.apple => {
            fixed_option(value, 4)?;
            if (word(value, endian) as usize) < section.process_count {
                Ok(())
            } else {
                Err("unknown Apple process reference")
            }
        }
        0x8002 | 0x8004 | 0x8005 | 0x8007 | 0x800a if section.apple => fixed_option(value, 4),
        0x8006 | 0x8008 if section.apple => fixed_option(value, 2),
        0x8009 if section.apple => text_option(value),
        _ => Err("the packet option may depend on omitted records"),
    })
}

fn inspect_spb(body: &[u8], endian: Endianness, section: &Section) -> Result<(), String> {
    let interface = section
        .interfaces
        .first()
        .ok_or("PCAPNG simple packet references a missing interface")?;
    let data = body
        .get(4..)
        .ok_or("truncated PCAPNG simple packet header")?;
    let original = word(&body[..4], endian);
    let captured = if interface.snaplen == 0 {
        original
    } else {
        original.min(interface.snaplen)
    };
    if Some(data.len()) != padded(captured) {
        return Err("invalid PCAPNG simple packet length".into());
    }
    Ok(())
}

fn options(
    mut bytes: &[u8],
    endian: Endianness,
    mut inspect: impl FnMut(u16, &[u8]) -> Result<(), &'static str>,
) -> Result<(), String> {
    while !bytes.is_empty() {
        let header = bytes.get(..4).ok_or("truncated PCAPNG option header")?;
        let code = half(&header[..2], endian);
        let length = half(&header[2..], endian);
        bytes = &bytes[4..];
        if code == 0 {
            if length != 0 || !bytes.is_empty() {
                return Err("invalid PCAPNG end-of-options marker".into());
            }
            return Ok(());
        }
        let data = bytes
            .get(..padded(u32::from(length)).unwrap())
            .ok_or("truncated PCAPNG option value")?;
        inspect(code, &data[..usize::from(length)])
            .map_err(|why| format!("PCAPNG option 0x{code:04x}: {why}"))?;
        bytes = &bytes[data.len()..];
        if bytes.is_empty() {
            return Err("missing PCAPNG end-of-options marker".into());
        }
    }
    Ok(())
}

fn text_option(value: &[u8]) -> Result<(), &'static str> {
    std::str::from_utf8(value)
        .map(|_| ())
        .map_err(|_| "invalid UTF-8")
}

fn fixed_option(value: &[u8], length: usize) -> Result<(), &'static str> {
    if value.len() == length {
        Ok(())
    } else {
        Err("invalid option length")
    }
}

fn padded(length: u32) -> Option<usize> {
    (length as usize).checked_add(3).map(|n| n & !3)
}

fn half(bytes: &[u8], endian: Endianness) -> u16 {
    let bytes = bytes.try_into().unwrap();
    match endian {
        Endianness::Big => u16::from_be_bytes(bytes),
        Endianness::Little => u16::from_le_bytes(bytes),
    }
}

fn word(bytes: &[u8], endian: Endianness) -> u32 {
    let bytes = bytes.try_into().unwrap();
    match endian {
        Endianness::Big => u32::from_be_bytes(bytes),
        Endianness::Little => u32::from_le_bytes(bytes),
    }
}

fn qword(bytes: &[u8], endian: Endianness) -> u64 {
    let bytes = bytes.try_into().unwrap();
    match endian {
        Endianness::Big => u64::from_be_bytes(bytes),
        Endianness::Little => u64::from_le_bytes(bytes),
    }
}

fn encoded_word(value: u32, endian: Endianness) -> [u8; 4] {
    match endian {
        Endianness::Big => value.to_be_bytes(),
        Endianness::Little => value.to_le_bytes(),
    }
}

fn read_exact(input: &mut impl Read, bytes: &mut [u8], what: &str) -> Result<(), String> {
    input
        .read_exact(bytes)
        .map_err(|e| format!("Cannot read {what}: {e}"))
}

fn read_header(input: &mut impl Read, bytes: &mut [u8], what: &str) -> Result<bool, String> {
    loop {
        match input.read(&mut bytes[..1]) {
            Ok(0) => return Ok(false),
            Ok(_) => {
                read_exact(input, &mut bytes[1..], what)?;
                return Ok(true);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("Cannot read {what}: {e}")),
        }
    }
}

fn write_bytes(output: &mut impl Write, bytes: &[u8]) -> Result<(), String> {
    output
        .write_all(bytes)
        .map_err(|e| format!("Cannot write capture subset: {e}"))
}

#[cfg(test)]
mod tests;
