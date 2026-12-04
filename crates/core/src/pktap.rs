//! Offline Apple PKTAP record decoding for process attribution.
//!
//! The outer capture record remains untouched. This module only derives fields
//! from a captured DLT_PKTAP header; malformed, truncated, or unknown headers
//! produce no attribution.

pub const DLT_PKTAP: u32 = 258;
pub const APPLE_PIB_BLOCK: u32 = 0x8000_0001;
pub const APPLE_EPB_PIB_INDEX: u16 = 0x8001;
pub const APPLE_EPB_EFFECTIVE_PIB_INDEX: u16 = 0x8003;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessAttribution {
    pub process: Option<ProcessIdentity>,
    pub effective_process: Option<ProcessIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: Option<i32>,
    pub name: Option<String>,
}

fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn name(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

// Darwin uses 0 and -1 when no process is known. A name independently
// recorded in the header/block remains useful evidence without a PID.
fn identity(pid: i32, process_name: Option<String>) -> Option<ProcessIdentity> {
    let pid = (pid > 0).then_some(pid);
    let name = process_name.filter(|s| !s.is_empty());
    (pid.is_some() || name.is_some()).then_some(ProcessIdentity { pid, name })
}

fn read_u16(bytes: &[u8], at: usize, little_endian: bool) -> Option<u16> {
    let word: [u8; 2] = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(if little_endian {
        u16::from_le_bytes(word)
    } else {
        u16::from_be_bytes(word)
    })
}

fn read_u32(bytes: &[u8], at: usize, little_endian: bool) -> Option<u32> {
    let word: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if little_endian {
        u32::from_le_bytes(word)
    } else {
        u32::from_be_bytes(word)
    })
}

/// Parse Apple's experimental PCAPNG Process Information Block body. The body
/// starts with the process ID and continues with ordinary PCAPNG options.
pub(super) fn parse_pib(bytes: &[u8], little_endian: bool) -> Option<ProcessIdentity> {
    let pid = read_u32(bytes, 0, little_endian)? as i32;
    let mut pos = 4usize;
    let mut process_name = None;
    while pos < bytes.len() {
        let code = read_u16(bytes, pos, little_endian)?;
        let len = read_u16(bytes, pos + 2, little_endian)? as usize;
        pos = pos.checked_add(4)?;
        if code == 0 && len == 0 {
            break;
        }
        let end = pos.checked_add(len)?;
        let value = bytes.get(pos..end)?;
        if code == 2 {
            process_name = std::str::from_utf8(value).ok().map(str::to_owned);
        }
        pos = end.checked_add((4 - (len % 4)) % 4)?;
        if pos > bytes.len() {
            return None;
        }
    }
    identity(pid, process_name)
}

/// Resolve Apple's EPB process block indices against prior PIBs in this section.
pub(super) fn resolve_epb(
    options: &[pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketOption<'_>],
    processes: &[Option<ProcessIdentity>],
    little_endian: bool,
) -> Option<ProcessAttribution> {
    use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketOption;
    let mut process_ref = None;
    let mut effective_ref = None;
    let mut process_conflict = false;
    let mut effective_conflict = false;
    for option in options {
        let EnhancedPacketOption::Unknown(option) = option else {
            continue;
        };
        if option.code != APPLE_EPB_PIB_INDEX && option.code != APPLE_EPB_EFFECTIVE_PIB_INDEX {
            continue;
        }
        if option.value.len() != 4 {
            continue;
        }
        let Some(index) = read_u32(&option.value, 0, little_endian).map(|n| n as usize) else {
            continue;
        };
        let Some(Some(_)) = processes.get(index) else {
            continue;
        };
        let (selected, conflict) = if option.code == APPLE_EPB_PIB_INDEX {
            (&mut process_ref, &mut process_conflict)
        } else {
            (&mut effective_ref, &mut effective_conflict)
        };
        match *selected {
            Some(previous) if previous != index => *conflict = true,
            None => *selected = Some(index),
            _ => {}
        };
    }
    let process = (!process_conflict)
        .then(|| process_ref.and_then(|i| processes[i].clone()))
        .flatten();
    let effective_process = (!effective_conflict)
        .then(|| effective_ref.and_then(|i| processes[i].clone()))
        .flatten();
    // Preserve an explicit empty attribution on conflict so callers cannot
    // mistake it for absent EPB evidence and fall back to a PKTAP header.
    if process.is_none() && effective_process.is_none() && !process_conflict && !effective_conflict
    {
        None
    } else {
        Some(ProcessAttribution {
            process,
            effective_process,
        })
    }
}

/// Link type and byte offset of the inner frame in a validated PKTAP v1/v2 record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InnerFrameView {
    pub linktype: u32,
    pub payload_offset: usize,
}

/// Locate the captured packet after a complete recognized PKTAP header.
/// Returns `None` for truncated, malformed, or non-packet records.
pub fn inner_frame_view(bytes: &[u8]) -> Option<InnerFrameView> {
    if bytes.len() < 4 {
        return None;
    }
    // V2 starts with a byte-sized length and three byte-sized string offsets.
    // Its discriminator is at the common flags offset in the fixed header.
    if bytes.len() >= 40 && le_u32(bytes, 36)? & 0x0008_0000 != 0 {
        let declared = *bytes.first()? as usize;
        if declared < 40 || declared > bytes.len() {
            return None;
        }
        for (at, minimum) in [(4usize, 40usize), (5usize, 40usize)] {
            let offset = *bytes.get(at)? as usize;
            if offset != 0 && (offset < minimum || offset >= declared) {
                return None;
            }
        }
        let linktype = read_u16(bytes, 6, true)? as u32;
        return Some(InnerFrameView {
            linktype,
            payload_offset: declared,
        });
    }
    let declared = le_u32(bytes, 0)? as usize;
    const V1_FIXED_LEN: usize = 108;
    if declared < V1_FIXED_LEN || declared > bytes.len() || le_u32(bytes, 4)? != 1 {
        return None;
    }
    let linktype = le_u32(bytes, 8)?;
    Some(InnerFrameView {
        linktype,
        payload_offset: declared,
    })
}

/// Parse process fields from one complete captured PKTAP record.
/// Missing fields remain absent; malformed/truncated headers return `None`.
pub(super) fn parse_record(bytes: &[u8]) -> Option<ProcessAttribution> {
    let view = inner_frame_view(bytes)?;
    if view.linktype > u16::MAX as u32 {
        return None;
    }
    if bytes.len() >= 40 && le_u32(bytes, 36)? & 0x0008_0000 != 0 {
        let recorded_name = |at: usize| {
            let offset = bytes[at] as usize;
            (offset != 0)
                .then(|| name(&bytes[offset..view.payload_offset]))
                .flatten()
        };
        let result = ProcessAttribution {
            process: identity(le_u32(bytes, 28)? as i32, recorded_name(4)),
            effective_process: identity(le_u32(bytes, 32)? as i32, recorded_name(5)),
        };
        return (result.process.is_some() || result.effective_process.is_some()).then_some(result);
    }
    let result = ProcessAttribution {
        process: identity(le_u32(bytes, 52)? as i32, name(&bytes[56..76])),
        effective_process: identity(le_u32(bytes, 84)? as i32, name(&bytes[88..108])),
    };
    (result.process.is_some() || result.effective_process.is_some()).then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicting_epb_refs_only_invalidate_the_affected_role() {
        use pcap_file::pcapng::{blocks::Block, PcapNgReader};
        use std::io::Cursor;

        for little in [true, false] {
            let u16b = |x: u16| {
                if little {
                    x.to_le_bytes()
                } else {
                    x.to_be_bytes()
                }
            };
            let u32b = |x: u32| {
                if little {
                    x.to_le_bytes()
                } else {
                    x.to_be_bytes()
                }
            };
            let encode = |entries: &[(u16, Vec<u8>)]| {
                let mut out = Vec::new();
                out.extend(u32b(0x0a0d0d0a));
                out.extend(u32b(28));
                out.extend(u32b(0x1a2b3c4d));
                out.extend(u16b(1));
                out.extend(u16b(0));
                out.extend([0xff; 8]);
                out.extend(u32b(28));
                let mut body = vec![0; 20];
                for (code, value) in entries {
                    body.extend(u16b(*code));
                    body.extend(u16b(value.len() as u16));
                    body.extend(value);
                    while body.len() % 4 != 0 {
                        body.push(0);
                    }
                }
                body.extend([0; 4]);
                let size = (body.len() + 12) as u32;
                out.extend(u32b(6));
                out.extend(u32b(size));
                out.extend(body);
                out.extend(u32b(size));
                out
            };
            let processes = vec![
                Some(ProcessIdentity {
                    pid: Some(1),
                    name: None,
                }),
                Some(ProcessIdentity {
                    pid: Some(2),
                    name: None,
                }),
                None,
            ];
            let entry = |code, index| (code, u32b(index).to_vec());
            let cases = [
                (
                    vec![
                        entry(APPLE_EPB_PIB_INDEX, 0),
                        entry(APPLE_EPB_PIB_INDEX, 0),
                        entry(APPLE_EPB_EFFECTIVE_PIB_INDEX, 1),
                    ],
                    (Some(1), Some(2)),
                ),
                (
                    vec![
                        entry(APPLE_EPB_PIB_INDEX, 0),
                        entry(APPLE_EPB_PIB_INDEX, 1),
                        entry(APPLE_EPB_PIB_INDEX, 0),
                        entry(APPLE_EPB_EFFECTIVE_PIB_INDEX, 1),
                    ],
                    (None, Some(2)),
                ),
                (
                    vec![
                        entry(APPLE_EPB_PIB_INDEX, 0),
                        entry(APPLE_EPB_EFFECTIVE_PIB_INDEX, 0),
                        entry(APPLE_EPB_EFFECTIVE_PIB_INDEX, 1),
                    ],
                    (Some(1), None),
                ),
                (
                    vec![
                        entry(APPLE_EPB_PIB_INDEX, 0),
                        entry(APPLE_EPB_PIB_INDEX, 2),
                        entry(APPLE_EPB_PIB_INDEX, 99),
                        (APPLE_EPB_PIB_INDEX, vec![0; 3]),
                    ],
                    (Some(1), None),
                ),
                (
                    vec![entry(APPLE_EPB_PIB_INDEX, 0), entry(APPLE_EPB_PIB_INDEX, 1)],
                    (None, None),
                ),
            ];
            for (entries, expected) in cases {
                let bytes = encode(&entries);
                let mut reader = PcapNgReader::new(Cursor::new(bytes)).unwrap();
                let Block::EnhancedPacket(epb) = reader.next_block().unwrap().unwrap() else {
                    panic!("expected EPB")
                };
                let result = resolve_epb(&epb.options, &processes, little)
                    .expect("valid or conflicting EPB references must suppress header fallback");
                assert_eq!(
                    (
                        result.process.and_then(|p| p.pid),
                        result.effective_process.and_then(|p| p.pid)
                    ),
                    expected
                );
            }
        }
    }

    fn v1() -> Vec<u8> {
        let mut b = vec![0; 112];
        b[0..4].copy_from_slice(&112u32.to_le_bytes());
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        b[52..56].copy_from_slice(&123i32.to_le_bytes());
        b[56..60].copy_from_slice(b"curl");
        b[84..88].copy_from_slice(&456i32.to_le_bytes());
        b[88..92].copy_from_slice(b"ssh\0");
        b
    }

    fn v2() -> Vec<u8> {
        let mut b = vec![0; 50];
        b[0] = 50;
        b[4] = 40;
        b[5] = 45;
        b[28..32].copy_from_slice(&7i32.to_le_bytes());
        b[32..36].copy_from_slice(&8i32.to_le_bytes());
        b[36..40].copy_from_slice(&0x0008_0000u32.to_le_bytes());
        b[40..44].copy_from_slice(b"curl");
        b[45..48].copy_from_slice(b"sh\0");
        b
    }

    #[test]
    fn exposes_only_bounded_inner_linktype_and_offset() {
        let one = v1();
        let one_view = inner_frame_view(&one).unwrap();
        assert_eq!(one_view.linktype, 0);
        assert_eq!(one_view.payload_offset, 112);
        for end in 0..one.len() {
            assert!(inner_frame_view(&one[..end]).is_none());
        }

        let mut two = v2();
        two[6..8].copy_from_slice(&1u16.to_le_bytes());
        let two_view = inner_frame_view(&two).unwrap();
        assert_eq!(two_view.linktype, 1);
        assert_eq!(two_view.payload_offset, 50);
        for end in 0..two.len() {
            assert!(inner_frame_view(&two[..end]).is_none());
        }
    }

    #[test]
    fn parses_v1_and_v2_with_distinct_effective_identity() {
        let one = parse_record(&v1()).unwrap();
        assert_eq!(one.process.unwrap().name.as_deref(), Some("curl"));
        assert_eq!(one.effective_process.unwrap().pid, Some(456));
        let two = parse_record(&v2()).unwrap();
        assert_eq!(two.process.unwrap().pid, Some(7));
        assert_eq!(two.effective_process.unwrap().name.as_deref(), Some("sh"));
    }

    #[test]
    fn unknown_pid_sentinels_do_not_create_processes_but_recorded_names_survive() {
        for sentinel in [0i32, -1i32] {
            let mut one = v1();
            one[52..56].copy_from_slice(&sentinel.to_le_bytes());
            one[56..76].fill(0);
            one[84..88].copy_from_slice(&sentinel.to_le_bytes());
            one[88..108].fill(0);
            assert_eq!(parse_record(&one), None);
            one[56..60].copy_from_slice(b"curl");
            assert_eq!(
                parse_record(&one).unwrap().process,
                Some(ProcessIdentity {
                    pid: None,
                    name: Some("curl".into())
                })
            );
            let mut two = v2();
            two[28..32].copy_from_slice(&sentinel.to_le_bytes());
            two[32..36].copy_from_slice(&sentinel.to_le_bytes());
            two[4] = 0;
            two[5] = 0;
            assert_eq!(parse_record(&two), None);
            two[4] = 40;
            assert_eq!(
                parse_record(&two).unwrap().process,
                Some(ProcessIdentity {
                    pid: None,
                    name: Some("curl".into())
                })
            );
            assert_eq!(parse_pib(&sentinel.to_le_bytes(), true), None);
        }
        let mut pib = 0u32.to_le_bytes().to_vec();
        pib.extend_from_slice(&[2, 0, 4, 0, b'c', b'u', b'r', b'l']);
        assert_eq!(
            parse_pib(&pib, true),
            Some(ProcessIdentity {
                pid: None,
                name: Some("curl".into())
            })
        );
    }

    #[test]
    fn rejects_truncated_or_unrecognized_headers_without_guessing() {
        let full = v1();
        for end in 0..full.len() {
            assert!(
                parse_record(&full[..end]).is_none(),
                "accepted prefix {end}"
            );
        }
        let mut invalid = v1();
        invalid[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(parse_record(&invalid).is_none());
        let mut bad_offset = v2();
        bad_offset[4] = 50;
        assert!(parse_record(&bad_offset).is_none());
        let compact = v2();
        for end in 0..compact.len() {
            assert!(
                parse_record(&compact[..end]).is_none(),
                "accepted v2 prefix {end}"
            );
        }
    }
}
