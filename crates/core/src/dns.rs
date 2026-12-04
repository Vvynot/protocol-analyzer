//! Bounded matching of observed UDP/53 DNS requests and responses.
use crate::{ObservedTransport, TransportData};
use std::{collections::BTreeMap, net::SocketAddr};

pub const DNS_WINDOW_NS: i128 = 10_000_000_000;

pub struct DnsQuestion {
    pub id: u16,
    pub response: bool,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

// Validate a resource-record owner name, including bounded compression pointers.
fn rr_name_end(data: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut end = None;
    let mut hops = 0;
    let mut size = 0usize;
    loop {
        let b = *data.get(pos)?;
        if b & 0xc0 == 0xc0 {
            let target = (usize::from(b & 0x3f) << 8) | usize::from(*data.get(pos + 1)?);
            if target >= data.len() || hops >= 16 {
                return None;
            }
            end.get_or_insert(pos + 2);
            pos = target;
            hops += 1;
        } else if b & 0xc0 != 0 {
            return None;
        } else if b == 0 {
            return Some(end.unwrap_or(pos + 1));
        } else {
            let n = usize::from(b);
            size = size.checked_add(n + 1)?;
            if size > 255 {
                return None;
            }
            data.get(pos + 1..pos + 1 + n)?;
            pos += n + 1;
        }
    }
}
pub fn inspect_dns(payload: &[u8]) -> Option<DnsQuestion> {
    if payload.len() < 12 {
        return None;
    }
    let flags = be16(&payload[2..4]);
    // Standard opcode, untruncated, exactly one uncompressed question.
    if flags & 0x7800 != 0 || flags & 0x0200 != 0 || be16(&payload[4..6]) != 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut name = Vec::new();
    loop {
        let len = usize::from(*payload.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || name.len() + len + 1 > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        for &b in payload.get(pos..pos + len)? {
            if !b.is_ascii_alphanumeric() && b != b'-' && b != b'_' {
                return None;
            }
            name.push(b.to_ascii_lowercase());
        }
        pos += len;
    }
    let tail = payload.get(pos..pos + 4)?;
    let qtype = be16(&tail[0..2]);
    let qclass = be16(&tail[2..4]);
    pos += 4;
    let rr_count = usize::from(be16(&payload[6..8]))
        + usize::from(be16(&payload[8..10]))
        + usize::from(be16(&payload[10..12]));
    if rr_count > 128 {
        return None;
    }
    for _ in 0..rr_count {
        pos = rr_name_end(payload, pos)?;
        let fixed = payload.get(pos..pos + 10)?;
        let rdlen = usize::from(be16(&fixed[8..10]));
        pos = pos.checked_add(10 + rdlen)?;
        if pos > payload.len() {
            return None;
        }
    }
    if pos != payload.len() {
        return None;
    }
    Some(DnsQuestion {
        id: be16(&payload[0..2]),
        response: flags & 0x8000 != 0,
        name: String::from_utf8(name).ok()?,
        qtype,
        qclass,
    })
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DnsKey {
    pub section: u32,
    pub interface: u32,
    pub client: SocketAddr,
    pub server: SocketAddr,
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsStatus {
    Unique,
    Ambiguous,
    Unmatched,
    MissingResponseTime,
    MissingRequestTime,
    PendingLimit,
}

impl DnsStatus {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unique => "matched",
            Self::Ambiguous => "ambiguous",
            Self::Unmatched => "unmatched",
            Self::MissingResponseTime => "indeterminate_response_time",
            Self::MissingRequestTime => "indeterminate_request_time",
            Self::PendingLimit => "indeterminate_pending_limit",
        }
    }
}

pub struct DnsResponse {
    pub key: DnsKey,
    pub status: DnsStatus,
    pub response: usize,
    pub requests: Vec<usize>,
}

#[derive(Clone, Copy)]
struct Pending {
    frame: usize,
    time: i128,
}

/// Observations must be supplied in capture arrival order. A unique result
/// describes these observed frames and this match window only.
pub struct DnsTracker {
    pending: BTreeMap<DnsKey, Vec<Pending>>,
    limit: usize,
    count: usize,
    overflow: u64,
    unsupported: u64,
    missing_request_time: bool,
}

impl DnsTracker {
    pub fn new(limit: usize) -> Self {
        Self {
            pending: BTreeMap::new(),
            limit,
            count: 0,
            overflow: 0,
            unsupported: 0,
            missing_request_time: false,
        }
    }

    pub fn pending_overflow(&self) -> u64 {
        self.overflow
    }

    pub fn unsupported_or_unknown_time(&self) -> u64 {
        self.unsupported
    }

    pub fn pending_requests(&self) -> impl Iterator<Item = (&DnsKey, usize)> {
        self.pending
            .iter()
            .flat_map(|(key, frames)| frames.iter().map(move |p| (key, p.frame)))
    }

    pub fn observe(
        &mut self,
        transport: ObservedTransport<'_>,
        frame: usize,
        section: u32,
        interface: u32,
        time: Option<i128>,
    ) -> Option<DnsResponse> {
        let TransportData::Udp { payload } = transport.data else {
            return None;
        };
        if transport.source.port() != 53 && transport.destination.port() != 53 {
            return None;
        }
        let Some(question) = inspect_dns(payload) else {
            self.unsupported += 1;
            return None;
        };
        let (client, server) = if question.response {
            (transport.destination, transport.source)
        } else {
            (transport.source, transport.destination)
        };
        if server.port() != 53 {
            self.unsupported += 1;
            return None;
        }
        let key = DnsKey {
            section,
            interface,
            client,
            server,
            id: question.id,
            name: question.name,
            qtype: question.qtype,
            qclass: question.qclass,
        };
        if !question.response {
            match time {
                Some(time) if self.count < self.limit => {
                    self.pending
                        .entry(key)
                        .or_default()
                        .push(Pending { frame, time });
                    self.count += 1;
                }
                Some(_) => self.overflow += 1,
                None => {
                    self.unsupported += 1;
                    self.missing_request_time = true;
                }
            }
            return None;
        }
        let mut requests = Vec::new();
        if let Some((time, pending)) = time.zip(self.pending.get_mut(&key)) {
            pending.retain(|p| {
                if time
                    .checked_sub(p.time)
                    .is_some_and(|dt| (0..=DNS_WINDOW_NS).contains(&dt))
                {
                    requests.push(p.frame);
                    false
                } else {
                    true
                }
            });
            if pending.is_empty() {
                self.pending.remove(&key);
            }
            self.count -= requests.len();
        }
        let status = if time.is_none() {
            DnsStatus::MissingResponseTime
        } else if self.overflow != 0 {
            DnsStatus::PendingLimit
        } else if self.missing_request_time {
            DnsStatus::MissingRequestTime
        } else {
            match requests.len() {
                0 => DnsStatus::Unmatched,
                1 => DnsStatus::Unique,
                _ => DnsStatus::Ambiguous,
            }
        };
        Some(DnsResponse {
            key,
            status,
            response: frame,
            requests,
        })
    }
}
