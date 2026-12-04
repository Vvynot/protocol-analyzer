//! Bounded Ethernet AF_PACKET capture. No promiscuous mode or interface changes.
use pcap_file::{
    pcap::{PcapHeader, PcapPacket, PcapWriter},
    DataLink, TsResolution,
};
use std::{
    ffi::CString,
    io, mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    time::{Duration, Instant},
};

pub const SNAPLEN: usize = 65_535;

#[derive(Debug)]
pub struct InterfaceInfo {
    pub name: String,
    pub hardware_type: Option<u32>,
    pub state: Option<String>,
    pub supported: bool,
}

pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, String> {
    let mut result = Vec::new();
    for item in std::fs::read_dir("/sys/class/net").map_err(|e| e.to_string())? {
        let item = item.map_err(|e| e.to_string())?;
        let name = item.file_name().to_string_lossy().into_owned();
        let hardware_type = std::fs::read_to_string(item.path().join("type"))
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok());
        let state = std::fs::read_to_string(item.path().join("operstate"))
            .ok()
            .map(|s| s.trim().to_owned());
        result.push(InterfaceInfo {
            name,
            hardware_type,
            state,
            supported: matches!(hardware_type, Some(1) | Some(772)),
        });
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(result)
}

pub struct CapturedFrame<'a> {
    pub timestamp: Duration,
    pub original_len: u32,
    pub data: &'a [u8],
}

/// Owns one bound raw socket and one bounded reusable receive buffer.
/// `SO_RCVBUF` is optional so the existing CLI keeps the operating system default.
pub struct PacketSocket {
    fd: OwnedFd,
    data: Vec<u8>,
}

impl PacketSocket {
    pub fn open(interface: &str, receive_buffer_bytes: Option<i32>) -> io::Result<Self> {
        if interface.is_empty() || interface.contains('/') || matches!(interface, "." | "..") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface name",
            ));
        }
        let kind = std::fs::read_to_string(format!("/sys/class/net/{interface}/type"))?;
        if !matches!(kind.trim(), "1" | "772") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "only Ethernet and Linux loopback interfaces are supported for live capture",
            ));
        }
        let name = CString::new(interface)?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        // Protocol zero initially disables receive, so frames can only be received after bind.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let socket = Self {
            fd,
            data: vec![0; SNAPLEN],
        };
        socket.set_option(libc::SO_TIMESTAMPNS, 1)?;
        if let Some(bytes) = receive_buffer_bytes {
            socket.set_option(libc::SO_RCVBUF, bytes)?;
        }
        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        addr.sll_ifindex = index as i32;
        if unsafe {
            libc::bind(
                socket.fd.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                mem::size_of_val(&addr) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }

    fn set_option(&self, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
        if unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                &value as *const _ as *const _,
                mem::size_of_val(&value) as _,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn receive_buffer_bytes(&self) -> io::Result<u32> {
        let mut size = 0u32;
        let mut len = mem::size_of_val(&size) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &mut size as *mut _ as *mut _,
                &mut len,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(size)
    }

    /// Poll at most `timeout`, then return one frame or no frame on timeout/interruption.
    pub fn receive(&mut self, timeout: Duration) -> io::Result<Option<CapturedFrame<'_>>> {
        let mut poll = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let n = unsafe {
            libc::poll(
                &mut poll,
                1,
                timeout.as_millis().min(i32::MAX as u128) as i32,
            )
        };
        if n < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::Interrupted {
                Ok(None)
            } else {
                Err(error)
            };
        }
        if n == 0 {
            return Ok(None);
        }
        if poll.revents & libc::POLLIN == 0 {
            return Err(io::Error::other("packet socket poll error"));
        }
        let mut control = [0usize; 16];
        let mut iov = libc::iovec {
            iov_base: self.data.as_mut_ptr() as *mut _,
            iov_len: self.data.len(),
        };
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut _;
        msg.msg_controllen = mem::size_of_val(&control);
        let size = unsafe {
            libc::recvmsg(
                self.fd.as_raw_fd(),
                &mut msg,
                libc::MSG_TRUNC | libc::MSG_DONTWAIT,
            )
        };
        if size < 0 {
            let error = io::Error::last_os_error();
            return if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        let mut timestamp = None;
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET
                    && (*c).cmsg_type == libc::SO_TIMESTAMPNS
                    && (*c).cmsg_len
                        >= libc::CMSG_LEN(mem::size_of::<libc::timespec>() as _) as usize
                {
                    let t = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::timespec);
                    if t.tv_sec >= 0 && (0..1_000_000_000).contains(&t.tv_nsec) {
                        timestamp = Some(Duration::new(t.tv_sec as u64, t.tv_nsec as u32));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        let timestamp = timestamp
            .ok_or_else(|| io::Error::other("kernel packet timestamp missing; capture stopped"))?;
        let original_len = u32::try_from(size).map_err(io::Error::other)?;
        let len = (size as usize).min(self.data.len());
        Ok(Some(CapturedFrame {
            timestamp,
            original_len,
            data: &self.data[..len],
        }))
    }

    /// Reading PACKET_STATISTICS resets the counters. Call once after capture.
    pub fn dropped(&self) -> Option<u32> {
        let mut stats: libc::tpacket_stats = unsafe { mem::zeroed() };
        let mut sz = mem::size_of_val(&stats) as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                &mut stats as *mut _ as *mut _,
                &mut sz,
            )
        } == 0;
        (ok && sz as usize >= mem::size_of_val(&stats)).then_some(stats.tp_drops)
    }
}

pub struct CaptureStats {
    pub packets: u64,
    pub dropped: Option<u32>,
    pub truncated: u64,
}

pub fn capture_to_pcap(
    interface: &str,
    seconds: u64,
    destination: impl AsRef<Path>,
) -> Result<CaptureStats, String> {
    if seconds == 0 || seconds > 3600 {
        return Err("capture duration must be 1..=3600 seconds".into());
    }
    let mut socket = PacketSocket::open(interface, None).map_err(|error| {
        if error.kind() == io::ErrorKind::PermissionDenied {
            format!("AF_PACKET socket: {error} (capture permission required)")
        } else {
            error.to_string()
        }
    })?;
    let header = PcapHeader {
        datalink: DataLink::ETHERNET,
        snaplen: SNAPLEN as u32,
        ts_resolution: TsResolution::NanoSecond,
        ..Default::default()
    };
    let destination = destination.as_ref();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|e| format!("cannot create {}: {e}", destination.display()))?;
    (|| -> Result<CaptureStats, String> {
        let mut writer = PcapWriter::with_header(file, header).map_err(|e| e.to_string())?;
        let end = Instant::now() + Duration::from_secs(seconds);
        let mut count = 0;
        let mut truncated = 0;
        while Instant::now() < end {
            let wait = end
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(1));
            if let Some(frame) = socket.receive(wait).map_err(|e| e.to_string())? {
                truncated += u64::from(frame.original_len as usize > frame.data.len());
                writer
                    .write_packet(&PcapPacket::new(
                        frame.timestamp,
                        frame.original_len,
                        frame.data,
                    ))
                    .map_err(|e| e.to_string())?;
                count += 1;
            }
        }
        writer
            .into_writer()
            .sync_all()
            .map_err(|e| format!("capture sync failed: {e}"))?;
        Ok(CaptureStats {
            packets: count,
            dropped: socket.dropped(),
            truncated,
        })
    })()
    .map_err(|e| format!("{e}; partial capture retained at {}", destination.display()))
}
