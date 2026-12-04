use super::{
    hex_bytes,
    transport::{Error, Reply},
    unsigned,
};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

const CHUNK_BYTES: u64 = 32 * 1024;
const PCAP_HEADER_BYTES: u64 = 24;

#[derive(Clone, Copy)]
pub(super) struct Segment {
    pub(super) number: u32,
    pub(super) bytes: u64,
}

#[derive(Default)]
pub(super) struct Archive {
    pub(super) loaded: bool,
    pub(super) segments: Vec<Segment>,
    pub(super) next: Option<u32>,
}

impl Archive {
    pub(super) fn from_reply(value: &Value) -> Result<Self, Error> {
        let malformed = || Error::Transport("封存目录响应无效".into());
        let entries = value["segments"]
            .as_array()
            .filter(|items| items.len() <= 32)
            .ok_or_else(malformed)?;
        let mut segments = Vec::with_capacity(entries.len());
        for item in entries {
            let number = unsigned(&item["segment"])
                .and_then(|id| u32::try_from(id).ok())
                .filter(|id| *id != 0)
                .ok_or_else(malformed)?;
            let bytes = unsigned(&item["bytes"])
                .filter(|count| *count >= PCAP_HEADER_BYTES)
                .ok_or_else(malformed)?;
            if item["format"] != "pcap"
                || segments
                    .last()
                    .is_some_and(|prior: &Segment| prior.number >= number)
            {
                return Err(malformed());
            }
            segments.push(Segment { number, bytes });
        }
        let next = match value.get("next_after_segment") {
            Some(Value::Null) => None,
            Some(cursor) => Some(
                unsigned(cursor)
                    .and_then(|id| u32::try_from(id).ok())
                    .filter(|id| segments.last().is_some_and(|last| *id == last.number))
                    .ok_or_else(malformed)?,
            ),
            None => return Err(malformed()),
        };
        Ok(Self {
            loaded: true,
            segments,
            next,
        })
    }
}

#[derive(Clone)]
pub(super) struct Progress {
    pub(super) total: u64,
    pub(super) written: Arc<AtomicU64>,
}

pub(super) struct Download {
    pub(super) session: String,
    pub(super) segment: Segment,
    pub(super) destination: PathBuf,
    pub(super) progress: Progress,
}

impl Download {
    pub(super) fn new(session: String, segment: Segment, destination: PathBuf) -> Self {
        Self {
            session,
            segment,
            destination,
            progress: Progress {
                total: segment.bytes,
                written: Arc::new(AtomicU64::new(0)),
            },
        }
    }

    pub(super) fn save(self, mut get: impl FnMut(Value) -> Reply, cancelled: &AtomicBool) -> Reply {
        if self.destination.symlink_metadata().is_ok() {
            return Err(Error::LocalIo("目标文件已存在，请选择新文件名".into()));
        }
        let mut staged = Staged::new(&self.destination)?;
        let mut offset = 0;
        while offset < self.segment.bytes {
            if cancelled.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            let requested = (self.segment.bytes - offset).min(CHUNK_BYTES);
            let result = get(json!({
                "v":1, "id":"1", "op":"export_chunk", "session_id":self.session,
                "segment":self.segment.number, "offset":offset.to_string(), "limit":requested,
            }))?;
            let next = offset + requested;
            let bytes = verified_chunk(&result, offset, requested, self.segment.bytes)?;
            staged
                .file
                .as_mut()
                .unwrap()
                .write_all(&bytes)
                .map_err(local_io)?;
            offset = next;
            self.progress.written.store(offset, Ordering::Release);
        }
        staged.publish(&self.destination, cancelled)?;
        Ok(json!({
            "filename": self.destination.file_name().map(|name| name.to_string_lossy()).unwrap_or_default(),
            "bytes":offset,
        }))
    }
}

fn verified_chunk(
    response: &Value,
    offset: u64,
    requested: u64,
    total: u64,
) -> Result<Vec<u8>, Error> {
    let invalid = || Error::Transport("封存片段的偏移或字节数与目录不符".into());
    let next = offset + requested;
    let valid_end = if next == total {
        response.get("next_offset") == Some(&Value::Null)
    } else {
        unsigned(&response["next_offset"]) == Some(next)
    };
    if unsigned(&response["offset"]) != Some(offset) || !valid_end {
        return Err(invalid());
    }
    let hex = response["bytes_hex"]
        .as_str()
        .filter(|hex| hex.len() == (requested * 2) as usize)
        .ok_or_else(invalid)?;
    let bytes = hex_bytes(hex);
    if bytes.len() as u64 != requested {
        return Err(invalid());
    }
    Ok(bytes)
}

struct Staged {
    directory: PathBuf,
    file: Option<File>,
}

impl Staged {
    fn new(destination: &Path) -> Result<Self, Error> {
        let directory = destination
            .parent()
            .ok_or_else(|| Error::LocalIo("无法定位目标目录".into()))?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let directory = directory.join(format!(".pa-download-{}-{nonce}.tmp", std::process::id()));
        let mut dir_builder = fs::DirBuilder::new();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            dir_builder.mode(0o700);
            options.mode(0o600);
        }
        dir_builder.create(&directory).map_err(local_io)?;
        let mut staged = Self {
            directory,
            file: None,
        };
        staged.file = Some(
            options
                .open(staged.directory.join("capture"))
                .map_err(local_io)?,
        );
        Ok(staged)
    }

    fn publish(mut self, destination: &Path, cancelled: &AtomicBool) -> Result<(), Error> {
        let file = self.file.take().unwrap();
        file.sync_all().map_err(local_io)?;
        drop(file);
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        // Both paths are on the chosen filesystem. A competing destination is preserved.
        fs::hard_link(self.directory.join("capture"), destination).map_err(local_io)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(self.directory.join("capture"));
        let _ = fs::remove_dir(&self.directory);
    }
}

fn local_io(e: std::io::Error) -> Error {
    Error::LocalIo(format!("保存封存片段失败：{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("pa-download-{}-{nonce}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn contents(&self) -> Vec<PathBuf> {
            fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect()
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn classic_pcap() -> Vec<u8> {
        let mut bytes = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        for n in 0..8u32 {
            let frame_len = 9000u32;
            bytes.extend(n.to_le_bytes());
            bytes.extend(0u32.to_le_bytes());
            bytes.extend(frame_len.to_le_bytes());
            bytes.extend(frame_len.to_le_bytes());
            bytes.extend(std::iter::repeat_n(n as u8, frame_len as usize));
        }
        bytes
    }

    fn provide(request: &Value, source: &[u8]) -> Value {
        assert_eq!(request["op"], "export_chunk");
        assert_eq!(request["session_id"], "same");
        assert_eq!(request["segment"], 2);
        let offset = unsigned(&request["offset"]).unwrap() as usize;
        let limit = unsigned(&request["limit"]).unwrap() as usize;
        assert!(limit <= CHUNK_BYTES as usize);
        let next = offset + limit;
        let hex: String = source[offset..next]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        json!({
            "offset":offset.to_string(),
            "next_offset":(next < source.len()).then(|| next.to_string()),
            "bytes_hex":hex,
        })
    }

    #[test]
    fn catalogue_requires_a_sealed_pcap_segment_and_a_matching_cursor() {
        let page = json!({
            "segments":[{"segment":2,"bytes":"24","format":"pcap"}],
            "next_after_segment":2
        });
        let parsed = Archive::from_reply(&page).unwrap();
        assert_eq!(parsed.segments[0].number, 2);
        assert_eq!(parsed.next, Some(2));
        let mut malformed = page;
        malformed["next_after_segment"] = json!(3);
        assert!(Archive::from_reply(&malformed).is_err());
    }

    #[test]
    fn streams_a_complete_sealed_segment_and_preserves_a_competing_file() {
        let directory = Directory::new();
        let source = classic_pcap();
        let segment = Segment {
            number: 2,
            bytes: source.len() as u64,
        };
        let cancelled = AtomicBool::new(false);
        let dest = directory.0.join("download.pcap");
        let mut offsets = Vec::new();
        let task = Download::new("same".into(), segment, dest.clone());
        let progress = task.progress.clone();
        let complete = task
            .save(
                |request| {
                    offsets.push(unsigned(&request["offset"]).unwrap());
                    Ok(provide(&request, &source))
                },
                &cancelled,
            )
            .unwrap();
        assert_eq!(offsets, [0, CHUNK_BYTES, 2 * CHUNK_BYTES]);
        assert_eq!(complete["bytes"], segment.bytes);
        assert_eq!(progress.written.load(Ordering::Acquire), segment.bytes);
        assert_eq!(fs::read(&dest).unwrap(), source);
        assert_eq!(directory.contents(), [dest.clone()]);

        let other = directory.0.join("racing.pcap");
        let task = Download::new("same".into(), segment, other.clone());
        let result = task.save(
            |request| {
                if request["offset"] == "0" {
                    fs::write(&other, b"existing").unwrap();
                }
                Ok(provide(&request, &source))
            },
            &cancelled,
        );
        assert!(matches!(result, Err(Error::LocalIo(_))));
        assert_eq!(fs::read(&other).unwrap(), b"existing");
        assert_eq!(directory.contents().len(), 2);
    }

    #[test]
    fn missing_chunk_bad_offset_and_cancel_leave_no_destination_or_stage() {
        let directory = Directory::new();
        let source = classic_pcap();
        let segment = Segment {
            number: 2,
            bytes: source.len() as u64,
        };
        let dest = directory.0.join("download.pcap");
        for failure in 0..3 {
            let cancelled = AtomicBool::new(false);
            let task = Download::new("same".into(), segment, dest.clone());
            let result = task.save(
                |request| {
                    let mut response = provide(&request, &source);
                    if request["offset"] != "0" {
                        match failure {
                            0 => {
                                return Err(Error::Remote {
                                    code: "not_found".into(),
                                    message: "fixture".into(),
                                })
                            }
                            1 => response["offset"] = json!("0"),
                            _ => cancelled.store(true, Ordering::Release),
                        }
                    }
                    Ok(response)
                },
                &cancelled,
            );
            assert!(result.is_err());
            assert!(directory.contents().is_empty());
        }
    }
}
