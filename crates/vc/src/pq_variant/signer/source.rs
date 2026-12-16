use std::{fs::File, io::Read, ops::Range, os::unix::fs::FileExt, path::PathBuf, time::Duration};

/// A full XMSS key takes one request of just over 80 MiB.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// A published artifact: an HTTP(S) URL, a `file://` URI or a plain path.
pub enum Source {
    Http { agent: ureq::Agent, url: String },
    File(PathBuf),
}

impl Source {
    pub fn parse(location: &str) -> Self {
        match location.strip_prefix("file://") {
            Some(path) => Self::File(path.into()),
            None if !location.contains("://") => Self::File(location.into()),
            None => Self::Http {
                agent: ureq::AgentBuilder::new().timeout(REQUEST_TIMEOUT).build(),
                url: location.to_owned(),
            },
        }
    }

    /// A complete metadata or local cache file.
    pub fn read(&self, max: usize) -> Result<Vec<u8>, String> {
        match self {
            Self::Http { agent, url } => {
                let response = agent
                    .get(url)
                    .set("Accept-Encoding", "identity")
                    .call()
                    .map_err(|e| e.to_string())?;
                if response.status() != 200 {
                    return Err(format!("HTTP {} from {url}, expected 200", response.status()));
                }
                bounded(response.into_reader(), max).map_err(|e| format!("{url}: {e}"))
            }
            Self::File(path) => {
                let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
                bounded(file, max).map_err(|e| format!("{}: {e}", path.display()))
            }
        }
    }

    pub fn read_range(&self, range: Range<usize>) -> Result<RecordRead, String> {
        match self {
            Self::File(path) => {
                let mut bytes = vec![0; range.len()];
                File::open(path)
                    .and_then(|file| file.read_exact_at(&mut bytes, range.start as u64))
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                Ok(RecordRead::Range(bytes))
            }
            Self::Http { agent, url } => {
                let response = agent
                    .get(url)
                    .set("Accept-Encoding", "identity")
                    .set("Range", &format!("bytes={}-{}", range.start, range.end - 1))
                    .call()
                    .map_err(|e| e.to_string())?;
                match response.status() {
                    206 => bounded(response.into_reader(), range.len())
                        .map(RecordRead::Range)
                        .map_err(|e| format!("{url}: {e}")),
                    200 => Ok(RecordRead::FromStart(response.into_reader())),
                    status => Err(format!("HTTP {status} from {url}, expected 206")),
                }
            }
        }
    }
}

pub enum RecordRead {
    Range(Vec<u8>),
    /// The server ignored Range. The caller decides whether to stream the
    /// prefix.
    FromStart(Box<dyn Read>),
}

fn bounded(reader: impl Read, max: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader.take(max as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > max {
        return Err(format!("more than {max} bytes"));
    }
    Ok(bytes)
}
