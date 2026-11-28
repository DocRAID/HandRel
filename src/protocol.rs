use crate::configure::DeletePolicy;
use crate::handoff::{invalid, is_digest, Entry, Manifest};
use crate::session::{Ack, BaselinePointer, Binding, Decision, Receipt, Request, Session, State};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;

pub const VERSION: u32 = 1;
pub const MAX_CONTROL: usize = 1024 * 1024;
pub const MAX_CHUNK: usize = 64 * 1024;
pub const MAX_PAGE: usize = 256;
const CONTROL: u8 = 1;
const BINARY: u8 = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub device: String, pub connect: bool, pub os: String, pub unix_mode: bool,
    pub profiles: BTreeMap<String, ProfileHello>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileHello {
    pub peer: String, pub roots: BTreeMap<String, PathBuf>, pub remote_paths: BTreeMap<String, String>,
    pub exclude: Vec<String>, pub conflict_policy: String, pub delete_policy: DeletePolicy,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestHeader { pub manifest_id: String, pub mappings: Vec<String>, pub entries: u64 }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestItem { pub mapping: String, pub path: String, pub entry: Entry }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfo {
    pub session_id: String, pub attempt: u64, pub state: State, pub fingerprint: Option<String>,
    pub baseline_id: Option<String>, pub source_manifest_id: Option<String>, pub target_manifest_id: Option<String>,
    pub plan_id: Option<String>, pub receipt: Option<Receipt>, pub source_ack: Option<Ack>,
    pub decision: Option<Decision>, pub baseline: Option<BaselinePointer>, pub shutdown_outcome: Option<String>, pub abort_code: Option<u8>,
    pub result_code: Option<u8>, pub error: Option<String>, pub completion_confirmed: bool,
}
impl From<&Session> for SessionInfo {
    fn from(session: &Session) -> Self {
        Self { session_id: session.session_id.clone(), attempt: session.attempt, state: session.state,
            fingerprint: session.profile_fingerprint.clone(), baseline_id: session.baseline_id.clone(),
            source_manifest_id: session.source_manifest_id.clone(), target_manifest_id: session.target_manifest_id.clone(),
            plan_id: session.plan_id.clone(), receipt: session.receiver_receipt.clone(), source_ack: session.source_ack.clone(),
            decision: None, baseline: None, shutdown_outcome: session.shutdown_outcome.clone(), abort_code: None,
            result_code: session.result_code, error: session.last_error.clone(), completion_confirmed: session.completion_confirmed }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    Hello { hello: Hello },
    Poll {},
    Pending { requests: Vec<Request> },
    OpenSession { request: Request },
    SessionInfo { session: SessionInfo },
    ScanBegin { incoming: Option<ManifestHeader> },
    ScanInfo { header: ManifestHeader },
    ScanPage { cursor: u64, entries: Option<Vec<ManifestItem>>, done: bool },
    Page { entries: Vec<ManifestItem>, next: Option<u64> },
    Prepare { source_manifest_id: String, target_manifest_id: String, baseline_id: Option<String>, approval: Option<String> },
    Prepared { plan_id: String, approval_digest: String, conflicts: u64, needs_approval: bool },
    ReadChunk { mapping: String, path: String, offset: u64, length: u32 },
    WriteChunk { mapping: String, path: String, offset: u64, length: u32 },
    Chunk { length: u32, complete: bool },
    Apply { index: usize },
    Applied {},
    Verify {},
    Verified { manifest_id: String },
    ReceiverCommit {},
    Receipt { receipt: Receipt },
    Acknowledge { receipt: Receipt, source_ack: Option<Ack> },
    Ack { source_ack: Ack },
    Confirm { binding: Binding, source_result: Option<u8> },
    Confirmed { binding: Binding, result_code: u8, error: Option<String> },
    Shutdown { binding: Binding },
    ShutdownReady { binding: Binding },
    ShutdownResult { binding: Binding, result_code: u8, outcome: String },
    AbortAttempt { binding: Binding, finished: bool, result_code: Option<u8> },
    AbortReady { binding: Binding },
    Aborted {},
    Status {},
    Cancel {},
    Cancelled {},
    Error { code: u8, message: String, retryable: bool },
}
impl Body {
    pub fn unbound(&self) -> bool { matches!(self, Self::Hello { .. } | Self::Poll {}) }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope { pub version: u32, pub request_seq: u64, pub session_id: Option<String>, pub attempt: u64, pub body: Body }
impl Envelope {
    pub fn validate(&self) -> io::Result<()> {
        if self.version != VERSION || self.request_seq == 0
            || (self.session_id.is_none() && self.attempt != 0)
            || self.session_id.as_ref().is_some_and(|id| !is_digest(id) || self.attempt == 0) {
            return Err(invalid("invalid protocol version, sequence or session binding"));
        }
        Ok(())
    }
    pub fn response(&self, body: Body) -> Self {
        Self { version: self.version, request_seq: self.request_seq, session_id: self.session_id.clone(), attempt: self.attempt, body }
    }
}

fn header(reader: &mut impl Read, tag: u8, maximum: usize) -> io::Result<usize> {
    let mut bytes = [0u8; 5]; reader.read_exact(&mut bytes)?;
    let length = u32::from_be_bytes(bytes[1..].try_into().unwrap()) as usize;
    if bytes[0] != tag || length > maximum { return Err(invalid("unknown frame tag or oversized frame")); }
    Ok(length)
}
fn write_frame(writer: &mut impl Write, tag: u8, bytes: &[u8], maximum: usize) -> io::Result<()> {
    if bytes.len() > maximum { return Err(invalid("outgoing frame exceeds protocol limit")); }
    let mut header = [0u8; 5]; header[0] = tag; header[1..].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
    writer.write_all(&header)?; writer.write_all(bytes)?; writer.flush()
}
pub fn read_control(reader: &mut impl Read) -> io::Result<Envelope> {
    let length = header(reader, CONTROL, MAX_CONTROL)?;
    let mut bytes = vec![0; length]; reader.read_exact(&mut bytes)?;
    let envelope: Envelope = serde_json::from_slice(&bytes).map_err(|err| invalid(err.to_string()))?;
    envelope.validate()?; Ok(envelope)
}
pub fn write_control(writer: &mut impl Write, envelope: &Envelope) -> io::Result<()> {
    envelope.validate()?;
    write_frame(writer, CONTROL, &serde_json::to_vec(envelope).map_err(io::Error::other)?, MAX_CONTROL)
}
pub fn read_chunk(reader: &mut impl Read, buffer: &mut Vec<u8>, expected: u32) -> io::Result<()> {
    let length = header(reader, BINARY, MAX_CHUNK)?;
    if length != expected as usize { return Err(invalid("binary chunk/control length mismatch")); }
    buffer.resize(length, 0); reader.read_exact(buffer)
}
pub fn write_chunk(writer: &mut impl Write, bytes: &[u8]) -> io::Result<()> { write_frame(writer, BINARY, bytes, MAX_CHUNK) }

pub struct Rpc<S> { pub stream: S, sequence: u64, binding: Option<(String, u64)> }
impl<S: Read + Write> Rpc<S> {
    pub fn new(stream: S) -> Self { Self { stream, sequence: 0, binding: None } }
    pub fn bind(&mut self, id: &str, attempt: u64) -> io::Result<()> {
        if !is_digest(id) || attempt == 0 { return Err(invalid("invalid RPC session binding")); }
        self.binding = Some((id.into(), attempt)); Ok(())
    }
    fn send(&mut self, body: Body, chunk: Option<&[u8]>) -> io::Result<Envelope> {
        let unbound = body.unbound();
        if !unbound && self.binding.is_none() { return Err(invalid("request requires an open session")); }
        self.sequence = self.sequence.checked_add(1).ok_or_else(|| invalid("request sequence exhausted"))?;
        let (session_id, attempt) = if unbound { (None, 0) } else { let (id, attempt) = self.binding.as_ref().unwrap(); (Some(id.clone()), *attempt) };
        let request = Envelope { version: VERSION, request_seq: self.sequence, session_id, attempt, body };
        write_control(&mut self.stream, &request)?;
        if let Some(chunk) = chunk { write_chunk(&mut self.stream, chunk)?; }
        let response = read_control(&mut self.stream)?;
        if (response.request_seq, &response.session_id, response.attempt) != (request.request_seq, &request.session_id, request.attempt) {
            return Err(invalid("response sequence/session/attempt mismatch"));
        }
        Ok(response)
    }
    pub fn request(&mut self, body: Body) -> io::Result<Body> {
        if matches!(body, Body::ReadChunk { .. } | Body::WriteChunk { .. }) { return Err(invalid("chunk requests require streaming RPC")); }
        Ok(self.send(body, None)?.body)
    }
    pub fn upload(&mut self, mapping: &str, path: &str, offset: u64, bytes: &[u8]) -> io::Result<Body> {
        if bytes.len() > MAX_CHUNK { return Err(invalid("oversized upload chunk")); }
        Ok(self.send(Body::WriteChunk { mapping: mapping.into(), path: path.into(), offset, length: bytes.len() as u32 }, Some(bytes))?.body)
    }
    pub fn download(&mut self, mapping: &str, path: &str, offset: u64, length: u32, buffer: &mut Vec<u8>) -> io::Result<Body> {
        if length as usize > MAX_CHUNK { return Err(invalid("oversized download chunk")); }
        let response = self.send(Body::ReadChunk { mapping: mapping.into(), path: path.into(), offset, length }, None)?;
        if let Body::Chunk { length: received, .. } = &response.body {
            if *received != length { return Err(invalid("unexpected download chunk length")); }
            read_chunk(&mut self.stream, buffer, *received)?;
        }
        Ok(response.body)
    }
}

struct Count(usize);
impl Write for Count {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.0 += bytes.len(); Ok(bytes.len()) }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
pub fn manifest_page(manifest: &Manifest, cursor: u64) -> io::Result<(Vec<ManifestItem>, Option<u64>)> {
    let total: usize = manifest.values().map(BTreeMap::len).sum();
    let cursor = usize::try_from(cursor).map_err(|_| invalid("scan cursor overflow"))?;
    if cursor > total { return Err(invalid("scan cursor exceeds manifest")); }
    let mut bytes = 2048; let mut page = Vec::new();
    for (mapping, (path, entry)) in manifest.iter().flat_map(|(mapping, entries)| entries.iter().map(move |item| (mapping, item))).skip(cursor).take(MAX_PAGE) {
        let item = ManifestItem { mapping: mapping.clone(), path: path.clone(), entry: entry.clone() };
        let mut count = Count(0); serde_json::to_writer(&mut count, &item).map_err(io::Error::other)?;
        if bytes + count.0 >= MAX_CONTROL { break; }
        bytes += count.0; page.push(item);
    }
    if page.is_empty() && cursor < total { return Err(invalid("one manifest entry exceeds frame limit")); }
    let next = cursor + page.len(); Ok((page, (next < total).then_some(next as u64)))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn envelope() -> Envelope { Envelope { version: 1, request_seq: 1, session_id: None, attempt: 0, body: Body::Poll {} } }
    #[test]
    fn bounded_frames_roundtrip_and_reject_truncation_tags_and_oversize() {
        let mut bytes = Vec::new(); write_control(&mut bytes, &envelope()).unwrap();
        assert!(matches!(read_control(&mut bytes.as_slice()).unwrap().body, Body::Poll {}));
        for length in [0, 1, 4, bytes.len() - 1] { assert!(read_control(&mut &bytes[..length]).is_err()); }
        for (tag, length) in [(9, 0), (1, MAX_CONTROL as u32 + 1), (2, 1)] {
            let mut bytes = vec![tag]; bytes.extend(length.to_be_bytes()); assert!(read_control(&mut bytes.as_slice()).is_err());
        }
        let mut chunk = Vec::new(); write_chunk(&mut chunk, b"abc").unwrap();
        let mut output = Vec::new(); read_chunk(&mut chunk.as_slice(), &mut output, 3).unwrap(); assert_eq!(output, b"abc");
        assert!(read_chunk(&mut chunk.as_slice(), &mut output, 2).is_err());
        assert!(write_chunk(&mut Vec::new(), &vec![0; MAX_CHUNK + 1]).is_err());
    }
    #[test]
    fn unknown_control_fields_versions_and_binding_are_rejected() {
        let mut value = serde_json::to_value(envelope()).unwrap(); value["version"] = 2.into();
        let mut bytes = Vec::new(); write_frame(&mut bytes, CONTROL, &serde_json::to_vec(&value).unwrap(), MAX_CONTROL).unwrap(); assert!(read_control(&mut bytes.as_slice()).is_err());
        value["version"] = 1.into(); value["body"]["type"] = "shell".into();
        assert!(serde_json::from_value::<Envelope>(value.clone()).is_err()); value["body"] = serde_json::json!({"type":"poll","command":"poweroff"});
        assert!(serde_json::from_value::<Envelope>(value).is_err());
        let mut rpc = Rpc::new(io::Cursor::new(Vec::new())); assert!(rpc.request(Body::Verify {}).is_err());
    }
    #[test]
    fn pages_keep_empty_mapping_headers_and_obey_entry_and_byte_limits() {
        let entry = Entry { kind: crate::handoff::EntryKind::Directory, size: 0, sha256: None, unix_mode: None };
        let manifest = BTreeMap::from([("work".into(), (0..600).map(|i| (format!("{i:04}"), entry.clone())).collect()), ("empty".into(), BTreeMap::new())]);
        let (first, next) = manifest_page(&manifest, 0).unwrap(); assert_eq!(first.len(), 256); assert_eq!(next, Some(256));
        let (last, next) = manifest_page(&manifest, 512).unwrap(); assert_eq!(last.len(), 88); assert!(next.is_none());
        assert!(manifest_page(&manifest, 601).is_err());
        let long: Manifest = BTreeMap::from([("work".into(), (0..256).map(|i| (format!("{i:04}{}", "x".repeat(8000)), entry.clone())).collect())]);
        let (page, next) = manifest_page(&long, 0).unwrap(); assert!(page.len() < 256); assert!(next.is_some());
        assert!(serde_json::to_vec(&Body::Page { entries: page, next }).unwrap().len() < MAX_CONTROL);
    }
    #[test]
    fn rejects_responses_from_another_sequence_session_or_attempt() {
        struct Duplex { input: io::Cursor<Vec<u8>>, output: Vec<u8> }
        impl Read for Duplex { fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> { self.input.read(bytes) } }
        impl Write for Duplex {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.output.extend_from_slice(bytes); Ok(bytes.len()) }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }
        for (sequence, id, attempt) in [(2, "a", 1), (1, "b", 1), (1, "a", 2)] {
            let response = Envelope { version: 1, request_seq: sequence, session_id: Some(id.repeat(64)), attempt, body: Body::Applied {} };
            let mut input = Vec::new(); write_control(&mut input, &response).unwrap();
            let mut rpc = Rpc::new(Duplex { input: io::Cursor::new(input), output: Vec::new() });
            rpc.bind(&"a".repeat(64), 1).unwrap();
            assert!(rpc.request(Body::Verify {}).is_err());
        }
    }
}
