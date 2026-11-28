use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Agent(Child);
impl Drop for Agent { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
struct Frame { header: [u8; 5], bytes: Vec<u8> }
impl Frame {
    fn read(reader: &mut impl Read) -> io::Result<Self> {
        let mut header = [0; 5]; reader.read_exact(&mut header)?;
        let size = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
        let limit = match header[0] { 1 => 1024 * 1024, 2 => 64 * 1024, _ => return Err(io::Error::other("invalid frame tag")) };
        if size > limit { return Err(io::Error::other("oversized fixture frame")); }
        let mut bytes = vec![0; size]; reader.read_exact(&mut bytes)?; Ok(Self { header, bytes })
    }
    fn write(&self, writer: &mut impl Write) -> io::Result<()> { writer.write_all(&self.header)?; writer.write_all(&self.bytes)?; writer.flush() }
    fn has(&self, name: &str) -> bool { self.header[0] == 1 && std::str::from_utf8(&self.bytes).is_ok_and(|text| text.contains(&format!("\"type\":\"{name}\""))) }
    fn offset(&self) -> u64 { std::str::from_utf8(&self.bytes).ok().and_then(|text| text.split_once("\"offset\":")).and_then(|(_, tail)| tail.split(|c: char| !c.is_ascii_digit()).next()).and_then(|value| value.parse().ok()).unwrap_or(0) }
}
fn pause(root: &Path, evidence: &Frame, child: &mut Agent) -> io::Result<()> {
    match OpenOptions::new().write(true).create_new(true).open(root.join("fault.once")) {
        Ok(file) => file.sync_all()?, Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(()), Err(error) => return Err(error),
    }
    let mut file = File::create(root.join("fault.reached.tmp"))?; file.write_all(&evidence.bytes)?; file.sync_all()?; drop(file);
    fs::rename(root.join("fault.reached.tmp"), root.join("fault.reached"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match fs::read_to_string(root.join("fault.release")) {
            Ok(action) if action == "continue" => return Ok(()),
            Ok(_) => { child.0.kill()?; child.0.wait()?; return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "fixture dropped a real Agent response")); }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}, Err(error) => return Err(error),
        }
        if Instant::now() >= deadline { return Err(io::Error::new(io::ErrorKind::TimedOut, "fixture barrier deadline")); }
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 5 { return Err(io::Error::other("proxy requires binary, config, peer, phase, control directory")); }
    let phase = args[3].to_str().ok_or_else(|| io::Error::other("invalid phase"))?; let root = Path::new(&args[4]);
    let reconnect_deadline = Instant::now() + Duration::from_secs(10);
    while root.join("fault.once").exists() && !root.join("fault.resume").exists() {
        if Instant::now() >= reconnect_deadline { return Err(io::Error::new(io::ErrorKind::TimedOut, "fixture reconnect gate deadline")); }
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut agent = Agent(Command::new(&args[0]).arg("--config").arg(&args[1]).args(["agent", "serve", "--peer"]).arg(&args[2]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn()?);
    fs::write(root.join("fault.child"), agent.0.id().to_string())?;
    let mut child_in = agent.0.stdin.take().unwrap(); let mut child_out = agent.0.stdout.take().unwrap();
    let mut input = io::stdin().lock(); let mut output = io::stdout().lock();
    loop {
        let request = Frame::read(&mut input)?;
        if (phase == "partial" && request.has("read_chunk") && request.offset() > 0)
            || (phase == "stage" && request.has("read_chunk") && request.offset() == 0 && std::str::from_utf8(&request.bytes).is_ok_and(|text| text.contains("\"path\":\"payload\"")))
            || (phase == "receiver" && request.has("acknowledge")) { pause(root, &request, &mut agent)?; }
        request.write(&mut child_in)?;
        let mut written = 0;
        if request.has("write_chunk") { let binary = Frame::read(&mut input)?; written = binary.bytes.len(); binary.write(&mut child_in)?; }
        let response = Frame::read(&mut child_out)?;
        let stop = match phase {
            "partial" => written > 0 && response.has("chunk") && std::str::from_utf8(&response.bytes).is_ok_and(|text| text.contains("\"complete\":false")),
            "apply" => request.has("apply") && response.has("applied"),
            "receiver" => request.has("receiver_commit") && response.has("receipt"),
            "ack" => request.has("acknowledge") && (response.has("ack") || response.has("confirmed")),
            "confirm" => request.has("confirm") && response.has("confirmed"),
            _ => false,
        };
        if stop { pause(root, &response, &mut agent)?; }
        response.write(&mut output)?;
        if request.has("read_chunk") && response.has("chunk") { Frame::read(&mut child_out)?.write(&mut output)?; }
    }
}
fn main() { if let Err(error) = run() { eprintln!("fault proxy: {error}"); std::process::exit(1); } }
