use super::*;
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};

#[derive(Serialize, Deserialize)]
pub(super) struct State {
    destination: Destination,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    pub roots: BTreeMap<PathBuf, (u64, u64)>,
    #[serde(default)]
    pub tracked: BTreeMap<PathBuf, PathState>,
    // Retain the original journal's array format. Last intent wins on upgrade.
    #[serde(serialize_with = "serialize_actions", deserialize_with = "deserialize_actions")]
    pub actions: BTreeMap<PathBuf, QueuedAction>,
    #[serde(skip)]
    pub ready: BTreeSet<(SystemTime, PathBuf)>,
    #[serde(skip)]
    pub deletes: usize,
}

fn serialize_actions<S: serde::Serializer>(actions: &BTreeMap<PathBuf, QueuedAction>, writer: S) -> Result<S::Ok, S::Error> {
    writer.collect_seq(actions.values())
}

fn deserialize_actions<'de, D: serde::Deserializer<'de>>(reader: D) -> Result<BTreeMap<PathBuf, QueuedAction>, D::Error> {
    Ok(Vec::<QueuedAction>::deserialize(reader)?.into_iter()
        .map(|item| (item.action.path.clone(), item)).collect())
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Delta {
    pub put: Vec<QueuedAction>,
    pub remove: Vec<PathBuf>,
    pub track: Vec<(PathBuf, PathState)>,
    pub forget: Vec<PathBuf>,
}

impl State {
    fn empty(destination: Destination) -> Self {
        Self {
            destination, revision: 0, roots: BTreeMap::new(), tracked: BTreeMap::new(),
            actions: BTreeMap::new(), ready: BTreeSet::new(), deletes: 0,
        }
    }

    pub fn status(&self) -> SyncStatus {
        let now = SystemTime::now();
        SyncStatus {
            pending: self.ready.len(),
            delayed: self.ready.iter().filter(|(at, _)| *at > now).count(),
            tracked: self.tracked.len(),
            failed: self.actions.iter().filter_map(|(path, item)| {
                item.failed.as_ref().map(|message| (path.clone(), message.clone()))
            }).collect(),
        }
    }

    fn remove(&mut self, path: &Path) {
        if let Some(previous) = self.actions.remove(path) {
            self.deletes -= usize::from(previous.deleting());
            if previous.failed.is_none() {
                self.ready.remove(&(previous.ready_at(), previous.action.path));
            }
        }
    }

    fn apply(&mut self, revision: u64, delta: Delta) {
        for path in delta.remove {
            self.remove(&path);
        }
        for mut item in delta.put {
            self.remove(&item.action.path);
            self.deletes += usize::from(item.deleting());
            item.revision = revision;
            if item.failed.is_none() {
                self.ready.insert((item.ready_at(), item.action.path.clone()));
            }
            self.actions.insert(item.action.path.clone(), item);
        }
        for path in delta.forget {
            self.tracked.remove(&path);
        }
        self.tracked.extend(delta.track);
        self.revision = revision;
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn open(directory: &Path, name: &str, write: bool, create: bool) -> io::Result<File> {
    let parent = storage::open_directory(directory)?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).write(write).create(create);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = storage::open_file_nofollow(&parent, name.as_ref(), &options)?.into_std();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file.metadata()?.nlink() != 1 {
            return Err(invalid("sync journal must not be hard-linked"));
        }
    }
    Ok(file)
}

pub(super) fn lock(directory: &Path, create: bool) -> io::Result<File> {
    let file = open(directory, LOCK, create, create)?;
    file.try_lock().map_err(|err| match err {
        fs::TryLockError::WouldBlock => io::Error::new(
            io::ErrorKind::WouldBlock, "another sync process holds the journal",
        ),
        fs::TryLockError::Error(err) => err,
    })?;
    Ok(file)
}

pub(super) fn load(directory: &Path, destination: Destination, writable: bool) -> io::Result<State> {
    if writable {
        let temporary = directory.join(JOURNAL).with_extension("tmp");
        match fs::symlink_metadata(&temporary) {
            Ok(meta) if meta.is_file() => {
                crate::platform::validate_file_type(&meta)?;
                fs::remove_file(temporary)?;
            }
            Ok(_) => return Err(invalid("invalid sync journal staging path")),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    let mut state: State = match open(directory, JOURNAL, false, false) {
        Ok(file) => serde_json::from_reader(BufReader::new(file))
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if directory.join(LOG).try_exists()? {
                return Err(invalid("sync log has no owning checkpoint"));
            }
            return Ok(State::empty(destination));
        }
        Err(err) => return Err(err),
    };
    for (path, item) in &state.actions {
        state.deletes += usize::from(item.deleting());
        if item.failed.is_none() {
            state.ready.insert((item.ready_at(), path.clone()));
        }
    }
    match open(directory, LOG, writable, false) {
        Ok(log) => replay(log, &mut state, writable)?,
        Err(err) if err.kind() == io::ErrorKind::NotFound && state.revision == 0 => {}
        Err(err) => return Err(err),
    }
    if state.destination.identity.is_none() && state.tracked.is_empty() {
        // The old format predates scope identities and has no deletion rights.
        state.destination.identity.clone_from(&destination.identity);
    }
    if state.destination != destination {
        if !state.actions.is_empty() {
            return Err(invalid("pending sync actions belong to a different profile, source or remote destination"));
        }
        state = State::empty(destination);
    }
    Ok(state)
}

// A complete line is one transaction. An incomplete final line was never
// acknowledged. Never skip corruption or a gap in the middle of a journal.
fn replay(log: File, state: &mut State, writable: bool) -> io::Result<()> {
    let mut reader = BufReader::new(log);
    let mut bytes = Vec::new();
    let mut valid = 0;
    loop {
        bytes.clear();
        if reader.read_until(b'\n', &mut bytes)? == 0 {
            break;
        }
        if bytes.pop() != Some(b'\n') {
            if writable {
                reader.get_ref().set_len(valid)?;
                reader.get_ref().sync_all()?;
            }
            break;
        }
        valid += bytes.len() as u64 + 1;
        let Some((hash, json)) = bytes.split_at_checked(64) else {
            return Err(invalid("short sync log record"));
        };
        if hash != format!("{:x}", Sha256::digest(json)).as_bytes() {
            return Err(invalid("sync log checksum mismatch"));
        }
        let (identity, revision, delta): (Option<String>, u64, Delta) = serde_json::from_slice(json)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        if identity != state.destination.identity {
            return Err(invalid("sync log belongs to another profile"));
        }
        if revision <= state.revision {
            continue; // A checkpoint was published before the log was truncated.
        }
        if revision != state.revision + 1 {
            return Err(invalid("missing sync log record"));
        }
        state.apply(revision, delta);
    }
    Ok(())
}

pub(super) struct Journal {
    path: PathBuf,
    log: File,
    records: usize,
    poisoned: bool,
    #[cfg(test)]
    pub fail_after_publish: bool,
}

impl Journal {
    pub fn open(directory: &Path, state: &State) -> io::Result<Self> {
        let path = directory.join(JOURNAL);
        // Create the log durably, including its directory entry. A checkpoint
        // always precedes the first delta, including on legacy journal upgrade.
        storage::write_json(&path, state)?;
        if !directory.join(LOG).try_exists()? {
            storage::write_bytes(&directory.join(LOG), &[])?;
        }
        let log = open(directory, LOG, true, false)?;
        if log.metadata()?.len() != 0 {
            log.set_len(0)?;
            log.sync_all()?;
        }
        Ok(Self {
            path, log, records: 0, poisoned: false,
            #[cfg(test)]
            fail_after_publish: false,
        })
    }

    pub fn check(&self) -> io::Result<()> {
        if self.poisoned {
            Err(io::Error::other("sync journal publication durability is unknown; restart required"))
        } else {
            Ok(())
        }
    }

    pub fn commit(&mut self, state: &mut State, delta: Delta) -> io::Result<()> {
        self.check()?;
        if delta.put.is_empty() && delta.remove.is_empty() && delta.track.is_empty() && delta.forget.is_empty() {
            return Ok(());
        }
        let revision = state.revision.checked_add(1).ok_or_else(|| invalid("sync journal revision overflow"))?;
        let mut line = vec![0; 64];
        serde_json::to_writer(&mut line, &(&state.destination.identity, revision, &delta)).map_err(io::Error::other)?;
        let checksum = Sha256::digest(&line[64..]);
        write!(&mut line[..64], "{checksum:x}")?;
        line.push(b'\n');
        self.poisoned = true;
        self.log.write_all(&line)?;
        self.log.sync_data()?;
        state.apply(revision, delta);
        self.poisoned = false;
        self.records += 1;
        #[cfg(test)]
        if std::mem::take(&mut self.fail_after_publish) {
            self.poisoned = true;
            return storage::write_json_with_sync(&self.path, state, |_| {
                Err(io::Error::other("injected directory sync failure"))
            }).map_err(io::Error::from);
        }
        if self.records >= (state.actions.len() + state.tracked.len()).max(512) {
            self.checkpoint(state)?;
        }
        Ok(())
    }

    pub fn checkpoint(&mut self, state: &State) -> io::Result<()> {
        self.check()?;
        self.poisoned = true;
        storage::write_json(&self.path, state)?;
        self.log.set_len(0)?;
        self.log.seek(SeekFrom::Start(0))?;
        self.log.sync_all()?;
        self.records = 0;
        self.poisoned = false;
        Ok(())
    }
}
