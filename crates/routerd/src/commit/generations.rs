//! Immutable snapshots and activation records. Only an authenticated log prefix
//! can be replayed. Detecting replay of a complete old store needs an external anchor.
use super::*;
use anyhow::ensure;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use std::{fs, io::Write, os::unix::fs::PermissionsExt};

const MAX_BYTES: usize = 64 << 20;
const MAX_CHUNK: usize = 16384;
type Digest = [u8; 32];

#[derive(Serialize, Deserialize)]
struct Manifest {
    revision: u64,
    message: Option<String>,
    summary: HistorySummary,
    bytes: usize,
    // Ordered BLAKE3 digests packed without per-byte CBOR integer overhead.
    chunks: ciborium::Value,
}

#[derive(Serialize, Deserialize)]
struct Record {
    version: u8,
    timestamp: u64,
    parent: String,
    active: u64,
    generation: Option<Manifest>,
}

fn encode(value: impl Serialize) -> Result<Vec<u8>> {
    // Fixed field order and BTreeMap keys. Hash the exact stored encoding.
    let mut buf = Vec::new();
    ciborium::into_writer(&value, &mut buf)?;
    Ok(buf)
}

#[derive(Default)]
struct Catalog {
    tip: Digest,
    sequence: u64,
    active: u64,
    entries: BTreeMap<u64, (HistoryEntryInfo, u64)>,
}

impl Catalog {
    fn apply(&mut self, record: Record, digest: Digest) {
        if let Some(m) = record.generation {
            let info = HistoryEntryInfo {
                revision: m.revision,
                timestamp_unix_ms: record.timestamp,
                message: m.message.clone(),
                confirmed: false,
                git_commit: None,
                generation_hash: Some(hex::encode(digest)),
                summary: m.summary.clone(),
            };
            self.entries.insert(m.revision, (info, self.sequence + 1));
        }
        self.active = record.active;
        if let Some((info, _)) = self.entries.get_mut(&self.active) {
            info.confirmed = true;
        }
        self.tip = digest;
        self.sequence += 1;
    }
}

pub(super) struct Store {
    db: Connection,
    key: Digest,
    catalog: Catalog,
}

fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
    Ok(db)
}

fn check_tag(db: &Connection, key: &Digest, tip: &Digest) -> Result<()> {
    let tag: Digest = db.query_row("SELECT tag FROM head WHERE id=1", [], |r| r.get(0))?;
    ensure!(
        blake3::keyed_hash(key, tip) == blake3::Hash::from_bytes(tag),
        "generation authentication failed"
    );
    Ok(())
}

fn unpack(db: &Connection, hash: &[u8]) -> Result<Vec<u8>> {
    let compressed: Vec<u8> = db
        .prepare_cached("SELECT data FROM chunks WHERE hash=?")?
        .query_row([hash], |r| r.get(0))?;
    let data = zstd::bulk::decompress(&compressed, MAX_CHUNK)?;
    ensure!(
        blake3::hash(&data).as_bytes() == hash,
        "corrupt generation chunk"
    );
    Ok(data)
}

impl Store {
    pub(super) fn history(&self) -> Vec<HistoryEntryInfo> {
        self.catalog
            .entries
            .values()
            .map(|(info, _)| info.clone())
            .collect()
    }
    fn create(dir: &Path, initial: &HistoryEntry) -> Result<Self> {
        let parent = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let tmp = tempfile::tempdir_in(parent)?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700))?;
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|e| anyhow::anyhow!("generation key: {e}"))?;
        let mut file = fs::File::create_new(tmp.path().join("manifest.key"))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&key)?;
        file.sync_all()?;
        let path = tmp.path().join("history.db");
        fs::File::create_new(&path)?.set_permissions(fs::Permissions::from_mode(0o600))?;
        let db = connect(&path)?;
        db.execute_batch(
            "CREATE TABLE chunks(hash BLOB PRIMARY KEY, data BLOB NOT NULL);
            CREATE TABLE records(seq INTEGER PRIMARY KEY, data BLOB NOT NULL, mac BLOB NOT NULL);
            CREATE TABLE head(id INTEGER PRIMARY KEY CHECK(id=1), tag BLOB NOT NULL);",
        )?;
        let mut store = Self {
            db,
            key,
            catalog: Catalog::default(),
        };
        store.append(initial, true)?;
        drop(store);
        fs::File::open(tmp.path())?.sync_all()?;
        fs::rename(tmp.path(), dir)?;
        fs::File::open(parent)?.sync_all()?;
        Self::open(dir)
    }

    fn open(dir: &Path) -> Result<Self> {
        let key: Digest = fs::read(dir.join("manifest.key"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid generation key"))?;
        let mut db = connect(&dir.join("history.db"))?;
        let tx = db.transaction()?;
        let mut cat = Catalog::default();
        {
            let mut stmt = tx.prepare("SELECT seq,data,mac FROM records ORDER BY seq")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let seq: u64 = row.get(0)?;
                let bytes = row.get_ref(1)?.as_blob()?;
                // Authenticate before handing untrusted bytes to the CBOR parser.
                let mac: Digest = row.get(2)?;
                ensure!(
                    blake3::keyed_hash(&key, bytes) == blake3::Hash::from_bytes(mac),
                    "invalid record MAC at {seq}"
                );
                let r: Record = ciborium::from_reader(bytes)?;
                ensure!(
                    r.version == 1 && seq == cat.sequence + 1 && r.parent == hex::encode(cat.tip),
                    "broken generation chain at {seq}"
                );
                cat.apply(r, *blake3::hash(bytes).as_bytes());
            }
        }
        check_tag(&tx, &key, &cat.tip)?;
        ensure!(
            cat.entries.contains_key(&cat.active),
            "missing confirmed generation"
        );
        tx.commit()?;
        Ok(Self {
            db,
            key,
            catalog: cat,
        })
    }

    fn load(&self, id: u64) -> Result<HistoryEntry> {
        let (info, seq) = self
            .catalog
            .entries
            .get(&id)
            .context("unknown generation")?;
        let bytes: Vec<u8> =
            self.db
                .query_row("SELECT data FROM records WHERE seq=?", [seq], |r| r.get(0))?;
        let digest = blake3::hash(&bytes).to_hex();
        ensure!(
            info.generation_hash.as_deref() == Some(digest.as_str()),
            "generation digest mismatch"
        );
        let record: Record = ciborium::from_reader(&bytes[..])?;
        let m = record.generation.context("missing generation manifest")?;
        let hashes = m.chunks.as_bytes().context("invalid chunk manifest")?;
        ensure!(
            m.bytes <= MAX_BYTES && hashes.len() % 32 == 0,
            "invalid generation length"
        );
        let mut data = Vec::with_capacity(m.bytes);
        for hash in hashes.as_chunks::<32>().0 {
            let chunk = unpack(&self.db, hash)?;
            ensure!(data.len() + chunk.len() <= m.bytes, "oversized generation");
            data.extend(chunk);
        }
        ensure!(data.len() == m.bytes, "truncated generation");
        let (config, pkl_files): (RouterConfig, BTreeMap<String, String>) =
            ciborium::from_reader(&data[..])?;
        config.validate()?;
        Ok(HistoryEntry {
            revision: id,
            timestamp_unix_ms: info.timestamp_unix_ms,
            message: info.message.clone(),
            confirmed: info.confirmed,
            git_commit: None,
            summary: info.summary.clone(),
            pkl_source: pkl_files
                .get("router.pkl")
                .context("missing router.pkl")?
                .clone(),
            config,
            pkl_files,
        })
    }

    fn append(&mut self, entry: &HistoryEntry, new: bool) -> Result<()> {
        let cat = &self.catalog;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if cat.sequence != 0 {
            check_tag(&tx, &self.key, &cat.tip)?;
        }
        let generation = if new {
            ensure!(
                !cat.entries.contains_key(&entry.revision),
                "duplicate generation"
            );
            let data = encode((&entry.config, &entry.pkl_files))?;
            ensure!(
                data.len() <= MAX_BYTES,
                "configuration bundle exceeds 64 MiB"
            );
            let mut hashes = vec![];
            let mut compressor = zstd::bulk::Compressor::new(3)?;
            for chunk in fastcdc::v2020::FastCDC::new(&data, 1024, 4096, MAX_CHUNK as u32) {
                let part = &data[chunk.offset..chunk.offset + chunk.length];
                let hash = blake3::hash(part);
                hashes.extend_from_slice(hash.as_bytes());
                let exists: bool = tx
                    .prepare_cached("SELECT EXISTS(SELECT 1 FROM chunks WHERE hash=?)")?
                    .query_row([hash.as_bytes()], |r| r.get(0))?;
                if exists {
                    unpack(&tx, hash.as_bytes())?;
                } else {
                    tx.prepare_cached("INSERT INTO chunks VALUES(?,?)")?
                        .execute(params![hash.as_bytes(), compressor.compress(part)?])?;
                }
            }
            Some(Manifest {
                revision: entry.revision,
                message: entry.message.clone(),
                summary: entry.summary.clone(),
                bytes: data.len(),
                chunks: ciborium::Value::Bytes(hashes),
            })
        } else {
            ensure!(
                cat.entries.contains_key(&entry.revision),
                "unknown generation"
            );
            None
        };
        let record = Record {
            version: 1,
            timestamp: if new {
                entry.timestamp_unix_ms
            } else {
                now_unix_ms()
            },
            parent: hex::encode(cat.tip),
            active: if new && !entry.confirmed {
                cat.active
            } else {
                entry.revision
            },
            generation,
        };
        let data = encode(&record)?;
        let digest = *blake3::hash(&data).as_bytes();
        tx.execute(
            "INSERT INTO records VALUES(?,?,?)",
            params![
                cat.sequence + 1,
                data,
                blake3::keyed_hash(&self.key, &data).as_bytes()
            ],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO head VALUES(1,?)",
            [blake3::keyed_hash(&self.key, &digest).as_bytes()],
        )?;
        tx.commit()?;
        self.catalog.apply(record, digest);
        Ok(())
    }
}

impl CommitManager {
    pub(crate) async fn restore_generations(
        dir: PathBuf,
        backend: Arc<dyn DataplaneBackend>,
        config_dir: PathBuf,
    ) -> Result<Self> {
        let (store, entry, next) = tokio::task::spawn_blocking(move || -> Result<_> {
            let store = Store::open(&dir)?;
            let entry = store.load(store.catalog.active)?;
            let next = store
                .catalog
                .entries
                .last_key_value()
                .context("empty history")?
                .0
                + 1;
            Ok((store, entry, next))
        })
        .await??;
        let mut mgr = Self::new(
            entry.config.clone(),
            entry.pkl_source.clone(),
            backend,
            config_dir,
        );
        {
            let mut st = mgr.state.lock().await;
            st.current_revision = entry.revision;
            st.next_revision = next;
            st.running_pkl_files = entry.pkl_files.clone();
            st.history = vec![entry];
        }
        mgr.generations = Some(Arc::new(Mutex::new(store)));
        Ok(mgr)
    }

    pub(crate) async fn initialize_generations(&mut self, dir: PathBuf) -> Result<()> {
        let mut initial = self.state.lock().await.history[0].clone();
        initial.pkl_files = crate::config::collect_pkl_files(&self.allowed_config_dir)?;
        initial
            .pkl_files
            .insert("router.pkl".into(), initial.pkl_source.clone());
        let store = tokio::task::spawn_blocking(move || Store::create(&dir, &initial)).await??;
        self.generations = Some(Arc::new(Mutex::new(store)));
        Ok(())
    }

    pub(super) async fn persist_revision(&self, entry: &HistoryEntry, new: bool) -> Result<()> {
        if let Some(store) = self.generations.clone() {
            let entry = entry.clone();
            tokio::task::spawn_blocking(move || {
                let mut db = store.blocking_lock();
                if !new {
                    db.load(entry.revision)?;
                }
                db.append(&entry, new)
            })
            .await??;
        } else if !new || entry.confirmed {
            crate::recovery::save(self.checkpoint.as_deref(), &entry.config).await?;
        }
        Ok(())
    }

    pub(super) async fn stored_rollback(&self, id: Option<u64>) -> Result<HistoryEntry> {
        let store = self
            .generations
            .clone()
            .context("generation store disabled")?;
        tokio::task::spawn_blocking(move || {
            let db = store.blocking_lock();
            let cat = &db.catalog;
            let id = match id {
                Some(id) => id,
                None => {
                    *cat.entries
                        .range(..cat.active)
                        .rev()
                        .find(|(_, (info, _))| info.confirmed)
                        .context("no previous confirmed generation")?
                        .0
                }
            };
            let entry = db.load(id)?;
            ensure!(entry.confirmed, "cannot restore an unconfirmed generation");
            Ok(entry)
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::MockDataplane;

    fn fixture() -> HistoryEntry {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
        let (config, pkl_source) =
            RouterConfig::load_from_pkl_sync(dir.join("router.pkl"), &dir).unwrap();
        let mut pkl_files = snapshot_pkl_files(&dir, &pkl_source);
        pkl_files.insert("large.pkl".into(), "// repeated Pkl comment\n".repeat(4000));
        HistoryEntry {
            revision: 1,
            timestamp_unix_ms: 1234,
            message: Some("initial".into()),
            confirmed: true,
            git_commit: None,
            summary: HistorySummary::from_config(&config),
            config,
            pkl_source,
            pkl_files,
        }
    }

    #[test]
    fn identical_payload_reuses_chunks_and_replays_activations() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("generations");
        let mut e = fixture();
        let mut store = Store::create(&dir, &e).unwrap();
        let count = |db: &Connection| {
            db.query_row("SELECT count(*) FROM chunks", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        let chunks = count(&store.db);
        assert!(chunks > 1);
        e.revision = 2;
        e.confirmed = false;
        store.append(&e, true).unwrap();
        assert_eq!(store.catalog.active, 1);
        assert!(!store.load(2).unwrap().confirmed);
        store.append(&e, false).unwrap();
        assert_eq!(store.catalog.active, 2);
        let first = store.load(1).unwrap();
        store.append(&first, false).unwrap();
        assert_eq!(count(&store.db), chunks);
        let history = store.history();
        assert_ne!(history[0].generation_hash, history[1].generation_hash);
        drop(store);
        let restored = Store::open(&dir).unwrap();
        assert_eq!(restored.history(), history);
        assert_eq!(restored.catalog.active, 1);
        assert!(restored.load(2).unwrap().confirmed);
        assert_eq!(restored.load(2).unwrap().pkl_files, e.pkl_files);
        assert_eq!(
            fs::metadata(dir.join("manifest.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn rejects_record_edits_truncation_and_replaced_or_missing_keys() {
        let e = fixture();
        for sql in [
            "UPDATE records SET data=x'80' WHERE seq=1",
            "DELETE FROM records WHERE seq=2",
            "UPDATE head SET tag=zeroblob(32)",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("store");
            let mut db = Store::create(&dir, &e).unwrap();
            db.append(&e, false).unwrap();
            db.db.execute(sql, []).unwrap();
            drop(db);
            assert!(Store::open(&dir).is_err(), "{sql}");
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("store");
        drop(Store::create(&dir, &e).unwrap());
        let key = dir.join("manifest.key");
        fs::write(&key, [0; 32]).unwrap();
        assert!(Store::open(&dir).is_err());
        fs::remove_file(key).unwrap();
        assert!(Store::open(&dir).is_err());
    }

    #[test]
    fn corrupt_chunk_rejected_on_load_and_reuse() {
        let tmp = tempfile::tempdir().unwrap();
        let mut e = fixture();
        let mut db = Store::create(&tmp.path().join("store"), &e).unwrap();
        let bad = zstd::bulk::compress(b"different data", 3).unwrap();
        db.db.execute("UPDATE chunks SET data=?", [bad]).unwrap();
        assert!(db.load(1).is_err());
        e.revision = 2;
        assert!(db.append(&e, true).is_err());
        assert_eq!(db.catalog.sequence, 1);
    }

    #[tokio::test]
    async fn failed_persistence_restores_running_config_and_keeps_candidate() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("store");
        let e = fixture();
        let config_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
        let mut mgr = CommitManager::new(
            e.config.clone(),
            e.pkl_source,
            Arc::new(MockDataplane::new()),
            config_dir,
        );
        mgr.initialize_generations(dir.clone()).await.unwrap();
        let mut next = e.config.clone();
        next.routing.asn += 1;
        mgr.stage_config(next).await.unwrap();
        let db = connect(&dir.join("history.db")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail BEFORE INSERT ON records BEGIN SELECT RAISE(ABORT, 'full'); END;",
        )
        .unwrap();
        assert!(mgr.commit(None, None).await.is_err());
        assert!(mgr.candidate().await.is_some());
        assert_eq!(mgr.running().await.1, e.config);
        assert_eq!(Store::open(&dir).unwrap().history().len(), 1);
        db.execute_batch("DROP TRIGGER fail").unwrap();
        assert_eq!(mgr.commit(None, None).await.unwrap().revision, 2);
    }
}
