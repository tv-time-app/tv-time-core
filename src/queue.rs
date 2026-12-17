//! Durable per-library scheduler. The engine rechecks the on-disk pieces on
//! every launch. Saved counters are display hints, never evidence of integrity.
use crate::{Job, Meta, Options, Progress, Result, State, engine};
use futures::FutureExt;
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    future::Future,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Weak},
};
use tokio::{
    sync::watch,
    task::{AbortHandle, JoinHandle},
};

tokio::task_local! {
    static WRITERS: Arc<()>;
}

/// Capture on the async worker and hold inside each blocking disk write.
/// A standalone engine run outside the scheduler has no associated guard.
pub(crate) fn writer_guard() -> Option<Arc<()>> {
    WRITERS.try_with(Arc::clone).ok()
}

pub struct Queue {
    db: Connection,
    options: Options,
    entries: Vec<Entry>,
    stopping: Vec<(AbortHandle, Weak<()>)>,
}

struct Entry {
    job: Job,
    progress: Progress,
    worker: Option<Worker>,
}

struct Worker {
    writers: Weak<()>,
    task: JoinHandle<Result<()>>,
    receiver: watch::Receiver<Progress>,
    uploaded_before: u64,
    finished: Option<Result<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Dropping a plain JoinHandle would detach it and keep writing files.
        self.task.abort();
    }
}

fn error(err: impl std::fmt::Display) -> String {
    format!("Download queue: {err}")
}

fn save(db: &Connection, id: i64, state: &State, p: &Progress) -> Result<()> {
    let state = serde_json::to_string(state).map_err(error)?;
    let changed = db
        .execute(
            "UPDATE downloads SET state=?1, done=?2, uploaded=?3 WHERE id=?4",
            params![state, p.done, p.uploaded, id],
        )
        .map_err(error)?;
    if changed == 0 {
        return Err("Download no longer exists.".into());
    }
    Ok(())
}

impl Entry {
    fn latest(&self) -> Progress {
        let Some(w) = &self.worker else {
            return self.progress.clone();
        };
        let mut p = w.receiver.borrow().clone();
        p.uploaded = w.uploaded_before.saturating_add(p.uploaded);
        p.done = if p.verified {
            self.job.total
        } else {
            p.done.min(self.job.total)
        };
        p
    }

    fn set(&mut self, state: State, p: Progress) {
        self.job.done = p.done;
        self.job.state = state;
        self.progress = p;
    }

    fn poll(&mut self, db: &Connection, seed: bool) -> Result<()> {
        let Some(worker) = &mut self.worker else {
            return Ok(());
        };
        // Keep the outcome until the SQLite checkpoint succeeds. A completed
        // JoinHandle cannot be polled a second time after a failed write.
        if worker.finished.is_none() && worker.task.is_finished() {
            // Even a failed or panicked task may have outstanding writes.
            if worker.writers.upgrade().is_some() {
                return Ok(());
            }
            worker.finished = (&mut worker.task).now_or_never().map(|result| {
                result.unwrap_or_else(|_| Err("Transfer task stopped unexpectedly.".into()))
            });
        }
        let finished = worker.finished.clone();
        if finished.is_none() && matches!(worker.receiver.has_changed(), Ok(false)) {
            return Ok(());
        }
        let mut p = self.latest();
        let state = match &finished {
            Some(Err(message)) => State::Failed(message.clone()),
            Some(_) if !p.verified => State::Failed("Transfer ended before verification.".into()),
            _ if p.verified
                && seed
                && self.job.total == self.job.meta.payload_total()
                && finished.is_none() =>
            {
                State::Seeding
            }
            _ if p.verified => State::Completed,
            _ => State::Downloading,
        };
        if finished.is_some() {
            p.speed = 0;
        }
        if self.job.state != state
            || self.job.done != p.done
            || self.progress.uploaded != p.uploaded
        {
            save(db, self.job.id, &state, &p)?;
        }
        self.set(state, p);
        if finished.is_some() {
            self.worker = None;
        }
        Ok(())
    }
}

impl Queue {
    pub fn open(db: &Path) -> Result<Self> {
        if let Some(parent) = db.parent().filter(|path| !path.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(error)?;
        }
        let db = Connection::open(db).map_err(error)?;
        // The potentially large, immutable metadata is written once. Only
        // the small mutable columns change as blocks are downloaded.
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS downloads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hash BLOB UNIQUE NOT NULL,
                priority INTEGER NOT NULL DEFAULT 0,
                done INTEGER NOT NULL DEFAULT 0,
                uploaded INTEGER NOT NULL DEFAULT 0,
                state TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS download_order ON downloads(priority DESC, id);
            CREATE TABLE IF NOT EXISTS download_payloads (
                id INTEGER PRIMARY KEY REFERENCES downloads(id) ON DELETE CASCADE,
                payload BLOB NOT NULL,
                info BLOB NOT NULL,
                pieces BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS download_settings (
                id INTEGER PRIMARY KEY CHECK(id=1), options TEXT NOT NULL
            );",
        )
        .map_err(error)?;
        let raw: Option<String> = db
            .query_row(
                "SELECT options FROM download_settings WHERE id=1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(error)?;
        let options: Options = raw
            .map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(error)?
            .unwrap_or_default();
        let mut entries = Vec::new();
        {
            let mut stmt = db
                .prepare(
                    "SELECT id,payload,priority,done,uploaded,state,info,pieces
                     FROM downloads LEFT JOIN download_payloads USING (id)
                     ORDER BY priority DESC,id",
                )
                .map_err(error)?;
            let mut rows = stmt.query([]).map_err(error)?;
            while let Some(row) = rows.next().map_err(error)? {
                let bytes = row.get_ref(1).map_err(error)?.as_blob().map_err(error)?;
                let mut job: Job = serde_json::from_slice(bytes).map_err(error)?;
                job.meta.info = row.get(6).map_err(error)?;
                let raw = row.get_ref(7).map_err(error)?.as_blob().map_err(error)?;
                let (pieces, trailing) = raw.as_chunks::<20>();
                if !trailing.is_empty() {
                    return Err("Invalid piece hashes in download queue.".into());
                }
                job.meta.pieces = pieces.to_vec();
                job.id = row.get(0).map_err(error)?;
                job.priority = row.get(2).map_err(error)?;
                job.done = row.get(3).map_err(error)?;
                let raw: String = row.get(5).map_err(error)?;
                job.state = match serde_json::from_str::<State>(&raw).map_err(error)? {
                    State::Checking | State::Downloading => State::Queued,
                    State::Seeding | State::Completed
                        if options.seed && job.total == job.meta.payload_total() =>
                    {
                        State::Queued
                    }
                    State::Seeding => State::Completed,
                    other => other,
                };
                let progress = Progress {
                    done: job.done,
                    uploaded: row.get(4).map_err(error)?,
                    verified: job.state == State::Completed,
                    speed: 0,
                };
                entries.push(Entry {
                    job,
                    progress,
                    worker: None,
                });
            }
        }
        Ok(Self {
            db,
            options,
            entries,
            stopping: Vec::new(),
        })
    }

    pub fn add(
        &mut self,
        title: String,
        dir: PathBuf,
        meta: Meta,
        peers: Vec<SocketAddr>,
        mut selected: Vec<usize>,
        tag: String,
    ) -> Result<i64> {
        if self.entries.iter().any(|e| e.job.meta.hash == meta.hash) {
            return Err("This download is already in the queue.".into());
        }
        selected.sort_unstable();
        selected.dedup();
        let total = if selected.is_empty() {
            meta.payload_total()
        } else {
            selected.iter().try_fold(0_u64, |total, &index| {
                let file = meta.files.get(index).ok_or("Unknown file in selection.")?;
                total
                    .checked_add(file.length)
                    .ok_or("File selection is too large.")
            })?
        };
        if total == 0 || total > meta.payload_total() || total > i64::MAX as u64 {
            return Err("Select one or more non-empty files.".into());
        }
        let root = std::path::absolute(dir)
            .map_err(error)?
            .join(data_encoding::HEXLOWER.encode(&meta.hash));
        let mut job = Job {
            id: 0,
            title,
            root,
            meta,
            selected,
            priority: 0,
            done: 0,
            total,
            state: State::Queued,
            tag,
            peers,
        };
        // Binary columns keep the raw info dictionary and SHA-1 hashes
        // compact. Never expand millions of bytes into JSON number arrays.
        let info = std::mem::take(&mut job.meta.info);
        let pieces = std::mem::take(&mut job.meta.pieces);
        let bytes = serde_json::to_vec(&job).map_err(error)?;
        job.meta.info = info;
        job.meta.pieces = pieces;
        let state = serde_json::to_string(&job.state).map_err(error)?;
        let tx = self.db.transaction().map_err(error)?;
        tx.execute(
            "INSERT INTO downloads(hash,state) VALUES(?1,?2)",
            params![job.meta.hash.as_slice(), state],
        )
        .map_err(error)?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO download_payloads(id,payload,info,pieces) VALUES(?1,?2,?3,?4)",
            params![id, bytes, job.meta.info, job.meta.pieces.as_flattened()],
        )
        .map_err(error)?;
        tx.commit().map_err(error)?;
        job.id = id;
        self.entries.push(Entry {
            job,
            progress: Progress::default(),
            worker: None,
        });
        Ok(id)
    }

    /// Highest priority first. Borrow metadata, even for multi-gigabyte jobs.
    pub fn jobs(&self) -> Vec<(&Job, Progress)> {
        self.entries
            .iter()
            .map(|e| (&e.job, e.progress.clone()))
            .collect()
    }

    fn index(&self, id: i64) -> Result<usize> {
        self.entries
            .iter()
            .position(|e| e.job.id == id)
            .ok_or_else(|| "Unknown download.".into())
    }

    fn stop(&mut self, index: usize) {
        if let Some(worker) = self.entries[index].worker.take() {
            // Dropping the worker also closes the progress receiver so the
            // blocking verifier notices cancellation at its next piece.
            self.stopping
                .push((worker.task.abort_handle(), worker.writers.clone()));
        }
    }

    fn transition(&mut self, index: usize, state: State) -> Result<()> {
        let entry = &self.entries[index];
        let mut p = entry.latest();
        p.speed = 0;
        p.verified = state == State::Completed;
        save(&self.db, entry.job.id, &state, &p)?;
        self.stop(index);
        self.entries[index].set(state, p);
        Ok(())
    }

    pub fn pause(&mut self, id: i64) -> Result<()> {
        let index = self.index(id)?;
        self.transition(index, State::Paused)
    }

    pub fn resume(&mut self, id: i64) -> Result<()> {
        let index = self.index(id)?;
        if matches!(
            self.entries[index].job.state,
            State::Paused | State::Failed(_)
        ) {
            self.transition(index, State::Queued)?;
        }
        Ok(())
    }

    /// Re-run the engine's piece checks, fetching only missing or corrupt data.
    pub fn reverify(&mut self, id: i64) -> Result<()> {
        let index = self.index(id)?;
        self.transition(index, State::Queued)
    }

    /// Remove queue state only. Existing files are available to a later re-add.
    pub fn remove(&mut self, id: i64) -> Result<()> {
        let index = self.index(id)?;
        self.db
            .execute("DELETE FROM downloads WHERE id=?1", [id])
            .map_err(error)?;
        self.stop(index);
        self.entries.remove(index);
        Ok(())
    }

    pub fn prioritize(&mut self, id: i64) -> Result<()> {
        let index = self.index(id)?;
        let priority = self.entries[0]
            .job
            .priority
            .checked_add(1)
            .ok_or("Priority limit reached.")?;
        self.db
            .execute(
                "UPDATE downloads SET priority=?1 WHERE id=?2",
                params![priority, id],
            )
            .map_err(error)?;
        self.entries[index].job.priority = priority;
        self.entries[..=index].rotate_right(1);
        Ok(())
    }

    pub fn options(&self) -> Options {
        self.options.clone()
    }

    pub fn configure(&mut self, opts: Options) -> Result<()> {
        if opts.download_bps == self.options.download_bps
            && opts.upload_bps == self.options.upload_bps
            && opts.seed == self.options.seed
        {
            return Ok(());
        }
        // Running tasks own a snapshot of the limits. Restart them with the
        // new settings, preserving explicitly paused and failed downloads.
        let tx = self.db.transaction().map_err(error)?;
        let mut updates = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            if e.worker.is_some()
                || (e.job.state == State::Completed
                    && e.job.total == e.job.meta.payload_total()
                    && opts.seed
                    && !self.options.seed)
            {
                let mut p = e.latest();
                p.speed = 0;
                p.verified &= !opts.seed || e.job.total != e.job.meta.payload_total();
                let state = if p.verified {
                    State::Completed
                } else {
                    State::Queued
                };
                save(&tx, e.job.id, &state, &p)?;
                updates.push((i, state, p));
            }
        }
        let raw = serde_json::to_string(&opts).map_err(error)?;
        tx.execute(
            "INSERT OR REPLACE INTO download_settings(id,options) VALUES(1,?1)",
            [raw],
        )
        .map_err(error)?;
        tx.commit().map_err(error)?;
        self.options = opts;
        for (i, state, p) in updates {
            self.stop(i);
            self.entries[i].set(state, p);
        }
        Ok(())
    }

    pub fn tick(&mut self) -> Result<()> {
        self.tick_with(engine::run)
    }

    fn tick_with<Fut>(
        &mut self,
        start: impl FnOnce(Job, Options, watch::Sender<Progress>) -> Fut,
    ) -> Result<()>
    where
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        for e in &mut self.entries {
            e.poll(&self.db, self.options.seed)?;
        }
        self.stopping
            .retain(|(task, writers)| !task.is_finished() || writers.upgrade().is_some());
        // A newly promoted download can take the slot away from a running
        // transfer. Seeders no longer occupy that slot after verification.
        let Some(next) = self.entries.iter().position(|e| {
            matches!(
                e.job.state,
                State::Queued | State::Checking | State::Downloading
            )
        }) else {
            return Ok(());
        };
        if self.entries[next].worker.is_some() {
            return Ok(());
        }
        if let Some(i) = self
            .entries
            .iter()
            .position(|e| matches!(e.job.state, State::Checking | State::Downloading))
        {
            self.transition(i, State::Queued)?;
        }
        // Abort is asynchronous. Never overlap writes when a paused or
        // cancelled hash is immediately resumed or added again.
        if !self.stopping.is_empty() {
            return Ok(());
        }
        let runtime = tokio::runtime::Handle::try_current().map_err(error)?;
        let e = &mut self.entries[next];
        save(&self.db, e.job.id, &State::Checking, &e.progress)?;
        e.job.state = State::Checking;
        let (sender, receiver) = watch::channel(Progress {
            done: e.job.done,
            ..Progress::default()
        });
        let token = Arc::new(());
        let writers = Arc::downgrade(&token);
        let future = start(e.job.clone(), self.options.clone(), sender);
        let task = runtime.spawn(WRITERS.scope(token, future));
        e.worker = Some(Worker {
            writers,
            task,
            receiver,
            uploaded_before: e.progress.uploaded,
            finished: None,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{File, storage};
    use sha1::{Digest, Sha1};
    use std::{fs, future::pending};
    use tokio::time::{Duration, sleep, timeout};

    fn fixture(root: &Path) -> Queue {
        Queue::open(&root.join("state/queue.sqlite")).unwrap()
    }

    fn add(q: &mut Queue, root: &Path, n: u8, selected: Vec<usize>) -> Result<i64> {
        let meta = Meta {
            v2: None,
            hash: [n; 20],
            name: "Sample".into(),
            total: 5,
            files: vec![
                File {
                    path: "one".into(),
                    offset: 0,
                    length: 2,
                },
                File {
                    path: "two".into(),
                    offset: 2,
                    length: 3,
                },
            ],
            piece_length: 5,
            pieces: vec![Sha1::digest(b"hello").into()],
            info: vec![0, 128, 255],
            private: true,
            trackers: vec![],
        };
        q.add(
            "Test".into(),
            root.to_owned(),
            meta,
            vec![],
            selected,
            format!("episode-{n}"),
        )
    }

    async fn partial(_: Job, _: Options, tx: watch::Sender<Progress>) -> Result<()> {
        tx.send_replace(Progress {
            done: 2,
            uploaded: 8,
            speed: 100,
            verified: false,
        });
        pending().await
    }

    #[test]
    fn queue_recovers_order_state_and_selection_without_deleting_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut q = fixture(dir);
        let a = add(&mut q, dir, 1, vec![]).unwrap();
        assert!(add(&mut q, dir, 1, vec![0]).is_err());
        assert!(add(&mut q, dir, 2, vec![2]).is_err());
        let b = add(&mut q, dir, 2, vec![1, 1]).unwrap();
        q.pause(a).unwrap();
        q.prioritize(b).unwrap();
        q.configure(Options {
            download_bps: 123,
            upload_bps: 456,
            seed: true,
        })
        .unwrap();
        drop(q);
        let mut q = fixture(dir);
        assert_eq!(q.options().download_bps, 123);
        assert_eq!(q.options().upload_bps, 456);
        assert!(q.options().seed);
        let jobs = q.jobs();
        assert_eq!(jobs[1].0.state, State::Paused);
        assert_eq!(jobs[1].0.total, 5);
        let job = jobs[0].0;
        assert_eq!(job.id, b);
        assert_eq!(job.tag, "episode-2");
        assert_eq!(job.root, dir.join("02".repeat(20)));
        assert_eq!(job.selected, vec![1]);
        assert_eq!(job.total, 3);
        assert_eq!(job.meta.info, [0, 128, 255]);
        storage::write_piece(&job.root, &job.meta, 0, b"hello", &job.selected).unwrap();
        let file = job.root.join("two");
        q.remove(b).unwrap();
        drop(q);
        let mut q = fixture(dir);
        assert_eq!(q.jobs().len(), 1);
        assert_eq!(fs::read(file).unwrap(), b"llo");
        assert!(q.resume(b).is_err());
        assert!(add(&mut q, dir, 2, vec![1]).unwrap() > b);
    }

    #[tokio::test]
    async fn promotion_preempts_and_restart_rechecks_interrupted_jobs() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut q = fixture(dir);
        let a = add(&mut q, dir, 1, vec![]).unwrap();
        let b = add(&mut q, dir, 2, vec![]).unwrap();
        q.tick_with(partial).unwrap();
        tokio::task::yield_now().await;
        q.tick_with(partial).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Downloading);
        q.prioritize(b).unwrap();
        q.tick_with(partial).unwrap();
        tokio::task::yield_now().await;
        q.tick_with(partial).unwrap();
        tokio::task::yield_now().await;
        q.tick_with(partial).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Downloading);
        assert_eq!(q.jobs()[1].0.state, State::Queued);
        q.pause(b).unwrap();
        assert_eq!(q.jobs()[0].1.speed, 0);
        q.resume(b).unwrap();
        tokio::task::yield_now().await;
        q.tick_with(partial).unwrap();
        tokio::task::yield_now().await;
        q.tick_with(partial).unwrap();
        q.pause(a).unwrap();
        drop(q);
        let q = fixture(dir);
        let jobs = q.jobs();
        assert_eq!(jobs[0].0.id, b);
        assert_eq!(jobs[0].0.state, State::Queued);
        assert_eq!(jobs[0].0.done, 2);
        assert_eq!(jobs[0].1.uploaded, 16);
        assert_eq!(jobs[0].1.speed, 0);
        assert_eq!(jobs[1].0.state, State::Paused);
    }

    #[tokio::test]
    async fn verification_frees_the_slot_and_seeders_recover() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut q = fixture(dir);
        add(&mut q, dir, 1, vec![]).unwrap();
        add(&mut q, dir, 2, vec![]).unwrap();
        q.configure(Options {
            seed: true,
            ..Options::default()
        })
        .unwrap();
        q.tick_with(|_, _, tx| async move {
            tx.send_modify(|p| {
                p.done = 5;
                p.verified = true;
            });
            pending().await
        })
        .unwrap();
        tokio::task::yield_now().await;
        q.tick_with(partial).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Seeding);
        assert!(q.jobs()[0].1.verified);
        assert_eq!(q.jobs()[1].0.state, State::Checking);
        drop(q);
        let mut q = fixture(dir);
        assert!(
            q.jobs()
                .iter()
                .all(|(j, p)| j.state == State::Queued && !p.verified)
        );
        q.tick_with(|_, _, tx| async move {
            tx.send_modify(|p| {
                p.done = 5;
                p.verified = true;
            });
            pending().await
        })
        .unwrap();
        tokio::task::yield_now().await;
        q.configure(Options::default()).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Completed);
        assert_eq!(q.jobs()[1].0.state, State::Queued);
    }

    #[tokio::test]
    async fn engine_rechecks_local_selection_without_network() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut q = fixture(dir);
        let id = add(&mut q, dir, 1, vec![1]).unwrap();
        let job = q.jobs()[0].0;
        storage::write_piece(&job.root, &job.meta, 0, b"hello", &job.selected).unwrap();
        // A partial selection cannot seed the entire torrent. It should
        // remain completed on restart even with the global seed option on.
        q.configure(Options {
            seed: true,
            ..Options::default()
        })
        .unwrap();
        for _ in 0..2 {
            assert!(!q.jobs()[0].1.verified);
            timeout(Duration::from_secs(5), async {
                loop {
                    q.tick().unwrap();
                    if q.jobs()[0].0.state == State::Completed {
                        break;
                    }
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            drop(q);
            q = fixture(dir);
            assert_eq!(q.jobs()[0].0.state, State::Completed);
            assert_eq!(q.jobs()[0].0.done, 3);
            assert!(q.jobs()[0].1.verified);
            q.reverify(id).unwrap();
        }
    }

    #[tokio::test]
    async fn failed_transfer_does_not_loop_and_resume_retries() {
        let tmp = tempfile::tempdir().unwrap();
        let mut q = fixture(tmp.path());
        let id = add(&mut q, tmp.path(), 1, vec![]).unwrap();
        q.tick_with(|_, _, _| async { Err("Unavailable".to_owned()) })
            .unwrap();
        tokio::task::yield_now().await;
        q.tick_with(partial).unwrap();
        drop(q);
        let mut q = fixture(tmp.path());
        q.tick_with(partial).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Failed("Unavailable".into()));
        q.resume(id).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Queued);
    }

    #[tokio::test]
    async fn cancelling_a_live_worker_closes_progress_and_allows_readding() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut q = fixture(dir);
        let id = add(&mut q, dir, 1, vec![]).unwrap();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        q.tick_with(|_, _, tx| async move {
            sender.send(tx).unwrap();
            pending().await
        })
        .unwrap();
        let progress = receiver.await.unwrap();
        assert!(!progress.is_closed());
        q.remove(id).unwrap();
        assert!(progress.is_closed());
        add(&mut q, dir, 1, vec![]).unwrap();
        q.tick_with(partial).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Queued);
        tokio::task::yield_now().await;
        q.tick_with(partial).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Checking);
    }

    #[tokio::test]
    async fn sqlite_write_failure_preserves_worker_result_for_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let mut q = fixture(tmp.path());
        add(&mut q, tmp.path(), 1, vec![]).unwrap();
        q.tick_with(|_, _, tx| async move {
            tx.send_modify(|p| {
                p.done = 5;
                p.verified = true;
            });
            Ok(())
        })
        .unwrap();
        tokio::task::yield_now().await;
        q.db.execute_batch("PRAGMA query_only=ON").unwrap();
        assert!(q.tick_with(partial).is_err());
        assert_eq!(q.jobs()[0].0.state, State::Checking);
        q.db.execute_batch("PRAGMA query_only=OFF").unwrap();
        q.tick_with(partial).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Completed);
        drop(q);
        let q = fixture(tmp.path());
        assert_eq!(q.jobs()[0].0.state, State::Completed);
    }

    #[tokio::test]
    async fn cancellation_waits_for_in_flight_disk_write_before_selection_changes() {
        use tokio::sync::oneshot;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut q = fixture(dir);
        let id = add(&mut q, dir, 1, vec![0]).unwrap();
        let (ready, started) = oneshot::channel();
        let (release, hold) = oneshot::channel();
        let (finished, completed) = oneshot::channel();
        q.tick_with(|job, _, _| async move {
            let guard = writer_guard().unwrap();
            tokio::task::spawn_blocking(move || {
                let _guard = guard;
                ready.send(()).unwrap();
                hold.blocking_recv().unwrap();
                storage::write_piece(&job.root, &job.meta, 0, b"hello", &job.selected).unwrap();
                drop(_guard);
                finished.send(()).unwrap();
            })
            .await
            .unwrap();
            Ok(())
        })
        .unwrap();
        started.await.unwrap();
        q.remove(id).unwrap();
        add(&mut q, dir, 1, vec![1]).unwrap();
        tokio::task::yield_now().await;
        assert!(q.stopping[0].0.is_finished());
        q.tick_with(partial).unwrap();
        assert_eq!(q.jobs()[0].0.state, State::Queued);
        release.send(()).unwrap();
        completed.await.unwrap();
        q.tick_with(partial).unwrap();
        let job = q.jobs()[0].0;
        assert_eq!(job.state, State::Checking);
        assert_eq!(job.selected, vec![1]);
        assert_eq!(fs::read(job.root.join("one")).unwrap(), b"he");
        assert!(writer_guard().is_none());
    }
}
