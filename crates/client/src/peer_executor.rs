use crate::{Error, Result};
use std::{
    sync::{mpsc, Arc, Mutex},
    thread,
};

const MIN_WORKERS: usize = 3;
const MAX_WORKERS: usize = 32;
const WORKER_STACK_BYTES: usize = 512 * 1024;

type Job = Box<dyn FnOnce() + Send>;

/// Runs peer requests while the caller handles one peer inline. Jobs may own
/// detached HTTP state, a transport permit gate, and request data. They must
/// never capture a DTFS `Client` or this executor because dropping either can
/// join workers.
pub(super) struct PeerReadExecutor {
    queue: Option<mpsc::SyncSender<Job>>,
    workers: Vec<thread::JoinHandle<()>>,
    /// Read by the unit tests to derive expected parallelism.
    #[allow(dead_code)]
    pub(super) worker_count: usize,
    #[allow(dead_code)]
    pub(super) queue_depth: usize,
}

impl PeerReadExecutor {
    /// Peer reads fan out with the session's inflight budget instead of a
    /// fixed three workers (bounded to keep thread count sane).
    pub(super) fn new(max_inflight: usize) -> Result<Self> {
        let worker_count = max_inflight.clamp(MIN_WORKERS, MAX_WORKERS);
        let queue_depth = worker_count.saturating_mul(2).max(4);
        let (queue, work) = mpsc::sync_channel::<Job>(queue_depth);
        let work = Arc::new(Mutex::new(work));
        let mut executor = Self {
            queue: Some(queue),
            workers: Vec::with_capacity(worker_count),
            worker_count,
            queue_depth,
        };
        for index in 0..worker_count {
            let work = Arc::clone(&work);
            let worker = thread::Builder::new()
                .name(format!("dtfs-peer-read-{index}"))
                .stack_size(WORKER_STACK_BYTES)
                .spawn(move || loop {
                    let job = {
                        let Ok(work) = work.lock() else { return };
                        let Ok(job) = work.recv() else { return };
                        job
                    };
                    job();
                })
                .map_err(|error| {
                    Error::new(
                        error.raw_os_error().unwrap_or(libc::EAGAIN),
                        format!("start peer read worker: {error}"),
                    )
                })?;
            executor.workers.push(worker);
        }
        Ok(executor)
    }

    pub(super) fn submit<T: Send + 'static>(
        &self,
        task: impl FnOnce() -> T + Send + 'static,
    ) -> mpsc::Receiver<T> {
        let (done, result) = mpsc::sync_channel(1);
        let job: Job = Box::new(move || {
            let _ = done.send(task());
        });
        match self
            .queue
            .as_ref()
            .expect("executor owns its queue")
            .try_send(job)
        {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(job) | mpsc::TrySendError::Disconnected(job)) => job(),
        }
        result
    }
}

impl Drop for PeerReadExecutor {
    fn drop(&mut self) {
        drop(self.queue.take());
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashSet, time::Duration};

    const TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn parallel_workers_and_bounded_inline_fallback() {
        let executor = PeerReadExecutor::new(6).unwrap();
        let workers_count = executor.worker_count;
        let caller = thread::current().id();
        let (started, running) = mpsc::channel();
        let mut blocked = Vec::new();
        let mut workers = HashSet::new();
        for _ in 0..workers_count {
            let started = started.clone();
            let (release, wait) = mpsc::channel();
            let result = executor.submit(move || {
                let worker = thread::current().id();
                started.send(worker).unwrap();
                let _ = wait.recv_timeout(TIMEOUT);
                worker
            });
            blocked.push((release, result));
            workers.insert(running.recv_timeout(TIMEOUT).unwrap());
        }
        assert_eq!(workers.len(), workers_count);
        assert!(!workers.contains(&caller));

        let queued: Vec<_> = (0..executor.queue_depth)
            .map(|_| executor.submit(|| thread::current().id()))
            .collect();
        assert!(queued
            .iter()
            .all(|result| result.try_recv() == Err(mpsc::TryRecvError::Empty)));
        let inline = executor.submit(|| thread::current().id());
        assert_eq!(inline.try_recv().unwrap(), caller);
        assert_eq!(inline.try_recv(), Err(mpsc::TryRecvError::Disconnected));

        for (release, result) in blocked {
            release.send(()).unwrap();
            assert!(workers.contains(&result.recv_timeout(TIMEOUT).unwrap()));
        }
        for result in queued {
            assert!(workers.contains(&result.recv_timeout(TIMEOUT).unwrap()));
            assert_eq!(
                result.recv_timeout(TIMEOUT),
                Err(mpsc::RecvTimeoutError::Disconnected)
            );
        }
    }

    #[test]
    fn shutdown_drains_and_joins() {
        let executor = PeerReadExecutor::new(6).unwrap();
        let caller = thread::current().id();
        let (release, wait) = mpsc::channel();
        let first = executor.submit(move || {
            wait.recv().unwrap();
            thread::current().id()
        });
        let queue_depth = executor.queue_depth;
        let queued: Vec<_> = (0..queue_depth - 1)
            .map(|_| executor.submit(|| thread::current().id()))
            .collect();

        let (closed, shutdown_done) = mpsc::channel();
        let shutdown = thread::spawn(move || {
            drop(executor);
            closed.send(()).unwrap();
        });
        let closed_before_release = shutdown_done.recv_timeout(Duration::from_millis(50));
        release.send(()).unwrap();
        shutdown.join().unwrap();
        assert_eq!(closed_before_release, Err(mpsc::RecvTimeoutError::Timeout));
        assert_ne!(first.try_recv().unwrap(), caller);
        for result in queued {
            assert_ne!(result.try_recv().unwrap(), caller);
        }
    }
}
