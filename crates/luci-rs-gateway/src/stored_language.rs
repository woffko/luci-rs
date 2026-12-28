//! The language that is set in LuCI (`luci.main.lang`).
//!
//! Anybody may ask for it, because the log-in page needs it. One request to
//! the broker therefore answers all who ask at the same time, and it goes on
//! when nobody waits any more: a request that is given up keeps its place in
//! the broker until it is answered there, and many of them would take the
//! places of the commands of a session.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// How long an answer, or the lack of one, serves those who ask next.
const FRESH: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct Reading {
    running: bool,
    at: Option<Instant>,
    setting: Option<String>,
    known: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    /// The setting; `None` when it could not be read in time.
    pub setting: Option<String>,
    /// The setting, or else the one from the last time it could be read.
    pub known: Option<String>,
}

#[derive(Debug, Default)]
pub struct StoredLanguage(Arc<watch::Sender<Reading>>);

impl StoredLanguage {
    /// Waits at most `wait` for the setting. `read` is called only when no
    /// other reading runs or has just ended.
    pub async fn get<F, R>(&self, wait: Duration, read: F) -> Answer
    where
        F: FnOnce() -> R,
        R: Future<Output = Option<String>> + Send + 'static,
    {
        let mut start = false;
        self.0.send_if_modified(|r| {
            if !r.running && !r.at.is_some_and(|at| at.elapsed() < FRESH) {
                r.running = true;
                start = true;
            }
            false
        });
        if start {
            let to = Arc::clone(&self.0);
            // In a task of its own, so that its end is seen even if it panics.
            let read = tokio::spawn(read());
            tokio::spawn(async move {
                let setting = read.await.ok().flatten();
                to.send_modify(|r| {
                    r.running = false;
                    r.at = Some(Instant::now());
                    if setting.is_some() {
                        r.known.clone_from(&setting);
                    }
                    r.setting = setting;
                });
            });
        }
        let mut reading = self.0.subscribe();
        let setting = tokio::time::timeout(wait, reading.wait_for(|r| !r.running))
            .await
            .ok()
            .and_then(|r| r.ok()?.setting.clone());
        let known = setting.clone().or_else(|| self.0.borrow().known.clone());
        Answer { setting, known }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SHORT: Duration = Duration::from_millis(20);
    const LONG: Duration = Duration::from_secs(5);

    fn answer(setting: Option<&str>, known: Option<&str>) -> Answer {
        Answer {
            setting: setting.map(str::to_owned),
            known: known.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn all_who_ask_share_one_reading_that_outlives_their_patience() {
        let stored = Arc::new(StoredLanguage::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let ask = |wait| {
            let (stored, calls) = (Arc::clone(&stored), Arc::clone(&calls));
            async move {
                stored
                    .get(wait, || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        Some("ru".to_owned())
                    })
                    .await
            }
        };
        let impatient: Vec<_> = (0..50).map(|_| tokio::spawn(ask(SHORT))).collect();
        let patient: Vec<_> = (0..50).map(|_| tokio::spawn(ask(LONG))).collect();
        for task in impatient {
            assert_eq!(task.await.unwrap(), answer(None, None));
        }
        for task in patient {
            assert_eq!(task.await.unwrap(), answer(Some("ru"), Some("ru")));
        }
        // The answer serves whoever comes right after it.
        assert_eq!(ask(SHORT).await, answer(Some("ru"), Some("ru")));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failure_is_told_and_the_last_setting_stays_known() {
        let stored = StoredLanguage::default();
        let get = |setting: Option<&'static str>| {
            stored.get(LONG, move || async move { setting.map(str::to_owned) })
        };
        let age = || {
            stored.0.send_modify(|r| r.at = None);
        };
        assert_eq!(get(None).await, answer(None, None));
        // Not asked again at once.
        assert_eq!(get(Some("ru")).await, answer(None, None));
        age();
        assert_eq!(get(Some("ru")).await, answer(Some("ru"), Some("ru")));
        age();
        assert_eq!(get(None).await, answer(None, Some("ru")));
        age();
        assert_eq!(get(Some("auto")).await, answer(Some("auto"), Some("auto")));
    }

    #[tokio::test]
    async fn a_reading_that_dies_does_not_block_the_next_one() {
        let stored = StoredLanguage::default();
        let died = stored
            .get(LONG, || async { panic!("a panic of this test") })
            .await;
        assert_eq!(died, answer(None, None));
        stored.0.send_modify(|r| r.at = None);
        let next = stored.get(LONG, || async { Some("de".to_owned()) }).await;
        assert_eq!(next, answer(Some("de"), Some("de")));
    }
}
