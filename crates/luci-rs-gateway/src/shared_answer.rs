//! One question for all who want to know the same.
//!
//! For what anybody may ask: however many do, one question is on its way. It
//! goes on when nobody waits for it any more, else those who ask and leave
//! would start one after the other.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// How long an answer, or the lack of one, serves those who ask next.
const FRESH: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct Question<T> {
    running: bool,
    /// The last answer and when it came; `None` in it when the question ended
    /// without one.
    last: Option<(Instant, Option<T>)>,
}

#[derive(Debug)]
pub struct SharedAnswer<T>(Arc<watch::Sender<Question<T>>>);

impl<T> Default for SharedAnswer<T> {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(Question {
            running: false,
            last: None,
        })))
    }
}

impl<T: Clone + Send + Sync + 'static> SharedAnswer<T> {
    /// Waits at most `wait` for the answer; `None` when there is none by then.
    /// `ask` is called only when no question runs or has just been answered.
    pub async fn get<F, R>(&self, wait: Duration, ask: F) -> Option<T>
    where
        F: FnOnce() -> R,
        R: Future<Output = T> + Send + 'static,
    {
        let mut start = false;
        self.0.send_if_modified(|q| {
            let fresh = q.last.as_ref().is_some_and(|(at, _)| at.elapsed() < FRESH);
            if !q.running && !fresh {
                q.running = true;
                start = true;
            }
            false
        });
        if start {
            let to = Arc::clone(&self.0);
            // In a task of its own, so that its end is seen even if it panics.
            let asked = tokio::spawn(ask());
            tokio::spawn(async move {
                let answer = asked.await.ok();
                to.send_modify(|q| {
                    q.running = false;
                    q.last = Some((Instant::now(), answer));
                });
            });
        }
        let mut question = self.0.subscribe();
        let answered = tokio::time::timeout(wait, question.wait_for(|q| !q.running)).await;
        let question = answered.ok()?.ok()?;
        let (_, answer) = question.last.as_ref()?;
        answer.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SHORT: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(5);

    #[tokio::test(start_paused = true)]
    async fn all_share_one_question_and_an_answer_is_soon_old() {
        let answer = Arc::new(SharedAnswer::default());
        let asked = Arc::new(AtomicUsize::new(0));
        let ask = |wait| {
            let (answer, asked) = (Arc::clone(&answer), Arc::clone(&asked));
            tokio::spawn(async move {
                let question = || async move {
                    let n = asked.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    n
                };
                answer.get(wait, question).await
            })
        };
        // The one who asks first does not wait for the end of it.
        let first = ask(SHORT);
        let others: Vec<_> = (0..50).map(|_| ask(LONG)).collect();
        assert_eq!(first.await.unwrap(), None);
        for other in others {
            assert_eq!(other.await.unwrap(), Some(0));
        }
        tokio::time::advance(FRESH / 2).await;
        assert_eq!(ask(SHORT).await.unwrap(), Some(0));
        tokio::time::advance(FRESH / 2).await;
        assert_eq!(ask(LONG).await.unwrap(), Some(1));
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_question_that_dies_does_not_block_the_next_one() {
        let answer = SharedAnswer::default();
        let died = answer.get(LONG, || async { panic!("a panic of this test") });
        assert_eq!(died.await, None);
        tokio::time::advance(FRESH).await;
        assert_eq!(answer.get(LONG, || async { true }).await, Some(true));
    }
}
