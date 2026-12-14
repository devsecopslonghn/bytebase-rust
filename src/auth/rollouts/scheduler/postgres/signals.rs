//! Each replica listens independently of the connections that persist task results.
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::oneshot;
use tokio_postgres::{AsyncMessage, Config, NoTls};

type Key = (String, i64);

#[derive(Default)]
struct State {
    ready: bool,
    active: HashMap<Key, oneshot::Sender<()>>,
}

#[derive(Default)]
pub(super) struct Signals(Mutex<State>);

fn task_key(payload: &str) -> Option<Key> {
    let event = crate::auth::rollouts::stored("bytebase.store.Signal", payload).ok()?;
    if event["type"] != "CANCEL_TASK_RUN" {
        return None;
    }
    Some((
        event["project"].as_str()?.to_owned(),
        event["uid"].as_str()?.parse().ok()?,
    ))
}

impl Signals {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    // Register before committing the claim. Prune a dropped receiver on
    // every registration so a failed claim cannot accumulate stale entries.
    pub(super) fn register(&self, project: &str, id: i64) -> Option<oneshot::Receiver<()>> {
        let mut state = self.state();
        if !state.ready {
            return None;
        }
        state.active.retain(|_, sender| !sender.is_closed());
        let (sender, receiver) = oneshot::channel();
        state.active.insert((project.to_owned(), id), sender);
        Some(receiver)
    }

    fn dispatch(&self, payload: &str) {
        if let Some(key) = task_key(payload)
            && let Some(sender) = self.state().active.remove(&key)
        {
            let _ = sender.send(());
        }
    }

    pub(super) async fn listen(&self, config: &Config) {
        loop {
            if let Ok((client, mut conn)) = config.connect(NoTls).await {
                let subscribe = async {
                    if client.batch_execute("LISTEN bytebase_signal").await.is_ok() {
                        self.state().ready = true;
                        std::future::pending::<()>().await;
                    }
                };
                let receive = async {
                    while let Some(Ok(msg)) = std::future::poll_fn(|cx| conn.poll_message(cx)).await
                    {
                        if let AsyncMessage::Notification(note) = msg {
                            self.dispatch(note.payload());
                        }
                    }
                };
                tokio::select! {
                    _ = subscribe => {},
                    _ = receive => {},
                }
            }
            // Preserve registered runs across reconnects. A missing
            // notification connection is not a task cancellation.
            self.state().ready = false;
            eprintln!("PostgreSQL signal listener disconnected, retrying");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_signals_match_64_bit_ids_and_ignore_other_runs() {
        let listener = Signals::default();
        assert!(listener.register("a", 1).is_none());
        listener.state().ready = true;
        let mut first = listener.register("a", 9007199254740993).unwrap();
        let mut second = listener.register("b", 9007199254740993).unwrap();
        for payload in [
            "!",
            r#"{"type":1,"project":"a","uid":"9007199254740993"}"#,
            r#"{"type":2,"project":"a","uid":9007199254740992}"#,
            r#"{"type":2,"project":"a","uid":9007199254740993,"approvalInputVersion":"bad"}"#,
        ] {
            listener.dispatch(payload);
        }
        assert_eq!(first.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        listener.dispatch(r#"{"type":2,"project":"a","uid":9007199254740993}"#);
        assert_eq!(first.try_recv(), Ok(()));
        assert_eq!(second.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        listener.dispatch(r#"{"type":"CANCEL_TASK_RUN","project":"b","uid":"9007199254740993"}"#);
        assert_eq!(second.try_recv(), Ok(()));
    }
}
