//! Each replica listens independently of the connections that persist task results.
use crate::store::metadata_connection::Pool;
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::oneshot;
use tokio_postgres::AsyncMessage;

#[derive(Hash, Eq, PartialEq)]
enum Key {
    Task(String, i64),
    PlanCheck(String, i64, i64),
}

#[derive(Default)]
struct State {
    ready: bool,
    active: HashMap<Key, oneshot::Sender<()>>,
}

impl State {
    fn register(&mut self, key: Key) -> oneshot::Receiver<()> {
        self.active.retain(|_, sender| !sender.is_closed());
        let (sender, receiver) = oneshot::channel();
        self.active.insert(key, sender);
        receiver
    }
}

#[derive(Default)]
pub(super) struct Signals(Mutex<State>);

fn signal_key(payload: &str) -> Option<Key> {
    let event = crate::store::metadata_json::decode("bytebase.store.Signal", payload).ok()?;
    let event = serde_json::to_value(event).ok()?;
    let project = event["project"].as_str()?.to_owned();
    let uid = event["uid"].as_str()?.parse().ok()?;
    match event["type"].as_str()? {
        "CANCEL_TASK_RUN" => Some(Key::Task(project, uid)),
        "CANCEL_PLAN_CHECK_RUN" => {
            let version = event["approvalInputVersion"]
                .as_str()
                .unwrap_or("0")
                .parse()
                .ok()?;
            Some(Key::PlanCheck(project, uid, version))
        }
        _ => None,
    }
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
        Some(state.register(Key::Task(project.to_owned(), id)))
    }

    pub(super) fn register_check(
        &self,
        project: &str,
        id: i64,
        version: i64,
    ) -> oneshot::Receiver<()> {
        self.state()
            .register(Key::PlanCheck(project.to_owned(), id, version))
    }

    pub(super) fn cancel_check(&self, project: &str, id: i64, version: i64) {
        self.cancel(Key::PlanCheck(project.to_owned(), id, version));
    }

    fn cancel(&self, key: Key) {
        if let Some(sender) = self.state().active.remove(&key) {
            let _ = sender.send(());
        }
    }

    fn dispatch(&self, payload: &str) {
        if let Some(key) = signal_key(payload) {
            self.cancel(key);
        }
    }

    pub(super) async fn listen(&self, pool: &Pool) {
        let mut generations = pool.subscribe();
        loop {
            let Some(config) = generations.borrow_and_update().config.clone() else {
                return;
            };
            if let Ok((client, mut conn)) = config.connect().await {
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
                    _ = generations.changed() => { self.state().ready = false; continue; },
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
    fn check_cancellation_matches_generation_and_preserves_task() {
        let listener = Signals::default();
        listener.state().ready = true;
        let mut task = listener.register("a", 42).unwrap();
        let mut check = listener.register_check("a", 42, 7);
        listener.cancel_check("a", 42, 6);
        listener.dispatch(r#"{"type":"CANCEL_PLAN_CHECK_RUN","project":"a","uid":"42"}"#);
        assert_eq!(check.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        listener.dispatch(r#"{"type":"CANCEL_PLAN_CHECK_RUN","project":"a","uid":"42","approval_input_version":"7"}"#);
        assert_eq!(check.try_recv(), Ok(()));
        assert_eq!(task.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        let mut initial = listener.register_check("a", 42, 0);
        listener.dispatch(r#"{"type":"CANCEL_PLAN_CHECK_RUN","project":"a","uid":"42"}"#);
        assert_eq!(initial.try_recv(), Ok(()));
    }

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
