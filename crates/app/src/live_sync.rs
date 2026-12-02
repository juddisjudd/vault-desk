use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use vault_desk_core::api::ApiClient;
use vault_desk_core::notifications::{self, HubEvent};

pub struct LiveSync {
    stop: Arc<AtomicBool>,
}

impl LiveSync {
    pub fn start(api: ApiClient) -> Option<(Self, async_channel::Receiver<HubEvent>)> {
        if api.base_url().ends_with(".invalid") {
            return None;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = async_channel::unbounded();
        let flag = stop.clone();
        std::thread::Builder::new()
            .name("live-sync".into())
            .spawn(move || {
                notifications::run(&api, &flag, |event| {
                    let _ = tx.send_blocking(event);
                })
            })
            .ok()?;
        Some((Self { stop }, rx))
    }
}

impl Drop for LiveSync {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
