use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;

use gpui_kit::*;
use vault_desk_core::api::ApiClient;
use vault_desk_core::icons::{Cached, IconCache};

const PARALLEL_FETCHES: usize = 4;

pub struct IconLoader {
    api: ApiClient,
    cache: IconCache,
    online: bool,
    known: HashMap<String, Option<PathBuf>>,
    requested: HashSet<String>,
    pending: VecDeque<String>,
    in_flight: usize,
}

impl IconLoader {
    pub fn new(api: ApiClient, cache: IconCache) -> Self {
        // Reserved .invalid hosts (the demo vault) can never answer.
        let online = !api.base_url().ends_with(".invalid");
        Self {
            api,
            cache,
            online,
            known: HashMap::new(),
            requested: HashSet::new(),
            pending: VecDeque::new(),
            in_flight: 0,
        }
    }

    pub fn get(&mut self, host: &str, cx: &mut Context<Self>) -> Option<PathBuf> {
        if let Some(found) = self.known.get(host) {
            return found.clone();
        }
        let (found, refresh) = match self.cache.lookup(host) {
            Cached::Fresh(path) => (Some(path), false),
            Cached::Missing => (None, false),
            Cached::Stale(path) => (path, true),
        };
        self.known.insert(host.to_string(), found.clone());
        if refresh && self.online && self.requested.insert(host.to_string()) {
            self.pending.push_back(host.to_string());
            self.pump(cx);
        }
        found
    }

    fn pump(&mut self, cx: &mut Context<Self>) {
        while self.in_flight < PARALLEL_FETCHES {
            let Some(host) = self.pending.pop_front() else { return };
            self.in_flight += 1;
            let (api, cache) = (self.api.clone(), self.cache.clone());
            let task = cx.background_spawn(async move {
                let saved = match api.fetch_icon(&host) {
                    Ok(bytes) => cache.save(&host, bytes.as_deref()).map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
                (host, saved)
            });
            cx.spawn(async move |this, cx| {
                let (host, saved) = task.await;
                let _ = this.update(cx, |this, cx| {
                    this.in_flight -= 1;
                    match saved {
                        Ok(path) => {
                            this.known.insert(host, path);
                            cx.notify();
                        }
                        Err(e) => log::warn!("icon for {host}: {e}"),
                    }
                    this.pump(cx);
                });
            })
            .detach();
        }
    }
}
