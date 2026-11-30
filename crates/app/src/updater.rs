use std::time::Duration;

use gpui_kit::*;
use vault_desk_core::update::{self, Release};

use crate::state;

// Release builds get these from the GitHub workflow; local builds leave them unset, which turns updates off.
const REPO: Option<&str> = option_env!("VAULTDESK_UPDATE_REPO");
const PUBLIC_KEY: Option<&str> = option_env!("VAULTDESK_UPDATE_PUBKEY");
const FIRST_CHECK: Duration = Duration::from_secs(15);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);

fn configured() -> Option<(&'static str, &'static str)> {
    let repo = REPO.filter(|r| !r.trim().is_empty())?;
    let key = PUBLIC_KEY.filter(|k| !k.trim().is_empty())?;
    cfg!(windows).then_some((repo, key))
}

#[derive(Clone, Debug)]
pub enum UpdateStatus {
    Disabled,
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    Installing(Release),
    Failed(String),
}

pub struct Updater {
    pub status: UpdateStatus,
    _periodic: Option<Task<()>>,
    _work: Option<Task<()>>,
}

pub struct GlobalUpdater(pub Entity<Updater>);

impl Global for GlobalUpdater {}

pub fn init(cx: &mut App) {
    let updater = cx.new(|cx| {
        let enabled = configured().is_some();
        let periodic = enabled.then(|| {
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(FIRST_CHECK).await;
                loop {
                    let alive = this.update(cx, |this: &mut Updater, cx| {
                        if state::settings(cx).check_for_updates {
                            this.check(cx);
                        }
                    });
                    if alive.is_err() {
                        break;
                    }
                    cx.background_executor().timer(CHECK_EVERY).await;
                }
            })
        });
        Updater {
            status: if enabled { UpdateStatus::Idle } else { UpdateStatus::Disabled },
            _periodic: periodic,
            _work: None,
        }
    });
    cx.set_global(GlobalUpdater(updater));
}

pub fn entity(cx: &App) -> Entity<Updater> {
    cx.global::<GlobalUpdater>().0.clone()
}

impl Updater {
    pub fn available(&self) -> Option<&Release> {
        match &self.status {
            UpdateStatus::Available(r) => Some(r),
            _ => None,
        }
    }

    pub fn check(&mut self, cx: &mut Context<Self>) {
        let Some((repo, _)) = configured() else { return };
        if matches!(self.status, UpdateStatus::Checking | UpdateStatus::Installing(_)) {
            return;
        }
        self.status = UpdateStatus::Checking;
        cx.notify();
        let task = cx.background_spawn(async move { update::check(repo, env!("CARGO_PKG_VERSION")) });
        self._work = Some(cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                this.status = match result {
                    Ok(Some(release)) => UpdateStatus::Available(release),
                    Ok(None) => UpdateStatus::UpToDate,
                    Err(e) => UpdateStatus::Failed(e.to_string()),
                };
                cx.notify();
            });
        }));
    }

    pub fn install(&mut self, cx: &mut Context<Self>) {
        let (Some((_, key)), UpdateStatus::Available(release)) = (configured(), self.status.clone()) else { return };
        self.status = UpdateStatus::Installing(release.clone());
        cx.notify();
        let dir = std::env::temp_dir().join("VaultDesk-update");
        let task = cx.background_spawn(async move {
            let installer = update::download_verified(&release, key, &dir)?;
            std::process::Command::new(&installer)
                .args(["/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/UPDATE=1"])
                .spawn()
                .map_err(|e| vault_desk_core::Error::Storage(format!("could not start the installer: {e}")))?;
            Ok::<_, vault_desk_core::Error>(())
        });
        self._work = Some(cx.spawn(async move |this, cx| {
            let result = task.await;
            match result {
                Ok(()) => cx.update(|cx| cx.quit()),
                Err(e) => {
                    let _ = this.update(cx, |this, cx| {
                        this.status = UpdateStatus::Failed(e.to_string());
                        cx.notify();
                    });
                }
            }
        }));
    }
}
