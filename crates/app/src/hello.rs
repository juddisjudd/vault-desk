pub enum HelloError {
    Canceled,
    Failed(String),
}

#[cfg(windows)]
mod imp {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use windows::Security::Credentials::{
        KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialRetrievalResult, KeyCredentialStatus,
    };
    use windows::Security::Cryptography::CryptographicBuffer;
    use windows::core::{Array, HSTRING};
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, GetForegroundWindow, SetForegroundWindow};

    use super::HelloError;

    pub fn supported() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()).unwrap_or(false)
    }

    // The Hello dialog of a desktop app often opens behind its window, so keep pulling it to the front.
    struct PromptFocus(Arc<AtomicBool>);

    impl PromptFocus {
        fn start() -> Self {
            let done = Arc::new(AtomicBool::new(false));
            let flag = done.clone();
            std::thread::spawn(move || {
                let class: Vec<u16> = "Credential Dialog Xaml Host".encode_utf16().chain(Some(0)).collect();
                let started = Instant::now();
                while !flag.load(Ordering::Relaxed) && started.elapsed() < Duration::from_secs(60) {
                    unsafe {
                        let prompt = FindWindowW(class.as_ptr(), std::ptr::null());
                        if !prompt.is_null() && GetForegroundWindow() != prompt {
                            SetForegroundWindow(prompt);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            });
            Self(done)
        }
    }

    impl Drop for PromptFocus {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    fn status_error(status: KeyCredentialStatus) -> HelloError {
        match status {
            KeyCredentialStatus::UserCanceled => HelloError::Canceled,
            KeyCredentialStatus::NotFound => HelloError::Failed(
                "The Windows Hello key for VaultDesk is gone. Turn Windows Hello on again in Settings.".into(),
            ),
            other => HelloError::Failed(format!("Windows Hello did not confirm you (status {}).", other.0)),
        }
    }

    fn failed(e: windows::core::Error) -> HelloError {
        HelloError::Failed(format!("Windows Hello failed: {}", e.message()))
    }

    fn credential(name: &HSTRING, create: bool) -> Result<KeyCredentialRetrievalResult, HelloError> {
        let opened = KeyCredentialManager::OpenAsync(name).and_then(|op| op.join()).map_err(failed)?;
        match opened.Status().map_err(failed)? {
            KeyCredentialStatus::NotFound if create => {
                let created =
                    KeyCredentialManager::RequestCreateAsync(name, KeyCredentialCreationOption::ReplaceExisting)
                        .and_then(|op| op.join())
                        .map_err(failed)?;
                match created.Status().map_err(failed)? {
                    KeyCredentialStatus::Success => Ok(created),
                    status => Err(status_error(status)),
                }
            }
            KeyCredentialStatus::Success => Ok(opened),
            status => Err(status_error(status)),
        }
    }

    pub fn sign(name: &str, challenge: &[u8], create: bool) -> Result<Vec<u8>, HelloError> {
        let _focus = PromptFocus::start();
        let name = HSTRING::from(name);
        let key = credential(&name, create)?.Credential().map_err(failed)?;
        let data = CryptographicBuffer::CreateFromByteArray(challenge).map_err(failed)?;
        let signed = key.RequestSignAsync(&data).and_then(|op| op.join()).map_err(failed)?;
        match signed.Status().map_err(failed)? {
            KeyCredentialStatus::Success => {
                let mut bytes = Array::<u8>::new();
                CryptographicBuffer::CopyToByteArray(&signed.Result().map_err(failed)?, &mut bytes).map_err(failed)?;
                Ok(bytes.to_vec())
            }
            status => Err(status_error(status)),
        }
    }

    pub fn delete(name: &str) {
        if let Err(e) = KeyCredentialManager::DeleteAsync(&HSTRING::from(name)).and_then(|op| op.join()) {
            log::info!("removing the Windows Hello key: {}", e.message());
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::HelloError;

    pub fn supported() -> bool {
        false
    }

    pub fn sign(_: &str, _: &[u8], _: bool) -> Result<Vec<u8>, HelloError> {
        Err(HelloError::Failed("Windows Hello is only available on Windows.".into()))
    }

    pub fn delete(_: &str) {}
}

pub use imp::{delete, sign, supported};
