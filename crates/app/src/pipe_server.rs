pub enum StartError {
    InUse,
    Insecure,
    Windows(u32),
}

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::IO::CancelSynchronousIo;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    use super::StartError;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(crate) struct Descriptor(pub(crate) usize);

    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    // Only this Windows user may connect, so other accounts on the PC cannot use the vault through the pipe.
    pub(crate) fn user_only_descriptor() -> Option<Descriptor> {
        let sddl = wide(&format!("D:P(A;;GA;;;{})", crate::platform::user_sid()?));
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then(|| Descriptor(descriptor as usize))
    }

    fn create_instance(name: &[u16], descriptor: &Descriptor, first: bool) -> Result<HANDLE, u32> {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0 as _,
            bInheritHandle: 0,
        };
        let first_flag = if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | first_flag,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE { Err(unsafe { GetLastError() }) } else { Ok(pipe) }
    }

    pub struct Server {
        stop: Arc<AtomicBool>,
        done: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let raw = thread.as_raw_handle() as HANDLE;
                for _ in 0..200 {
                    if self.done.load(Ordering::SeqCst) {
                        break;
                    }
                    unsafe { CancelSynchronousIo(raw) };
                    std::thread::sleep(Duration::from_millis(5));
                }
                let _ = thread.join();
            }
        }
    }

    pub fn start<F>(pipe: &str, serve: F) -> Result<Server, StartError>
    where
        F: Fn(File) + Clone + Send + 'static,
    {
        let descriptor = user_only_descriptor().ok_or(StartError::Insecure)?;
        let name = wide(pipe);
        let first = create_instance(&name, &descriptor, true).map_err(|code| match code {
            ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY => StartError::InUse,
            code => StartError::Windows(code),
        })?;
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let (stopped, finished) = (stop.clone(), done.clone());
        let first = first as usize;
        let thread = std::thread::spawn(move || {
            accept(name, descriptor, first, stopped, serve);
            finished.store(true, Ordering::SeqCst);
        });
        Ok(Server { stop, done, thread: Some(thread) })
    }

    fn accept<F>(name: Vec<u16>, descriptor: Descriptor, first: usize, stop: Arc<AtomicBool>, serve: F)
    where
        F: Fn(File) + Clone + Send + 'static,
    {
        let mut pipe = first as HANDLE;
        loop {
            if stop.load(Ordering::SeqCst) {
                unsafe { CloseHandle(pipe) };
                return;
            }
            let connected =
                unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
            let file = unsafe { File::from_raw_handle(pipe as _) };
            if stop.load(Ordering::SeqCst) {
                return;
            }
            pipe = match create_instance(&name, &descriptor, false) {
                Ok(pipe) => pipe,
                Err(code) => {
                    log::error!("pipe server: CreateNamedPipeW failed ({code})");
                    if connected {
                        let serve = serve.clone();
                        std::thread::spawn(move || serve(file));
                    }
                    return;
                }
            };
            if connected {
                let serve = serve.clone();
                std::thread::spawn(move || serve(file));
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::fs::File;

    use super::StartError;

    pub struct Server;

    pub fn start<F>(_: &str, _: F) -> Result<Server, StartError>
    where
        F: Fn(File) + Clone + Send + 'static,
    {
        Err(StartError::Windows(0))
    }
}

#[cfg(windows)]
pub(crate) use imp::user_only_descriptor;
pub use imp::{Server, start};
