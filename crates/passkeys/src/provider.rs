use std::collections::HashSet;
use std::error::Error;
use std::mem::MaybeUninit;
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use vault_desk_core::passkey::AAGUID;
use vault_desk_core::passkey_ipc::{AssertRequest, CreateRequest, Refusal, Request, Response};
use win_webauthn::plugin::{
    AuthenticatorState, Clsid, PluginAddAuthenticatorOptions, PluginAuthenticator, PluginCancelOperationRequest,
    PluginError, PluginGetAssertionRequest, PluginLockStatus, PluginMakeCredentialRequest,
    PluginMakeCredentialResponse, PluginUserVerificationRequest, WebAuthnPlugin,
};
use win_webauthn::{AuthenticatorInfo, CborWriter, CtapTransport, CtapVersion, PublicKeyCredentialParameters};
use windows::Win32::Foundation::HWND;
use windows::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetMessageW, MSG, MsgWaitForMultipleObjects, PM_REMOVE, PeekMessageW, PostQuitMessage,
    PostThreadMessageW, QS_ALLINPUT, WM_QUIT,
};

use crate::pipe::{self, Failure};

pub const CLSID: &str = "{f1099cf4-781b-4fe0-a215-461cbb079910}";
const NAME: &str = "VaultDesk";
// Windows requires a relying party for the provider itself; it is only used if VaultDesk calls WebAuthn on its own behalf.
const OWN_RP_ID: &str = "juddisjudd.github.io";
const ES256: i32 = -7;
const IDLE_EXIT: Duration = Duration::from_secs(600);

fn clsid() -> Result<Clsid, Failure> {
    Ok(Clsid::try_from(CLSID).map_err(|e| format!("invalid class ID: {e:?}"))?)
}

pub fn register() -> Result<(), Failure> {
    let options = PluginAddAuthenticatorOptions {
        authenticator_name: NAME.into(),
        clsid: clsid()?,
        rp_id: Some(OWN_RP_ID.into()),
        light_theme_logo_svg: None,
        dark_theme_logo_svg: None,
        authenticator_info: AuthenticatorInfo {
            versions: HashSet::from([CtapVersion::Fido2_0, CtapVersion::Fido2_1]),
            aaguid: uuid_text(&AAGUID).as_str().try_into().map_err(|e| format!("invalid AAGUID: {e:?}"))?,
            options: Some(HashSet::from(["rk".into(), "up".into(), "uv".into()])),
            transports: Some(HashSet::from(["internal".into(), "hybrid".into()])),
            algorithms: Some(vec![PublicKeyCredentialParameters { alg: ES256, typ: "public-key".into() }]),
        },
        supported_rp_ids: None,
    };
    if WebAuthnPlugin::add_authenticator(&options)?.is_none() {
        WebAuthnPlugin::update_authenticator_details(&options.into())?;
    }
    Ok(())
}

pub fn unregister() -> Result<(), Failure> {
    WebAuthnPlugin::remove_authenticator(&clsid()?)?;
    Ok(())
}

pub fn status() -> Result<&'static str, Failure> {
    Ok(match WebAuthnPlugin::new(clsid()?).get_authenticator_state() {
        Ok(AuthenticatorState::Enabled) => "enabled",
        Ok(AuthenticatorState::Disabled) => "disabled",
        Err(_) => "missing",
    })
}

pub fn serve() -> Result<(), Failure> {
    let mut plugin = WebAuthnPlugin::new(clsid()?);
    if let Ok(mut state) = ACTIVITY.lock() {
        state.last_used = Some(Instant::now());
    }
    plugin.register_server(Provider::new()?)?;
    log::info!("serving passkey requests");
    let main_thread = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(30));
            let idle = ACTIVITY
                .lock()
                .map(|s| s.active == 0 && s.last_used.is_none_or(|t| t.elapsed() > IDLE_EXIT))
                .unwrap_or(true);
            if idle {
                unsafe { PostThreadMessageW(main_thread, WM_QUIT, 0, 0) };
                return;
            }
        }
    });
    loop {
        let mut msg = MaybeUninit::<MSG>::uninit();
        match unsafe { GetMessageW(msg.as_mut_ptr(), std::ptr::null_mut(), 0, 0) } {
            0 | -1 => {
                let busy = ACTIVITY.lock().is_ok_and(|s| s.active > 0);
                if !busy {
                    break;
                }
            }
            _ => unsafe {
                DispatchMessageW(msg.as_ptr());
            },
        }
    }
    log::info!("idle, stopping");
    plugin.shutdown_server()?;
    Ok(())
}

struct Activity {
    active: usize,
    last_used: Option<Instant>,
}

static ACTIVITY: Mutex<Activity> = Mutex::new(Activity { active: 0, last_used: None });

struct Busy;

impl Busy {
    fn start() -> Self {
        if let Ok(mut state) = ACTIVITY.lock() {
            state.active += 1;
        }
        Busy
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        if let Ok(mut state) = ACTIVITY.lock() {
            state.active = state.active.saturating_sub(1);
            state.last_used = Some(Instant::now());
        }
    }
}

// Pumps the COM STA message loop while pipe I/O runs so CancelOperation and GetLockStatus are never blocked.
fn ask_pumping(request: Request) -> Result<Response, Failure> {
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        return pipe::ask(&request);
    }
    let event_raw = event as usize;
    let (tx, rx) = mpsc::sync_channel::<Result<Response, String>>(1);
    std::thread::spawn(move || {
        let result = pipe::ask(&request).map_err(|e| e.to_string());
        let _ = tx.send(result);
        unsafe { SetEvent(event_raw as HANDLE) };
    });
    let mut quit = false;
    loop {
        let wait = unsafe { MsgWaitForMultipleObjects(1, &event, 0, INFINITE, QS_ALLINPUT) };
        if wait == WAIT_OBJECT_0 {
            break;
        }
        let mut msg = MaybeUninit::<MSG>::uninit();
        while unsafe { PeekMessageW(msg.as_mut_ptr(), std::ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
            let msg = unsafe { msg.assume_init() };
            if msg.message == WM_QUIT {
                quit = true;
            } else {
                unsafe { DispatchMessageW(&msg) };
            }
        }
    }
    unsafe { CloseHandle(event) };
    if quit {
        unsafe { PostQuitMessage(0) };
    }
    match rx.recv() {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(e)) => Err(e.into()),
        Err(e) => Err(e.into()),
    }
}

struct Provider {
    plugin: WebAuthnPlugin,
}

impl Provider {
    fn new() -> Result<Self, Failure> {
        Ok(Self { plugin: WebAuthnPlugin::new(clsid()?) })
    }

    fn verify_user(
        &self,
        wanted: Option<bool>,
        window_handle: HWND,
        transaction_id: GUID,
        user_name: &str,
        hint: String,
        request_hash: &[u8],
    ) -> Result<bool, Failure> {
        if wanted != Some(true) {
            return Ok(false);
        }
        let request = PluginUserVerificationRequest {
            window_handle,
            transaction_id,
            user_name: user_name.into(),
            display_hint: Some(hint),
        };
        self.plugin.perform_user_verification(request, request_hash)?;
        Ok(true)
    }
}

impl PluginAuthenticator for Provider {
    fn make_credential(&self, request: PluginMakeCredentialRequest) -> Result<Vec<u8>, Box<dyn Error>> {
        let _busy = Busy::start();
        if !request.pub_key_cred_params().any(|p| p.alg() == ES256) {
            return Err("this site does not accept the ES256 keys VaultDesk creates".into());
        }
        let rp = request.rp_information();
        let user = request.user_information();
        let rp_id = rp.id();
        let user_verified = self.verify_user(
            request.authenticator_options().and_then(|o| o.user_verification()),
            request.window_handle,
            request.transaction_id,
            &user.name(),
            format!("Save a passkey for {rp_id} in VaultDesk"),
            request.operation_request_hash(),
        )?;
        let ask = Request::Create(CreateRequest {
            rp_name: rp.name().unwrap_or_default(),
            rp_id,
            user_handle: user.id().to_vec(),
            user_name: user.name(),
            user_display_name: user.display_name(),
            excluded: request.exclude_credentials().filter_map(|c| c.credential_id().map(<[u8]>::to_vec)).collect(),
            user_verified,
        });
        match ask_pumping(ask)? {
            Response::Created { authenticator_data } => Ok(created(authenticator_data)?),
            Response::Refused { reason } => Err(refused(reason)),
            other => Err(format!("unexpected answer from VaultDesk: {other:?}").into()),
        }
    }

    fn get_assertion(&self, request: PluginGetAssertionRequest) -> Result<Vec<u8>, Box<dyn Error>> {
        let _busy = Busy::start();
        let rp_id = request.rp_id().to_string();
        let user_verified = self.verify_user(
            request.authenticator_options().and_then(|o| o.user_verification()),
            request.window_handle,
            request.transaction_id,
            "",
            format!("Sign in to {rp_id} with VaultDesk"),
            request.operation_request_hash(),
        )?;
        let ask = Request::Assert(AssertRequest {
            client_data_hash: request.client_data_hash().to_vec(),
            allowed: request.allow_credentials().filter_map(|c| c.credential_id().map(<[u8]>::to_vec)).collect(),
            rp_id,
            user_verified,
        });
        match ask_pumping(ask)? {
            Response::Asserted { credential_id, authenticator_data, signature, user_handle } => {
                Ok(asserted(&credential_id, &authenticator_data, &signature, &user_handle)?)
            }
            Response::Refused { reason } => Err(refused(reason)),
            other => Err(format!("unexpected answer from VaultDesk: {other:?}").into()),
        }
    }

    fn cancel_operation(&self, _: PluginCancelOperationRequest) -> Result<(), Box<dyn Error>> {
        pipe::ask_if_running(&Request::Cancel);
        Ok(())
    }

    fn lock_status(&self) -> Result<PluginLockStatus, Box<dyn Error>> {
        Ok(match pipe::ask_if_running(&Request::Status) {
            Some(Response::Status { unlocked: true }) => PluginLockStatus::PluginUnlocked,
            _ => PluginLockStatus::PluginLocked,
        })
    }
}

fn refused(reason: Refusal) -> Box<dyn Error> {
    match reason {
        Refusal::AlreadySaved => Box::new(PluginError::ExcludedCredentialMatched),
        Refusal::NoPasskey => Box::new(PluginError::CredentialNotFound),
        Refusal::Cancelled => "cancelled in VaultDesk".into(),
        Refusal::Failed(message) => message.into(),
    }
}

fn created(authenticator_data: Vec<u8>) -> Result<Vec<u8>, Failure> {
    let response = PluginMakeCredentialResponse {
        format_type: "none".into(),
        authenticator_data,
        attestation_statement: None,
        attestation_object: None,
        credential_id: None,
        extensions: None,
        used_transport: CtapTransport::Internal,
        ep_att: false,
        large_blob_supported: false,
        resident_key: true,
        prf_enabled: false,
        unsigned_extension_outputs: None,
        hmac_secret: None,
        third_party_payment: false,
        transports: Some(vec![CtapTransport::Internal, CtapTransport::Hybrid]),
        client_data_json: None,
        registration_response_json: None,
    };
    Ok(response.to_ctap_response()?)
}

fn asserted(
    credential_id: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    user_handle: &[u8],
) -> Result<Vec<u8>, Failure> {
    let mut out = Vec::new();
    let mut cbor = CborWriter::new(&mut out);
    cbor.write_map_start(if user_handle.is_empty() { 4 } else { 5 })?;
    cbor.write_number(1)?;
    cbor.write_map_start(2)?;
    cbor.write_text("id")?;
    cbor.write_bytes(credential_id)?;
    cbor.write_text("type")?;
    cbor.write_text("public-key")?;
    cbor.write_number(2)?;
    cbor.write_bytes(authenticator_data)?;
    cbor.write_number(3)?;
    cbor.write_bytes(signature)?;
    if !user_handle.is_empty() {
        cbor.write_number(4)?;
        cbor.write_map_start(1)?;
        cbor.write_text("id")?;
        cbor.write_bytes(user_handle)?;
    }
    cbor.write_number(5)?;
    cbor.write_number(1)?;
    Ok(out)
}

fn uuid_text(bytes: &[u8; 16]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}
