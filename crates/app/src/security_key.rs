use vault_desk_core::two_factor::{SecurityKeyAssertion, SecurityKeyRequest};

#[cfg(windows)]
pub fn get_assertion(parent: isize, req: &SecurityKeyRequest) -> Result<SecurityKeyAssertion, String> {
    use vault_desk_core::two_factor::UserVerification;
    use windows_sys::Win32::Networking::WindowsWebServices::*;

    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let rp_id = wide(&req.rp_id);
    let app_id = req.app_id.as_deref().map(wide);
    let mut client_json = req.client_data_json.clone();
    let mut ids = req.allow_credentials.clone();
    let mut credentials: Vec<WEBAUTHN_CREDENTIAL> = ids
        .iter_mut()
        .map(|id| WEBAUTHN_CREDENTIAL {
            dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
            cbId: id.len() as u32,
            pbId: id.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        })
        .collect();
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: client_json.len() as u32,
        pbClientDataJSON: client_json.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut app_id_used: windows_sys::core::BOOL = 0;
    let mut options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        // Version 4 is the baseline every Windows with webauthn.dll accepts.
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
        dwTimeoutMilliseconds: req.timeout_ms,
        CredentialList: WEBAUTHN_CREDENTIALS {
            cCredentials: credentials.len() as u32,
            pCredentials: credentials.as_mut_ptr(),
        },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
        dwUserVerificationRequirement: match req.user_verification {
            UserVerification::Required => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            UserVerification::Preferred => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
            UserVerification::Discouraged => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
        },
        ..Default::default()
    };
    if let Some(app_id) = &app_id {
        options.pwszU2fAppId = app_id.as_ptr();
        options.pbU2fAppId = &mut app_id_used;
    }

    let mut assertion: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
    let hr =
        unsafe { WebAuthNAuthenticatorGetAssertion(parent as _, rp_id.as_ptr(), &client, &options, &mut assertion) };
    if hr != 0 || assertion.is_null() {
        let name = unsafe {
            let p = WebAuthNGetErrorName(hr);
            if p.is_null() {
                String::new()
            } else {
                let len = (0..).take_while(|&i| *p.add(i) != 0).count();
                String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
            }
        };
        return Err(match name.as_str() {
            "NotAllowedError" => "The security key prompt was closed or timed out.".into(),
            "InvalidStateError" => "This security key is not registered for your account.".into(),
            _ => format!("Windows could not use the security key ({name}, 0x{:08X}).", hr as u32),
        });
    }

    let copy = |ptr: *mut u8, len: u32| {
        if ptr.is_null() || len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len as usize) }.to_vec()
        }
    };
    let a = unsafe { &*assertion };
    let result = SecurityKeyAssertion {
        credential_id: copy(a.Credential.pbId, a.Credential.cbId),
        authenticator_data: copy(a.pbAuthenticatorData, a.cbAuthenticatorData),
        signature: copy(a.pbSignature, a.cbSignature),
        user_handle: Some(copy(a.pbUserId, a.cbUserId)).filter(|h| !h.is_empty()),
        app_id_used: app_id_used != 0,
    };
    unsafe { WebAuthNFreeAssertion(assertion) };
    Ok(result)
}

#[cfg(not(windows))]
pub fn get_assertion(_: isize, _: &SecurityKeyRequest) -> Result<SecurityKeyAssertion, String> {
    Err("Security keys are not supported on this system yet.".into())
}
