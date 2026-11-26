use crate::signing::remove_leftover_certificate_directories;
use crate::{respond, runtime, session_arg, string_arg, Session};
use plume_core::auth::{Account, LoginState, TrustedPhoneNumber, VerifyBody};
use plume_core::developer::DeveloperSession;
use plume_core::AnisetteConfiguration;
use serde::Serialize;
use std::ffi::c_char;
use std::path::PathBuf;
use std::sync::Mutex;
use zeroize::Zeroizing;

pub(crate) struct Credentials {
    email: String,
    password: Zeroizing<String>,
}

pub(crate) struct AccountState {
    account: Option<Account>,
    pub(crate) developer: Option<DeveloperSession>,
    credentials: Option<Credentials>,
    sms_body: Option<VerifyBody>,
}

impl AccountState {
    fn new() -> Self {
        Self {
            account: None,
            developer: None,
            credentials: None,
            sms_body: None,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginResponse {
    state: String,
    method: Option<String>,
    trusted_phone_numbers: Vec<PhoneNumberResponse>,
    /// Why the trusted phone numbers are missing while a code is already on its way: the code
    /// still signs in, only sending it by SMS instead is unavailable.
    trusted_phone_numbers_error: Option<String>,
    session: Option<SessionResponse>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PhoneNumberResponse {
    id: u32,
    number: String,
    last_two_digits: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TeamResponse {
    id: String,
    name: String,
    status: String,
    kind: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionResponse {
    adsid: String,
    token: String,
}

impl LoginResponse {
    fn pending(state: &str, method: Option<&str>, phones: Vec<TrustedPhoneNumber>) -> Self {
        Self {
            state: state.to_string(),
            method: method.map(str::to_string),
            trusted_phone_numbers: phones.into_iter().map(PhoneNumberResponse::from).collect(),
            trusted_phone_numbers_error: None,
            session: None,
        }
    }

    /// A code is already on its way: when the phone numbers for the SMS fallback cannot be
    /// loaded, say why instead of failing a sign-in the code can still complete.
    fn code_sent(method: &str, phones: Result<Vec<TrustedPhoneNumber>, String>) -> Self {
        match phones {
            Ok(phones) => Self::pending("needs2FA", Some(method), phones),
            Err(error) => Self {
                trusted_phone_numbers_error: Some(error),
                ..Self::pending("needs2FA", Some(method), vec![])
            },
        }
    }
}

async fn trusted_phone_numbers(state: &AccountState) -> Result<Vec<TrustedPhoneNumber>, String> {
    Ok(state
        .account
        .as_ref()
        .ok_or_else(|| "The login session is unavailable.".to_string())?
        .get_auth_extras()
        .await
        .map_err(|error| format!("Unable to load the trusted phone numbers: {error}"))?
        .trusted_phone_numbers)
}

impl From<TrustedPhoneNumber> for PhoneNumberResponse {
    fn from(value: TrustedPhoneNumber) -> Self {
        Self {
            id: value.id,
            number: value.number_with_dial_code,
            last_two_digits: value.last_two_digits,
        }
    }
}

fn create_session(temporary_path: PathBuf) -> Result<u64, String> {
    remove_leftover_certificate_directories(&temporary_path)?;
    let session = Box::new(Session {
        temporary_path,
        account: Mutex::new(AccountState::new()),
    });
    Ok(Box::into_raw(session) as u64)
}

async fn process_login_state(
    state: &mut AccountState,
    login_state: LoginState,
) -> Result<LoginResponse, String> {
    match login_state {
        LoginState::LoggedIn => finish_authentication(state).await,
        LoginState::NeedsDevice2FA => Ok(LoginResponse::pending("needsDevice2FA", None, vec![])),
        LoginState::Needs2FAVerification => Ok(LoginResponse::code_sent(
            "device",
            trusted_phone_numbers(state).await,
        )),
        // An account without trusted devices: the code can only go to one of its phone
        // numbers, so they are needed to go on.
        LoginState::NeedsSMS2FA => Ok(LoginResponse::pending(
            "needsSMS2FA",
            Some("sms"),
            trusted_phone_numbers(state).await?,
        )),
        LoginState::NeedsSMS2FAVerification(body) => {
            state.sms_body = Some(body);
            Ok(LoginResponse::code_sent(
                "sms",
                trusted_phone_numbers(state).await,
            ))
        }
        LoginState::NeedsExtraStep(step) => {
            let has_pet = state.account.as_ref().and_then(Account::get_pet).is_some();
            if has_pet {
                finish_authentication(state).await
            } else {
                Err(format!(
                    "Apple requires an additional account step: {step}."
                ))
            }
        }
        LoginState::NeedsLogin => Ok(LoginResponse::pending("needsLogin", None, vec![])),
    }
}

async fn finish_authentication(state: &mut AccountState) -> Result<LoginResponse, String> {
    let account = state
        .account
        .take()
        .ok_or_else(|| "The login session is unavailable.".to_string())?;
    let developer = DeveloperSession::using_account(account)
        .await
        .map_err(|error| error.to_string())?;
    let response = SessionResponse {
        adsid: developer.adsid().clone(),
        token: developer.xcode_gs_token().clone(),
    };
    state.developer = Some(developer);
    state.credentials = None;
    state.sms_body = None;
    Ok(LoginResponse {
        session: Some(response),
        ..LoginResponse::pending("authenticated", None, vec![])
    })
}

#[no_mangle]
pub extern "C" fn plume_session_create(
    configuration_path: *const c_char,
    temporary_path: *const c_char,
) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let path = PathBuf::from(unsafe { string_arg(configuration_path, "configuration path")? });
        let temporary_path =
            PathBuf::from(unsafe { string_arg(temporary_path, "temporary path")? });
        let configuration = AnisetteConfiguration::default().set_configuration_path(path);
        let account = runtime()
            .block_on(Account::new(configuration))
            .map_err(|error| error.to_string())?;
        let handle = create_session(temporary_path)?;
        let session = unsafe { session_arg(handle)? };
        session.state().account = Some(account);
        Ok(handle)
    }))
}

#[no_mangle]
pub extern "C" fn plume_session_restore(
    configuration_path: *const c_char,
    temporary_path: *const c_char,
    adsid: *const c_char,
    token: *const c_char,
) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let path = PathBuf::from(unsafe { string_arg(configuration_path, "configuration path")? });
        let temporary_path =
            PathBuf::from(unsafe { string_arg(temporary_path, "temporary path")? });
        let adsid = unsafe { string_arg(adsid, "ADSID")? }.to_string();
        let token = unsafe { string_arg(token, "token")? }.to_string();
        let configuration = AnisetteConfiguration::default().set_configuration_path(path);
        // Checks the session by listing its teams, as Impactor does before every signing.
        let developer = runtime()
            .block_on(DeveloperSession::new(adsid, token, configuration))
            .map_err(|error| error.to_string())?;
        let handle = create_session(temporary_path)?;
        let session = unsafe { session_arg(handle)? };
        session.state().developer = Some(developer);
        Ok(handle)
    }))
}

#[no_mangle]
pub extern "C" fn plume_session_login(
    handle: u64,
    email: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { session_arg(handle)? };
        let email = unsafe { string_arg(email, "Apple Account email")? }.to_string();
        let password = Zeroizing::new(unsafe { string_arg(password, "password")? }.to_string());
        let mut state = session.state();
        let account = state
            .account
            .as_mut()
            .ok_or_else(|| "The login session is unavailable.".to_string())?;
        let login_state = runtime()
            .block_on(account.login_email_pass(&email, password.as_str()))
            .map_err(|error| error.to_string())?;
        state.credentials = Some(Credentials { email, password });
        runtime().block_on(process_login_state(&mut state, login_state))
    }))
}

#[no_mangle]
pub extern "C" fn plume_session_send_device_2fa(handle: u64) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { session_arg(handle)? };
        let mut state = session.state();
        let account = state
            .account
            .as_ref()
            .ok_or_else(|| "The login session is unavailable.".to_string())?;
        let login_state = runtime()
            .block_on(account.send_2fa_to_devices())
            .map_err(|error| error.to_string())?;
        runtime().block_on(process_login_state(&mut state, login_state))
    }))
}

#[no_mangle]
pub extern "C" fn plume_session_send_sms_2fa(handle: u64, phone_id: u32) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { session_arg(handle)? };
        let mut state = session.state();
        let account = state
            .account
            .as_ref()
            .ok_or_else(|| "The login session is unavailable.".to_string())?;
        let login_state = runtime()
            .block_on(account.send_sms_2fa_to_devices(phone_id))
            .map_err(|error| error.to_string())?;
        runtime().block_on(process_login_state(&mut state, login_state))
    }))
}

#[no_mangle]
pub extern "C" fn plume_session_verify_device_2fa(handle: u64, code: *const c_char) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { session_arg(handle)? };
        let code = unsafe { string_arg(code, "verification code")? }.to_string();
        let mut state = session.state();
        let account = state
            .account
            .as_ref()
            .ok_or_else(|| "The login session is unavailable.".to_string())?;
        let login_state = runtime()
            .block_on(account.verify_2fa(code))
            .map_err(|error| error.to_string())?;
        runtime().block_on(process_login_state(&mut state, login_state))
    }))
}

#[no_mangle]
pub extern "C" fn plume_session_verify_sms_2fa(handle: u64, code: *const c_char) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { session_arg(handle)? };
        let code = unsafe { string_arg(code, "verification code")? }.to_string();
        let mut state = session.state();
        let body = state
            .sms_body
            .clone()
            .ok_or_else(|| "Request an SMS verification code first.".to_string())?;
        let account = state
            .account
            .as_ref()
            .ok_or_else(|| "The login session is unavailable.".to_string())?;
        let login_state = runtime()
            .block_on(account.verify_sms_2fa(code, body))
            .map_err(|error| error.to_string())?;
        runtime().block_on(process_login_state(&mut state, login_state))
    }))
}

#[no_mangle]
pub extern "C" fn plume_session_finish_login(handle: u64) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { session_arg(handle)? };
        let mut state = session.state();
        let credentials = state.credentials.take().ok_or_else(|| {
            "The login credentials are no longer available. Sign in again.".to_string()
        })?;
        let login_state = {
            let account = state
                .account
                .as_mut()
                .ok_or_else(|| "The login session is unavailable.".to_string())?;
            runtime().block_on(
                account.login_email_pass(&credentials.email, credentials.password.as_str()),
            )
        };
        state.credentials = Some(credentials);
        let login_state = login_state.map_err(|error| error.to_string())?;
        runtime().block_on(process_login_state(&mut state, login_state))
    }))
}

#[no_mangle]
pub extern "C" fn plume_session_list_teams(handle: u64) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { session_arg(handle)? };
        let state = session.state();
        let developer = state
            .developer
            .as_ref()
            .ok_or_else(|| "Sign in to an Apple Account first.".to_string())?;
        let teams = runtime()
            .block_on(developer.qh_list_teams())
            .map_err(|error| error.to_string())?
            .teams
            .into_iter()
            .map(|team| TeamResponse {
                id: team.team_id,
                name: team.name,
                status: team.status,
                kind: team._type,
            })
            .collect::<Vec<_>>();
        Ok(teams)
    }))
}
