mod account;
mod signing;

use serde::Serialize;
use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::panic::catch_unwind;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, Once, OnceLock, PoisonError};
use tokio::runtime::Runtime;

pub(crate) struct Session {
    /// The app's temporary directory (not backed up): the development key is written there
    /// while plume_core prepares a certificate.
    pub temporary_path: PathBuf,
    pub account: Mutex<account::AccountState>,
}

impl Session {
    pub(crate) fn state(&self) -> MutexGuard<'_, account::AccountState> {
        // A panic while the lock was held has already been reported by `respond`, and every
        // operation checks the parts of the state it needs, so keep using the state as the
        // panic left it instead of failing every later call on this session.
        self.account.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

thread_local! {
    static LAST_PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn install_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // "panicked at <file>:<line>:<column>:\n<message>": plume_core unwraps Apple's
            // responses, so the location says which field was missing.
            LAST_PANIC.with(|last| *last.borrow_mut() = Some(info.to_string()));
            default_hook(info);
        }));
    });
}

pub(crate) fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Runtime::new().expect("failed to create Tokio runtime")
    })
}

pub(crate) fn respond<T: Serialize>(
    operation: impl FnOnce() -> Result<T, String> + std::panic::UnwindSafe,
) -> *mut c_char {
    install_panic_hook();
    let payload = match catch_unwind(operation) {
        Ok(Ok(value)) => serde_json::json!({ "value": value }),
        Ok(Err(error)) => serde_json::json!({ "error": error }),
        Err(_) => {
            // The hook above records every panic of this thread before it unwinds to here.
            let panic = LAST_PANIC
                .with(|last| last.borrow_mut().take())
                .unwrap_or_default();
            serde_json::json!({ "error": format!("The signing core crashed: {panic}") })
        }
    };
    string_out(payload.to_string())
}

pub(crate) fn string_out(value: String) -> *mut c_char {
    CString::new(value.replace('\0', ""))
        .expect("JSON string cannot contain a null byte")
        .into_raw()
}

pub(crate) unsafe fn string_arg<'a>(value: *const c_char, name: &str) -> Result<&'a str, String> {
    if value.is_null() {
        return Err(format!("Missing {name}."));
    }
    CStr::from_ptr(value)
        .to_str()
        .map_err(|_| format!("Invalid UTF-8 in {name}."))
}

pub(crate) unsafe fn session_arg<'a>(handle: u64) -> Result<&'a Session, String> {
    (handle as *const Session)
        .as_ref()
        .ok_or_else(|| "The Apple Account session is no longer available.".to_string())
}

/// Frees a string a `plume_*` function returned.
///
/// # Safety
///
/// `value` is null, or a string a `plume_*` function returned that has not been freed yet.
#[no_mangle]
pub unsafe extern "C" fn plume_string_free(value: *mut c_char) {
    if !value.is_null() {
        drop(unsafe { CString::from_raw(value) });
    }
}

#[no_mangle]
pub extern "C" fn plume_session_free(handle: u64) {
    if handle != 0 {
        unsafe {
            drop(Box::from_raw(handle as *mut Session));
        }
    }
}
