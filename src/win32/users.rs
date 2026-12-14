//! Signed-in users (Remote Desktop session API).

use windows::core::PWSTR;
use windows::Win32::System::RemoteDesktop::{
    WTSDisconnectSession, WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName, WTS_CONNECTSTATE_CLASS, WTS_CURRENT_SERVER_HANDLE,
    WTS_SESSION_INFOW,
};

#[derive(Clone, Debug)]
pub struct Session {
    pub id: u32,
    pub user: String,
    /// Active (0) or disconnected (4) etc.
    pub state: i32,
}

pub fn sessions() -> Vec<Session> {
    let mut out = Vec::new();
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count).is_err() {
            return out;
        }
        for s in std::slice::from_raw_parts(info, count as usize) {
            let mut buf = PWSTR::null();
            let mut bytes = 0u32;
            if WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, s.SessionId, WTSUserName, &mut buf, &mut bytes).is_ok() {
                let user = buf.to_string().unwrap_or_default();
                WTSFreeMemory(buf.0 as *mut _);
                if !user.is_empty() {
                    let WTS_CONNECTSTATE_CLASS(state) = s.State;
                    out.push(Session { id: s.SessionId, user, state });
                }
            }
        }
        WTSFreeMemory(info as *mut _);
    }
    out
}

pub fn disconnect(id: u32) -> bool {
    unsafe { WTSDisconnectSession(WTS_CURRENT_SERVER_HANDLE, id, false).is_ok() }
}
