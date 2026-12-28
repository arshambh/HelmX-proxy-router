use std::process::Child;

#[cfg(windows)]
mod imp {
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::ptr::null_mut;
    use std::thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Console::{
        AttachConsole, CTRL_BREAK_EVENT, FreeConsole, GenerateConsoleCtrlEvent,
        SetConsoleCtrlHandler,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Holds a Windows Job Object configured with `KILL_ON_JOB_CLOSE` so that
    /// `sing-box` is automatically terminated if this UI exits or crashes.
    pub struct ChildJobObject {
        handle: HANDLE,
    }

    unsafe impl Send for ChildJobObject {}
    unsafe impl Sync for ChildJobObject {}

    impl ChildJobObject {
        pub fn new() -> Result<Self, String> {
            unsafe {
                let handle = CreateJobObjectW(null_mut(), null_mut());
                if handle.is_null() {
                    return Err("CreateJobObjectW failed.".to_string());
                }

                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

                let ok = SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 {
                    CloseHandle(handle);
                    return Err("SetInformationJobObject failed.".to_string());
                }

                Ok(Self { handle })
            }
        }

        pub fn assign(&self, child: &Child) -> Result<(), String> {
            unsafe {
                let raw = child.as_raw_handle() as HANDLE;
                let ok = AssignProcessToJobObject(self.handle, raw);
                if ok == 0 {
                    return Err("AssignProcessToJobObject failed.".to_string());
                }
                Ok(())
            }
        }
    }

    impl Drop for ChildJobObject {
        fn drop(&mut self) {
            unsafe {
                if !self.handle.is_null() {
                    CloseHandle(self.handle);
                }
            }
        }
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut return_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut _,
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    /// Sends `CTRL_BREAK_EVENT` to `sing-box`'s hidden process group so Go runs
    /// `instance.Close()` and cleanly removes the Wintun adapter (exit code 0).
    /// Returns `true` if the process exited gracefully, `false` if killed forcefully.
    pub fn graceful_stop_child(child: &mut Child) -> bool {
        let pid = child.id();
        let attached = unsafe {
            if AttachConsole(pid) != 0 {
                SetConsoleCtrlHandler(None, 1);
                let _ = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid);
                true
            } else {
                false
            }
        };

        if attached {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut exited = false;
            while Instant::now() < deadline {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            unsafe {
                let _ = FreeConsole();
                SetConsoleCtrlHandler(None, 0);
            }
            if exited {
                return true;
            }
        }

        let _ = child.kill();
        let _ = child.wait();
        false
    }
}

#[cfg(unix)]
mod imp {
    use std::process::Child;
    use std::thread;
    use std::time::{Duration, Instant};

    /// Placeholder on Unix; `SingBoxRunner::stop` sends `SIGTERM` for graceful TUN teardown.
    pub struct ChildJobObject;

    impl ChildJobObject {
        pub fn new() -> Result<Self, String> {
            Ok(Self)
        }

        pub fn assign(&self, _child: &Child) -> Result<(), String> {
            Ok(())
        }
    }

    pub fn is_elevated() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    pub fn graceful_stop_child(child: &mut Child) -> bool {
        let pid = child.id() as libc::pid_t;
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        false
    }
}

#[cfg(not(any(windows, unix)))]
mod imp {
    use std::process::Child;

    pub struct ChildJobObject;

    impl ChildJobObject {
        pub fn new() -> Result<Self, String> {
            Ok(Self)
        }

        pub fn assign(&self, _child: &Child) -> Result<(), String> {
            Ok(())
        }
    }

    pub fn is_elevated() -> bool {
        false
    }

    pub fn graceful_stop_child(child: &mut Child) -> bool {
        let _ = child.kill();
        let _ = child.wait();
        false
    }
}

pub use imp::{ChildJobObject, is_elevated};

pub fn graceful_stop_child(child: &mut Child) -> bool {
    imp::graceful_stop_child(child)
}
