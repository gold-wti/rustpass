use zeroize::Zeroize;

#[cfg(target_os = "macos")]
#[link(name = "Carbon", kind = "framework")]
extern "C" {
    fn EnableSecureEventInput() -> i32;
    fn DisableSecureEventInput() -> i32;
}

/// 进程级内核安全加固（程序入口第一时间调用）：
/// 1. `RLIMIT_CORE = 0`：彻底禁止操作系统在异常崩溃时将进程内存写出为 Core Dump 文件。
/// 2. `PT_DENY_ATTACH`（macOS Release 模式）：向 XNU 内核声明禁止同用户/调试器进程通过 `ptrace` 附加窃取内存。
pub fn init_process_hardening() {
    #[cfg(unix)]
    unsafe {
        let zero_limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero_limit);
    }

    #[cfg(all(target_os = "macos", not(test), not(debug_assertions)))]
    unsafe {
        let _ = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}

/// 锁定在物理 RAM 中的 32 字节密钥容器：
/// - 采用固定堆地址 `Box<[u8; 32]>`，避免结构体在栈上移动 (Move) 时留下未锁定的栈拷贝或导致 `munlock` 地址失效。
/// - 分配后立即执行 `mlock` 锁定物理内存页，禁止内核将其换出到磁盘 Swap。
/// - `Drop` 时先通过 `Zeroize` 原子覆写清零 32 字节，再执行 `munlock` 释放锁定。
pub struct LockedKeyBuffer {
    buf: Box<[u8; 32]>,
    mlocked: bool,
}

impl LockedKeyBuffer {
    pub fn new_zeroed_and_locked() -> Self {
        let buf = Box::new([0u8; 32]);
        let mlocked = Self::lock_ptr(buf.as_ptr(), buf.len());
        Self { buf, mlocked }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.buf
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; 32] {
        &mut self.buf
    }

    #[cfg(test)]
    pub fn is_mlocked(&self) -> bool {
        self.mlocked
    }

    #[cfg(unix)]
    fn lock_ptr(ptr: *const u8, len: usize) -> bool {
        // SAFETY: `ptr` 指向有效的堆分配连续 32 字节，`mlock` 按页锁定该虚拟地址所在页
        unsafe { libc::mlock(ptr as *const libc::c_void, len) == 0 }
    }

    #[cfg(not(unix))]
    fn lock_ptr(_ptr: *const u8, _len: usize) -> bool {
        false
    }

    #[cfg(unix)]
    fn unlock_ptr(ptr: *const u8, len: usize) {
        unsafe {
            let _ = libc::munlock(ptr as *const libc::c_void, len);
        }
    }

    #[cfg(not(unix))]
    fn unlock_ptr(_ptr: *const u8, _len: usize) {}
}

impl Drop for LockedKeyBuffer {
    fn drop(&mut self) {
        // 必须先覆写清零物理内存字节，再解除 mlock 页锁定
        self.buf.zeroize();
        if self.mlocked {
            Self::unlock_ptr(self.buf.as_ptr(), self.buf.len());
            self.mlocked = false;
        }
    }
}

/// macOS Carbon 内核级安全键盘输入 RAII 守护（与终端 `sudo` 及 1Password 同级）：
/// - 开启期间，macOS 内核强制阻断第三方「输入监控 / 辅助功能」进程截获按键事件，并屏蔽第三方联网输入法。
/// - 幂等引用计数管理：仅在【锁屏态 + 窗口处于前台焦点】时激活；一旦解锁、切到后台窗口或退出程序，立即自动释放，绝不影响其他软件正常使用输入法。
pub struct SecureInputGuard {
    active: bool,
}

impl SecureInputGuard {
    pub fn new() -> Self {
        Self { active: false }
    }

    pub fn set_enabled(&mut self, should_enable: bool) {
        if self.active == should_enable {
            return;
        }

        #[cfg(target_os = "macos")]
        unsafe {
            if should_enable {
                if EnableSecureEventInput() == 0 {
                    self.active = true;
                }
            } else {
                let _ = DisableSecureEventInput();
                self.active = false;
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.active = false;
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Default for SecureInputGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SecureInputGuard {
    fn drop(&mut self) {
        self.set_enabled(false);
    }
}
