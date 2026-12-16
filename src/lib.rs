//! PC SA-MP 0.3.DL-R1 自定义模型兼容插件。
//!
//! 仅跳过下载完成后的 DFF/TXD 格式预校验，保留长度、CRC 和实际游戏加载。
//! 版本或指令不匹配时不修改内存；不修改磁盘文件，不支持运行中热装卸。

#![allow(non_snake_case)]

#[cfg(not(all(target_os = "windows", target_arch = "x86")))]
compile_error!("此 ASI 仅支持 i686-pc-windows-msvc，请使用 build.ps1 构建");

use std::ffi::{c_void, OsString};
use std::fs::{create_dir_all, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

type Handle = *mut c_void;
const INVALID_HANDLE: Handle = -1isize as Handle;
const WAIT_MS: u64 = 120_000;
const PATCH_PAGE: usize = 0xD000;
const PAGE_SIZE: usize = 0x1000;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
// add esp, 8; mov al, 1。原 stdcall 调用的两个参数由这里清理。
const BYPASS: [u8; 5] = [0x83, 0xC4, 0x08, 0xB0, 0x01];
const CALL_PREFIX: [u8; 9] = [0x8B, 0x4C, 0x24, 0x10, 0x50, 0x8D, 0x7E, 0x19, 0x57];

struct PatchSite {
    name: &'static str,
    rva: usize,
    original: [u8; 5],
    suffix: &'static [u8],
}

const SITES: [PatchSite; 2] = [
    PatchSite {
        name: "DFF",
        rva: 0xDCDC,
        original: [0xE8, 0x9F, 0xFD, 0xFF, 0xFF],
        suffix: &[0x84, 0xC0, 0x0F, 0x85, 0xAF, 0x00, 0x00, 0x00],
    },
    PatchSite {
        name: "TXD",
        rva: 0xDD45,
        original: [0xE8, 0x86, 0xE2, 0xFF, 0xFF],
        suffix: &[0x84, 0xC0, 0x75, 0x4A],
    },
];

#[repr(C)]
struct ThreadEntry {
    size: u32,
    usage: u32,
    thread_id: u32,
    process_id: u32,
    base_priority: i32,
    delta_priority: i32,
    flags: u32,
}

// Windows x86 CONTEXT 共 716 字节；只请求 CONTEXT_CONTROL，Eip 位于 184。
#[repr(C, align(16))]
struct ThreadContext {
    words: [u32; 179],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateThread(
        attributes: *mut c_void,
        stack_size: usize,
        entry: unsafe extern "system" fn(*mut c_void) -> u32,
        parameter: *mut c_void,
        flags: u32,
        thread_id: *mut u32,
    ) -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut Handle) -> i32;
    fn FreeLibrary(module: Handle) -> i32;
    fn GetModuleFileNameW(module: Handle, path: *mut u16, size: u32) -> u32;
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn GetProcessIdOfThread(thread: Handle) -> u32;
    fn GetLastError() -> u32;
    fn GetTickCount64() -> u64;
    fn Sleep(milliseconds: u32);
    fn ReadProcessMemory(
        process: Handle,
        address: *const c_void,
        buffer: *mut c_void,
        size: usize,
        read: *mut usize,
    ) -> i32;
    fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(process: Handle, address: *const c_void, size: usize) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
    fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry) -> i32;
    fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry) -> i32;
    fn OpenThread(access: u32, inherit: i32, thread_id: u32) -> Handle;
    fn SuspendThread(thread: Handle) -> u32;
    fn ResumeThread(thread: Handle) -> u32;
    fn GetThreadContext(thread: Handle, context: *mut ThreadContext) -> i32;
}

struct OwnedHandle(Handle);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

struct Module(Handle);

impl Drop for Module {
    fn drop(&mut self) {
        // 工作线程持有模块引用，防止核验与写入之间卸载；恢复线程后才释放。
        unsafe { FreeLibrary(self.0) };
    }
}

#[derive(Clone, Copy, Debug)]
struct Failure {
    stage: &'static str,
    code: u32,
}

impl Failure {
    fn win32(stage: &'static str) -> Self {
        Self {
            stage,
            code: unsafe { GetLastError() },
        }
    }

    fn rejected(stage: &'static str) -> Self {
        Self { stage, code: 0 }
    }
}

fn read_bytes<const N: usize>(address: usize) -> Result<[u8; N], Failure> {
    let mut bytes = [0; N];
    let mut count = 0;
    let ok = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            address as *const c_void,
            bytes.as_mut_ptr().cast(),
            N,
            &mut count,
        )
    };
    if ok == 0 {
        return Err(Failure::win32("读取模块内存"));
    }
    if count != N {
        return Err(Failure::rejected("模块内存读取不完整"));
    }
    Ok(bytes)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn identify(base: usize) -> Result<(), Failure> {
    let dos = read_bytes::<64>(base)?;
    if &dos[..2] != b"MZ" {
        return Err(Failure::rejected("不是 PE 模块"));
    }
    let offset = u32_at(&dos, 0x3C) as usize;
    if !(64..=0x100000).contains(&offset) {
        return Err(Failure::rejected("PE 头位置无效"));
    }
    let address = base
        .checked_add(offset)
        .ok_or(Failure::rejected("PE 地址溢出"))?;
    let pe = read_bytes::<88>(address)?;
    if &pe[..4] != b"PE\0\0"
        || u16_at(&pe, 4) != 0x014C
        || u16_at(&pe, 20) < 64
        || u16_at(&pe, 24) != 0x010B
        || u32_at(&pe, 8) != 0x5A6A3130
        || u32_at(&pe, 24 + 56) != 0x2BE000
        || u32_at(&pe, 24 + 16) != 0xFDB60
        || base.checked_add(0x2BE000).is_none()
    {
        return Err(Failure::rejected("不是受支持的原版 SA-MP 0.3.DL-R1"));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum PatchState {
    Original,
    Enabled,
}

fn patch_state(base: usize) -> Result<PatchState, Failure> {
    let mut enabled = 0;
    for site in &SITES {
        let prefix = read_bytes::<9>(base + site.rva - 9)?;
        let suffix = read_bytes::<8>(base + site.rva + 5)?;
        if prefix != CALL_PREFIX || &suffix[..site.suffix.len()] != site.suffix {
            return Err(Failure::rejected("补丁周边指令不匹配"));
        }
        let actual = read_bytes::<5>(base + site.rva)?;
        if actual == BYPASS {
            enabled += 1;
        } else if actual != site.original {
            return Err(Failure::rejected("调用指令冲突，未修改"));
        }
    }
    match enabled {
        0 => Ok(PatchState::Original),
        2 => Ok(PatchState::Enabled),
        _ => Err(Failure::rejected("只有一处已修改，拒绝混合补丁状态")),
    }
}

struct OtherThread {
    handle: OwnedHandle,
    suspended: bool,
}

struct Threads(Vec<OtherThread>);

impl Threads {
    fn collect() -> Result<Self, Failure> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(4, 0) };
        if snapshot == INVALID_HANDLE {
            return Err(Failure::win32("枚举线程快照"));
        }
        let snapshot = OwnedHandle(snapshot);
        let process_id = unsafe { GetCurrentProcessId() };
        let current_id = unsafe { GetCurrentThreadId() };
        let mut threads = Self(Vec::new());
        let mut entry = ThreadEntry {
            size: std::mem::size_of::<ThreadEntry>() as u32,
            usage: 0,
            thread_id: 0,
            process_id: 0,
            base_priority: 0,
            delta_priority: 0,
            flags: 0,
        };
        let mut ok = unsafe { Thread32First(snapshot.0, &mut entry) };
        while ok != 0 {
            if entry.process_id == process_id && entry.thread_id != current_id {
                // 仅请求暂停、上下文读取及归属查询，不操作其他进程。
                let handle = unsafe { OpenThread(0x004A, 0, entry.thread_id) };
                if handle.is_null() {
                    let error = Failure::win32("打开进程线程");
                    // 快照后已经结束的线程没有执行补丁点的可能。
                    if error.code != 87 {
                        return Err(error);
                    }
                } else {
                    let handle = OwnedHandle(handle);
                    if unsafe { GetProcessIdOfThread(handle.0) } != process_id {
                        return Err(Failure::rejected("线程归属发生变化"));
                    }
                    threads.0.push(OtherThread {
                        handle,
                        suspended: false,
                    });
                }
            }
            entry.size = std::mem::size_of::<ThreadEntry>() as u32;
            ok = unsafe { Thread32Next(snapshot.0, &mut entry) };
        }
        let error = unsafe { GetLastError() };
        if error != 18 {
            return Err(Failure {
                stage: "枚举进程线程",
                code: error,
            });
        }
        Ok(threads)
    }

    fn suspend(&mut self, base: usize) -> Result<(), Failure> {
        for thread in &mut self.0 {
            if unsafe { SuspendThread(thread.handle.0) } == u32::MAX {
                return Err(Failure::win32("暂停线程，尚未写入补丁"));
            }
            thread.suspended = true;
            let mut context = ThreadContext { words: [0; 179] };
            context.words[0] = 0x00010001;
            if unsafe { GetThreadContext(thread.handle.0, &mut context) } == 0 {
                return Err(Failure::win32("读取线程指令位置，尚未写入补丁"));
            }
            let ip = context.words[46] as usize;
            if (base + 0xDBD0..base + 0xDE60).contains(&ip) {
                return Err(Failure::rejected("下载完成流程已在执行，请退出游戏后重试"));
            }
        }
        Ok(())
    }

    fn resume(&mut self) -> Option<Failure> {
        let mut failure = None;
        for thread in self.0.iter_mut().rev() {
            if thread.suspended {
                if unsafe { ResumeThread(thread.handle.0) } == u32::MAX {
                    failure.get_or_insert_with(|| Failure::win32("恢复线程"));
                } else {
                    thread.suspended = false;
                }
            }
        }
        failure
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        // 正常路径已显式恢复；失败路径再尝试一次，随后关闭全部句柄。
        self.resume();
    }
}

#[derive(Debug)]
struct Recovery {
    bytes: bool,
    cache: bool,
    protection: bool,
    code: u32,
}

#[derive(Debug)]
struct InstallFailure {
    cause: Failure,
    recovery: Option<Recovery>,
}

impl From<Failure> for InstallFailure {
    fn from(cause: Failure) -> Self {
        Self {
            cause,
            recovery: None,
        }
    }
}

fn flush(base: usize) -> bool {
    unsafe {
        FlushInstructionCache(
            GetCurrentProcess(),
            (base + PATCH_PAGE) as *const c_void,
            PAGE_SIZE,
        ) != 0
    }
}

fn protect(base: usize, protection: u32, old: &mut u32) -> bool {
    unsafe {
        VirtualProtect(
            (base + PATCH_PAGE) as *mut c_void,
            PAGE_SIZE,
            protection,
            old,
        ) != 0
    }
}

fn write_sites(base: usize, restore: bool) {
    for site in &SITES {
        let bytes = if restore { site.original } else { BYPASS };
        for (index, byte) in bytes.iter().enumerate() {
            unsafe { std::ptr::write_volatile((base + site.rva + index) as *mut u8, *byte) };
        }
    }
}

fn restore(base: usize, old: u32) -> Recovery {
    let mut ignored = 0;
    if !protect(base, PAGE_EXECUTE_READWRITE, &mut ignored) {
        return Recovery {
            bytes: false,
            cache: false,
            protection: false,
            code: unsafe { GetLastError() },
        };
    }
    write_sites(base, true);
    let bytes = matches!(patch_state(base), Ok(PatchState::Original));
    let cache = flush(base);
    let mut code = if cache { 0 } else { unsafe { GetLastError() } };
    let protection = protect(base, old, &mut ignored);
    if !protection {
        code = unsafe { GetLastError() };
    }
    Recovery {
        bytes,
        cache,
        protection,
        code,
    }
}

// 调用期间快照中其他线程均已暂停：禁止分配堆内存、写日志或调用加载器 API。
fn install_paused(base: usize) -> Result<(), InstallFailure> {
    if patch_state(base)? != PatchState::Original {
        return Err(Failure::rejected("写入前状态发生变化，未修改").into());
    }
    let mut old = 0;
    if !protect(base, PAGE_EXECUTE_READWRITE, &mut old) {
        return Err(Failure::win32("修改页面权限，未写入补丁").into());
    }
    write_sites(base, false);
    let check = match patch_state(base) {
        Ok(PatchState::Enabled) => Ok(()),
        Ok(_) => Err(Failure::rejected("补丁回读不匹配")),
        Err(error) => Err(error),
    };
    let check = check.and_then(|()| {
        if flush(base) {
            Ok(())
        } else {
            Err(Failure::win32("刷新指令缓存"))
        }
    });
    let mut ignored = 0;
    let check = check.and_then(|()| {
        if protect(base, old, &mut ignored) {
            Ok(())
        } else {
            Err(Failure::win32("恢复页面权限"))
        }
    });
    check.map_err(|cause| InstallFailure {
        cause,
        recovery: Some(restore(base, old)),
    })
}

fn log(line: &str) {
    let mut path = [0u16; 32768];
    let length =
        unsafe { GetModuleFileNameW(std::ptr::null_mut(), path.as_mut_ptr(), path.len() as u32) }
            as usize;
    if length == 0 || length >= path.len() {
        return;
    }
    let executable = PathBuf::from(OsString::from_wide(&path[..length]));
    let Some(directory) = executable.parent() else {
        return;
    };
    let directory = directory.join("logs");
    if create_dir_all(&directory).is_err() {
        return;
    }
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.join("rnsamp_dl_compat.log"))
    {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_millis())
            .unwrap_or(0);
        let _ = writeln!(file, "[{time} pid={}] {line}", unsafe {
            GetCurrentProcessId()
        });
    }
}

fn apply(module: &Module) {
    let base = module.0 as usize;
    if let Err(error) = identify(base) {
        log(&format!("版本拒绝：{}；Win32={}", error.stage, error.code));
        return;
    }
    match patch_state(base) {
        Ok(PatchState::Enabled) => {
            log("DFF/TXD 两处已启用，跳过重复安装；长度与 CRC 校验未修改");
            return;
        }
        Err(error) => {
            log(&format!("拒绝安装：{}；Win32={}", error.stage, error.code));
            return;
        }
        Ok(PatchState::Original) => {}
    }
    let mut threads = match Threads::collect() {
        Ok(threads) => threads,
        Err(error) => {
            log(&format!("拒绝安装：{}；Win32={}", error.stage, error.code));
            return;
        }
    };
    let result = match threads.suspend(base) {
        Ok(()) => install_paused(base),
        Err(error) => Err(error.into()),
    };
    let mut resume_error = threads.resume();
    if resume_error.is_some() {
        resume_error = threads.resume();
    }
    // 必须先恢复线程并销毁句柄容器，再进行任何字符串格式化及文件操作。
    drop(threads);
    if let Some(error) = resume_error {
        log(&format!(
            "警告：{}失败；Win32={}；请退出游戏，不将本次安装视为成功",
            error.stage, error.code
        ));
    }
    match result {
        Ok(()) => {
            for site in &SITES {
                log(&format!(
                    "{} 格式预校验已跳过，RVA=0x{:X}",
                    site.name, site.rva
                ));
            }
            if resume_error.is_none() {
                log("安装完成：仅修改两处调用共 10 字节；长度、CRC 与实际加载未修改");
            }
        }
        Err(error) => {
            log(&format!(
                "安装失败：{}；Win32={}",
                error.cause.stage, error.cause.code
            ));
            if let Some(recovery) = error.recovery {
                log(&format!(
                    "恢复结果：原指令={}，指令缓存={}，页面权限={}，Win32={}；任一为 false 时请退出游戏",
                    recovery.bytes, recovery.cache, recovery.protection, recovery.code
                ));
            }
        }
    }
}

unsafe extern "system" fn worker(_parameter: *mut c_void) -> u32 {
    log("自定义模型兼容 ASI v0.1.0：等待 SA-MP 0.3.DL-R1，最多 120 秒");
    let name: Vec<u16> = "samp.dll\0".encode_utf16().collect();
    let start = GetTickCount64();
    while GetTickCount64().wrapping_sub(start) < WAIT_MS {
        let mut handle = std::ptr::null_mut();
        // 获取引用而非裸句柄，等待加载器完成模块初始化，并防止操作期间卸载。
        if GetModuleHandleExW(0, name.as_ptr(), &mut handle) != 0 {
            apply(&Module(handle));
            return 0;
        }
        Sleep(100);
    }
    log("等待 samp.dll 超时，未修改任何模块");
    0
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(_module: Handle, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == 1 {
        // 静态 CRT 需要线程通知，不能调用 DisableThreadLibraryCalls。
        // 不在加载器锁中等待、分配 Rust 线程或执行补丁；线程入口在初始化返回后运行。
        let thread = CreateThread(
            std::ptr::null_mut(),
            0,
            worker,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
        );
        if !thread.is_null() {
            CloseHandle(thread);
        }
    }
    1
}
