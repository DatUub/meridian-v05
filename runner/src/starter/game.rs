// SPDX-License-Identifier: GPL-3.0-only
//! The started build and its game process, seen from outside: memory, modules, windows, and the
//! remote threads that load the DLL and call it (CreateRemoteThread with
//! LoadLibraryW, as Microsoft documents both).

use std::ffi::c_void;
use std::mem::{size_of, transmute, zeroed};
use std::ops::Deref;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, FILETIME, GetLastError,
    HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, RECT, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W,
    Process32FirstW, Process32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_ALL_ACCESS, MEM_COMMIT, MEM_FREE, MEM_PRIVATE, MEM_RELEASE,
    MEM_RESERVE, MEMORY_BASIC_INFORMATION, MapViewOfFile, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx, VirtualQueryEx,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateRemoteThread, GetCurrentProcess, GetExitCodeProcess,
    GetExitCodeThread, GetProcessTimes, IsWow64Process, OpenProcess, PROCESS_CREATE_THREAD,
    PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE, QueryFullProcessImageNameW, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GW_OWNER, GetWindow, GetWindowRect, GetWindowThreadProcessId, IsWindowVisible,
    PostMessageW, SC_CLOSE, WM_SYSCOMMAND,
};

use super::tree::Tree;
use crate::shared::Shared;

/// What the build prints goes into these files.
pub const STDOUT: &str = "game-stdout.txt";
pub const STDERR: &str = "game-stderr.txt";
pub const DLL_NAME: &str = "runner_camera.dll";

/// How the title's image is found in the started process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Image {
    /// A module whose name holds the start of the title's BLAKE3, or private
    /// memory with the title's PE header.
    Module,
    /// The dummy prints its fake image's address (tests only).
    Printed,
}

/// Everything needed to start a build.
#[derive(Clone, Debug)]
pub struct Target {
    pub exe: PathBuf,
    pub args: Vec<String>,
    /// The only changes to our own environment; `None` removes a name.
    pub env: Vec<(String, Option<String>)>,
    pub image: Image,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub size: u64,
}

impl Module {
    pub fn holds(&self, address: u64) -> bool {
        (self.base..self.base + self.size).contains(&address)
    }
}

#[derive(Clone, Debug)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn text(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

pub(super) fn last_error(what: &str) -> String {
    // SAFETY: no arguments.
    format!("{what}: Windows error {}", unsafe { GetLastError() })
}

/// All running processes.
pub fn processes() -> Result<Vec<Process>, String> {
    let mut found = Vec::new();
    // SAFETY: the snapshot is closed; the entry has its size set.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(last_error("the process list can't be read"));
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut e);
        while more != 0 {
            let (pid, parent) = (e.th32ProcessID, e.th32ParentProcessID);
            found.push(Process { pid, parent, name: text(&e.szExeFile) });
            more = Process32NextW(snapshot, &mut e);
        }
        CloseHandle(snapshot);
    }
    if found.is_empty() { Err("the process list is empty".into()) } else { Ok(found) }
}

/// One process of the started tree. While it is open here, Windows does not
/// give its process ID to another one.
pub struct Member {
    handle: OwnedHandle,
    pub pid: u32,
    /// The path of its program, which Windows no longer tells after its end.
    path: String,
    /// Its window was asked to close.
    asked: bool,
}

/// The started build, and which process of its tree is the game: the started
/// one, or one that it has started. All that is done to "the game" goes to
/// that process ([`Deref`]).
pub struct Game {
    tree: Tree,
    /// The started process, then the others that were seen in its tree.
    members: Vec<Member>,
    /// How many processes the tree had had at the last look.
    looked: u32,
    /// Which of them is the game, once it is known.
    game: Option<usize>,
}

impl Deref for Game {
    type Target = Member;

    /// The started process, as long as the game is not known.
    fn deref(&self) -> &Member {
        &self.members[self.game.unwrap_or(0)]
    }
}

impl Game {
    /// Starts the build in the folder `out`, with its output going there too.
    /// When the runner itself is elevated (Administrator), untrusted `--build`
    /// binaries are launched with a de-elevated Medium-integrity LUA token so
    /// community builds never inherit Admin privileges (M2).
    pub fn start(target: &Target, out: &Path) -> Result<Game, String> {
        if deelevate::is_current_process_elevated() {
            return deelevate::spawn_game_deelevated(target, out);
        }
        let file =
            |name: &str| std::fs::File::create(out.join(name)).map_err(|e| format!("{name}: {e}"));
        let mut c = std::process::Command::new(&target.exe);
        c.args(&target.args).current_dir(out);
        for (name, value) in &target.env {
            match value {
                Some(value) => c.env(name, value),
                None => c.env_remove(name),
            };
        }
        c.stdin(std::process::Stdio::null());
        c.stdout(file(STDOUT)?).stderr(file(STDERR)?);
        // Its own hidden console: a Ctrl+C for the runner is not one for it.
        // It runs only once it is in the job, so that no child is missed.
        c.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
        let failed = |e: String| format!("{} did not start: {e}", target.exe.display());
        let mut child = c.spawn().map_err(|e| failed(e.to_string()))?;
        let started = Tree::of(&child).and_then(|tree| {
            let handle = child.as_handle().try_clone_to_owned().map_err(|e| e.to_string())?;
            Ok((tree, Member::new(handle, child.id())))
        });
        match started {
            Ok((tree, member)) => Ok(Game { tree, members: vec![member], looked: 0, game: None }),
            Err(e) => {
                let _ = child.kill();
                Err(failed(e))
            }
        }
    }

    /// The build has started other processes, and none of them all is known as
    /// the game yet.
    pub fn is_unclear(&self) -> bool {
        self.game.is_none() && self.members.len() > 1
    }

    /// The started process is not the game, or may not be.
    pub fn is_tree(&self) -> bool {
        self.game.map_or_else(|| self.is_unclear(), |i| i > 0)
    }

    /// Opens the processes that are new in the tree, and answers with them.
    /// Windows adds a console host to a console program, and its crash reporter
    /// to one that crashes. They do not count: the build has not started them.
    pub fn look_around(&mut self) -> Vec<String> {
        let mut new = vec![];
        let ever = self.tree.ever();
        if ever == self.looked {
            return new;
        }
        self.looked = ever;
        for pid in self.tree.pids() {
            if self.members.iter().all(|m| m.pid != pid)
                && let Some(member) = Member::open(pid)
                && self.tree.holds(member.handle())
                && !member.is_from_windows()
            {
                new.push(member.text());
                self.members.push(member);
            }
        }
        new
    }

    /// The started process first.
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// The process that is the game from now on. If it is the started one, the
    /// tree no longer ends with the runner.
    pub fn is(&mut self, member: usize) -> Result<(), String> {
        self.game = Some(member);
        if member == 0 { self.let_go() } else { Ok(()) }
    }

    /// Whatever still runs stays when the runner ends.
    pub fn let_go(&self) -> Result<(), String> {
        self.tree.ends_with_us(false)
    }

    /// The process `pid`, if the build has started it or is it.
    pub fn of_tree(&self, pid: u32) -> Option<Member> {
        // Nothing of another program is opened.
        let listed = self.tree.pids().contains(&pid);
        let member = listed.then(|| Member::open(pid))??;
        (self.tree.holds(member.handle()) && !member.is_from_windows()).then_some(member)
    }

    /// Whether a process of the tree runs.
    pub fn runs(&mut self) -> bool {
        self.look_around();
        self.members.iter().any(|m| m.exit_code().is_none())
    }

    /// Ends the whole tree by force.
    pub fn end_tree(&self) {
        self.tree.end();
    }

    /// The exit code, once the game has ended. As long as nobody knows which
    /// process is the game, the whole tree must have ended, and the code is
    /// that of the started process.
    pub fn ended(&mut self) -> Option<u32> {
        let code = self.exit_code()?;
        // Looked at after its end: it can start nothing more.
        if self.game.is_none() && self.runs() { None } else { Some(code) }
    }

    /// Total kernel + user CPU time of the game process in seconds, and of the
    /// whole tree as long as the game is not known.
    pub fn cpu_seconds(&self) -> Result<f64, String> {
        if self.is_unclear() {
            return self
                .tree
                .cpu_seconds()
                .ok_or_else(|| last_error("reading the tree's CPU time"));
        }
        let mut created: FILETIME = unsafe { zeroed() };
        let mut exited: FILETIME = unsafe { zeroed() };
        let mut kernel: FILETIME = unsafe { zeroed() };
        let mut user: FILETIME = unsafe { zeroed() };
        // SAFETY: valid process handle and output structs.
        let ok = unsafe {
            GetProcessTimes(self.handle(), &mut created, &mut exited, &mut kernel, &mut user)
        };
        if ok == 0 {
            return Err(last_error("reading process CPU times"));
        }
        let ticks =
            |ft: FILETIME| (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
        Ok((ticks(kernel) + ticks(user)) as f64 * 1e-7)
    }
}

impl Member {
    fn new(handle: OwnedHandle, pid: u32) -> Member {
        let mut path = [0; 1024];
        let mut size = path.len() as u32;
        // SAFETY: a valid handle; writes at most `size` characters.
        unsafe {
            QueryFullProcessImageNameW(handle.as_raw_handle(), 0, path.as_mut_ptr(), &mut size)
        };
        Member { handle, pid, path: text(&path), asked: false }
    }

    fn open(pid: u32) -> Option<Member> {
        let rights = PROCESS_QUERY_INFORMATION
            | PROCESS_SYNCHRONIZE
            | PROCESS_VM_OPERATION
            | PROCESS_VM_READ
            | PROCESS_VM_WRITE
            | PROCESS_CREATE_THREAD
            | PROCESS_DUP_HANDLE;
        // SAFETY: the handle is our own if there is one.
        unsafe {
            let handle = OpenProcess(rights, 0, pid);
            let handle = (!handle.is_null()).then(|| OwnedHandle::from_raw_handle(handle))?;
            Some(Member::new(handle, pid))
        }
    }

    fn handle(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }

    /// The exit code, once this process has ended.
    pub fn exit_code(&self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: a valid handle; writes one number.
        let ended = unsafe {
            WaitForSingleObject(self.handle(), 0) == WAIT_OBJECT_0
                && GetExitCodeProcess(self.handle(), &mut code) != 0
        };
        ended.then_some(code)
    }

    fn is_from_windows(&self) -> bool {
        let mut buf = [0u16; 260];
        let len = unsafe { windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        let sysdir = if len > 0 && len < buf.len() {
            String::from_utf16_lossy(&buf[..len])
        } else {
            r"C:\Windows\System32".into()
        };
        ["conhost.exe", "WerFault.exe"]
            .iter()
            .any(|name| self.path.eq_ignore_ascii_case(&format!(r"{sysdir}\{name}")))
    }

    /// The file name of its program.
    pub fn name(&self) -> &str {
        self.path.rsplit('\\').next().unwrap_or_default()
    }

    pub fn text(&self) -> String {
        format!("process {} ({})", self.pid, self.name())
    }

    pub fn read(&self, at: u64, buffer: &mut [u8]) -> Result<(), String> {
        let mut done = 0;
        // SAFETY: writes at most the buffer's length.
        let ok = unsafe {
            ReadProcessMemory(
                self.handle(),
                at as *const c_void,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut done,
            )
        };
        if ok == 0 || done != buffer.len() {
            return Err(last_error(&format!("reading {at:#x}")));
        }
        Ok(())
    }

    pub fn read_u32(&self, at: u64) -> Result<u32, String> {
        let mut b = [0; 4];
        self.read(at, &mut b).map(|()| u32::from_le_bytes(b))
    }

    pub fn read_u64(&self, at: u64) -> Result<u64, String> {
        let mut b = [0; 8];
        self.read(at, &mut b).map(|()| u64::from_le_bytes(b))
    }

    /// The pages around `at` that are alike, or none past the last address.
    fn region(&self, at: u64) -> Option<MEMORY_BASIC_INFORMATION> {
        // SAFETY: fills one structure.
        unsafe {
            let mut m: MEMORY_BASIC_INFORMATION = zeroed();
            let size = size_of::<MEMORY_BASIC_INFORMATION>();
            (VirtualQueryEx(self.handle(), at as *const c_void, &mut m, size) != 0).then_some(m)
        }
    }

    /// The protection of the page at `at`; 0 if it can't be told.
    pub fn protection(&self, at: u64) -> u32 {
        self.region(at).map_or(0, |m| m.Protect)
    }

    /// Whether there is any memory at `at`.
    pub fn is_taken(&self, at: u64) -> bool {
        self.region(at).is_some_and(|m| m.State != MEM_FREE)
    }

    /// Where the private memory blocks start that can be read there.
    pub fn private_blocks(&self) -> Vec<u64> {
        let (mut found, mut at) = (vec![], 0);
        while let Some(m) = self.region(at) {
            let start = m.BaseAddress as u64;
            if m.AllocationBase == m.BaseAddress
                && (m.State, m.Type) == (MEM_COMMIT, MEM_PRIVATE)
                && m.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0
            {
                found.push(start);
            }
            at = start + m.RegionSize as u64;
        }
        found
    }

    pub fn modules(&self) -> Result<Vec<Module>, String> {
        let mut found = Vec::new();
        // SAFETY: the snapshot is closed; the entry has its size set.
        unsafe {
            // The call fails while the process changes its module list.
            let snapshot = (0..50)
                .find_map(|_| {
                    let s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, self.pid);
                    if s != INVALID_HANDLE_VALUE {
                        return Some(s);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                    None
                })
                .ok_or_else(|| last_error("the module list can't be read"))?;
            let mut e: MODULEENTRY32W = zeroed();
            e.dwSize = size_of::<MODULEENTRY32W>() as u32;
            let mut more = Module32FirstW(snapshot, &mut e);
            while more != 0 {
                found.push(Module {
                    name: text(&e.szModule),
                    base: e.modBaseAddr as u64,
                    size: u64::from(e.modBaseSize),
                });
                more = Module32NextW(snapshot, &mut e);
            }
            CloseHandle(snapshot);
        }
        // An empty list proves nothing about our DLL.
        if found.is_empty() { Err("the module list is empty".into()) } else { Ok(found) }
    }

    /// Starts `code` with one argument on a new thread of this process.
    ///
    /// # Safety
    /// `code` is a function of this process that takes the argument.
    unsafe fn start(&self, what: &str, code: u64, argument: u64) -> Result<OwnedHandle, String> {
        // SAFETY: as promised by the caller; the thread's handle is our own.
        unsafe {
            let code: unsafe extern "system" fn(*mut c_void) -> u32 = transmute(code as usize);
            let thread = CreateRemoteThread(
                self.handle(),
                std::ptr::null(),
                0,
                Some(code),
                argument as *const c_void,
                0,
                std::ptr::null_mut(),
            );
            if thread.is_null() {
                return Err(last_error(&format!("{what}: CreateRemoteThread")));
            }
            Ok(OwnedHandle::from_raw_handle(thread))
        }
    }

    /// Runs `code` with one argument on a new thread of this process and waits
    /// for its answer.
    ///
    /// # Safety
    /// `code` is a function of this process that takes the argument.
    unsafe fn thread(
        &self,
        what: &str,
        code: u64,
        argument: u64,
        wait: Duration,
    ) -> Result<u32, String> {
        // SAFETY: as promised by the caller.
        let thread = unsafe { self.start(what, code, argument) }?;
        answer(what, &thread, wait)
    }

    /// Whether this is a 64-bit program, as the runner is. Windows gives a
    /// 32-bit one its own user32 and kernel32, at other addresses.
    fn is_64_bit(&self) -> bool {
        let mut is_32_bit = 0;
        // SAFETY: a valid handle; writes one number.
        unsafe { IsWow64Process(self.handle(), &mut is_32_bit) != 0 && is_32_bit == 0 }
    }

    /// Lets this process, which has the focus, put `window` in front.
    pub fn hand_focus_to(&self, window: HWND) -> Result<(), String> {
        let what = "putting the game's window in front";
        // A launcher or a helper of the build can be a 32-bit program. A
        // thread that starts at our address of the function would crash it.
        if !self.is_64_bit() {
            return Err(format!("{what}: {} is a 32-bit program", self.text()));
        }
        let code = system(windows_sys::core::w!("user32.dll"), c"SetForegroundWindow")?;
        // SAFETY: a 64-bit process with a window has user32, at the same
        // address as here; the function takes one window.
        match unsafe { self.thread(what, code, window as u64, Duration::from_secs(1)) }? {
            0 => Err(format!("{what}: Windows refused it")),
            _ => Ok(()),
        }
    }

    /// Runs `code` on a new thread of this process, the game, and waits for
    /// its answer. `bytes` are copied into the game, and their address is the
    /// argument.
    fn call(&self, what: &str, code: u64, bytes: &[u8], wait: Duration) -> Result<u32, String> {
        // SAFETY: the memory and the thread are the game's own; the memory is
        // freed only when no thread of the game can read it.
        unsafe {
            let mut place = std::ptr::null_mut();
            let free = |place| {
                if !bytes.is_empty() {
                    VirtualFreeEx(self.handle(), place, 0, MEM_RELEASE);
                }
            };
            if !bytes.is_empty() {
                let kind = MEM_COMMIT | MEM_RESERVE;
                place = VirtualAllocEx(
                    self.handle(),
                    std::ptr::null(),
                    bytes.len(),
                    kind,
                    PAGE_READWRITE,
                );
                if place.is_null() {
                    return Err(last_error(&format!("{what}: no memory in the game")));
                }
                let from = bytes.as_ptr().cast();
                let done = WriteProcessMemory(
                    self.handle(),
                    place,
                    from,
                    bytes.len(),
                    std::ptr::null_mut(),
                );
                if done == 0 {
                    // The reason first: freeing can change Windows' last error.
                    let why = last_error(&format!("{what}: writing into the game"));
                    free(place);
                    return Err(why);
                }
            }
            // A thread that did not start reads nothing: the memory used to
            // stay in the game, once for each call that failed like this.
            let thread = self.start(what, code, place as u64).inspect_err(|_| free(place))?;
            // Without an answer it stays, because the thread may still read it.
            let answer = answer(what, &thread, wait)?;
            free(place);
            Ok(answer)
        }
    }
}

/// What a thread of [`Member::start`] answers, if it ends within `wait`.
fn answer(what: &str, thread: &OwnedHandle, wait: Duration) -> Result<u32, String> {
    let mut answer = 0;
    // SAFETY: a valid handle; writes one number.
    let answered = unsafe {
        WaitForSingleObject(thread.as_raw_handle(), wait.as_millis() as u32) == WAIT_OBJECT_0
            && GetExitCodeThread(thread.as_raw_handle(), &mut answer) != 0
    };
    if !answered {
        return Err(format!("{what}: no answer within {} s", wait.as_secs()));
    }
    Ok(answer)
}

impl Game {
    pub fn dll(&self) -> Result<Option<Module>, String> {
        let modules = self.modules()?;
        Ok(modules.into_iter().find(|m| m.name.eq_ignore_ascii_case(DLL_NAME)))
    }

    /// Finds the loaded module matching the canonical full path of `expected`.
    pub fn dll_at(&self, expected: &Path) -> Result<Option<Module>, String> {
        let want = std::fs::canonicalize(expected)
            .map_err(|e| format!("{} can't be resolved: {e}", expected.display()))?;
        let want_lower = want.to_string_lossy().to_ascii_lowercase();
        // SAFETY: the snapshot is closed; the entry has its size set.
        unsafe {
            let snapshot = (0..50)
                .find_map(|_| {
                    let s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, self.pid);
                    if s != INVALID_HANDLE_VALUE {
                        return Some(s);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                    None
                })
                .ok_or_else(|| last_error("the module list can't be read"))?;
            let mut e: MODULEENTRY32W = zeroed();
            e.dwSize = size_of::<MODULEENTRY32W>() as u32;
            let mut more = Module32FirstW(snapshot, &mut e);
            let mut matched = None;
            while more != 0 {
                let exe_path = text(&e.szExePath);
                let canon = std::fs::canonicalize(&exe_path)
                    .map(|p| p.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_else(|_| exe_path.to_ascii_lowercase());
                if canon == want_lower {
                    matched = Some(Module {
                        name: text(&e.szModule),
                        base: e.modBaseAddr as u64,
                        size: u64::from(e.modBaseSize),
                    });
                    break;
                }
                more = Module32NextW(snapshot, &mut e);
            }
            CloseHandle(snapshot);
            Ok(matched)
        }
    }

    /// Loads the DLL and finds it in the module list by canonical path.
    pub fn load(&self, dll: &Path) -> Result<Module, String> {
        verify_dll_hash(dll)?;
        let path: Vec<u8> = wide(dll.as_os_str()).iter().flat_map(|c| c.to_le_bytes()).collect();
        let what = "loading the DLL";
        let answer = self.call(
            what,
            system(windows_sys::core::w!("kernel32.dll"), c"LoadLibraryW")?,
            &path,
            Duration::from_secs(30),
        )?;
        if answer == 0 {
            return Err(
                "LoadLibraryW returned 0 (failed to load runner_camera.dll). If security software \
                 has reported something, tell the user and add no exception"
                    .into(),
            );
        }
        match self.dll_at(dll)? {
            Some(m) if answer == m.base as u32 => Ok(m),
            found => Err(format!(
                "LoadLibraryW answered {answer:#x} and the canonical module check shows {found:?}. If \
                 security software has reported something, tell the user and add no exception"
            )),
        }
    }

    /// Calls the DLL's export at `offset`.
    pub fn call_dll(
        &self,
        what: &str,
        dll: &Module,
        offset: u64,
        params: &[u8],
        wait: Duration,
    ) -> Result<u32, String> {
        self.call(what, dll.base + offset, params, wait)
    }

    /// A handle to `section` that is valid in the game.
    pub fn give(&self, section: &Section) -> Result<u64, String> {
        let mut theirs = std::ptr::null_mut();
        // SAFETY: both processes are alive; the game gets the handle.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                section.handle,
                self.handle(),
                &mut theirs,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 { Err(last_error("sharing memory with the game")) } else { Ok(theirs as u64) }
    }

    /// The game's main window: its largest visible one. There is none as long
    /// as it is unclear which process is the game.
    pub fn window(&self) -> Option<HWND> {
        if self.is_unclear() { None } else { largest_window(self.pid) }
    }

    /// Asks the game's main window to close, as its close button does, once.
    /// As long as it is unclear which process is the game, all are asked.
    pub fn ask_to_close(&mut self) -> Result<(), String> {
        let game = self.game.unwrap_or(0);
        if self.game.is_none() {
            self.look_around();
        }
        let unclear = self.is_unclear();
        for (_, m) in self.members.iter_mut().enumerate().filter(|(i, _)| unclear || *i == game) {
            if !m.asked
                && let Some(window) = largest_window(m.pid)
            {
                // SAFETY: a message without pointers.
                if unsafe { PostMessageW(window, WM_SYSCOMMAND, SC_CLOSE as usize, 0) } == 0 {
                    return Err(last_error("asking the window to close"));
                }
                m.asked = true;
            }
        }
        let asked = self.members.iter().any(|m| m.asked);
        if asked { Ok(()) } else { Err("the game has no visible window".into()) }
    }
}

/// The address of a function of kernel32 or user32. It is the same in every
/// process of the same kind until Windows restarts.
fn system(module: windows_sys::core::PCWSTR, name: &std::ffi::CStr) -> Result<u64, String> {
    // SAFETY: a name that ends with 0; we use both modules, so they are loaded.
    let f = unsafe { GetProcAddress(GetModuleHandleW(module), name.as_ptr().cast()) };
    f.map(|f| f as usize as u64).ok_or_else(|| last_error("finding a function of Windows"))
}

/// Where the DLL's exports are, from its start: `start` and `stop`.
/// The DLL is loaded here for a moment; its `DllMain` does nothing.
pub fn exports(dll: &Path) -> Result<[u64; 2], String> {
    let [start, stop, _, _] = exports_all(dll)?;
    Ok([start, stop])
}

/// Verifies `runner_camera.dll` against the build-time embedded SHA-256 digest when present.
pub fn verify_dll_hash(dll: &Path) -> Result<(), String> {
    if let Some(expected) = option_env!("MERIDIAN_RUNNER_DLL_SHA256") {
        verify_dll_hash_against(dll, expected)?;
    }
    Ok(())
}

/// Verifies `dll` bytes match the expected 64-character hex SHA-256 digest.
pub fn verify_dll_hash_against(dll: &Path, expected_hex: &str) -> Result<(), String> {
    use sha2::{Digest as _, Sha256};
    let bytes = std::fs::read(dll).map_err(|e| format!("{} can't be read: {e}", dll.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(format!(
            "{} SHA-256 mismatch (expected {}, got {})",
            dll.display(),
            expected_hex.trim(),
            actual
        ));
    }
    Ok(())
}

/// All four DLL exports: `start`, `stop`, `begin_zone`, `end_zone`, parsed directly from the
/// PE32+ export table on disk without loading or executing the DLL in this process.
pub fn exports_all(dll: &Path) -> Result<[u64; 4], String> {
    let bytes = std::fs::read(dll).map_err(|e| format!("{} can't be read: {e}", dll.display()))?;
    pe64_export_rvas(&bytes, &["start", "stop", "begin_zone", "end_zone"])
        .map_err(|e| format!("{}: {e}", dll.display()))
}

fn pe64_export_rvas<const N: usize>(bytes: &[u8], wanted: &[&str; N]) -> Result<[u64; N], String> {
    let u16_at = |off: usize| -> Result<u16, String> {
        let s = bytes.get(off..off + 2).ok_or("truncated PE header")?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    };
    let u32_at = |off: usize| -> Result<u32, String> {
        let s = bytes.get(off..off + 4).ok_or("truncated PE header")?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    if bytes.get(0..2) != Some(b"MZ") { return Err("not a PE file".into()); }
    let pe = u32_at(0x3c)? as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") { return Err("missing PE signature".into()); }
    let nsec = u16_at(pe + 6)? as usize;
    let opt_size = u16_at(pe + 20)? as usize;
    let opt = pe + 24;
    if u16_at(opt)? != 0x20b { return Err("not a 64-bit PE32+ DLL".into()); }
    let export_rva = u32_at(opt + 112)?;
    let export_size = u32_at(opt + 116)?;
    if export_rva == 0 || export_size == 0 { return Err("DLL has no export table".into()); }

    let sec_table = opt + opt_size;
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let s = sec_table + i * 40;
        let v_size = u32_at(s + 8)?;
        let v_addr = u32_at(s + 12)?;
        let raw_size = u32_at(s + 16)?;
        let raw_ptr = u32_at(s + 20)?;
        sections.push((v_addr, v_size.max(raw_size), raw_ptr, raw_size));
    }
    let rva_to_off = |rva: u32| -> Result<usize, String> {
        for &(va, span, raw, raw_sz) in &sections {
            if rva >= va && rva < va.saturating_add(span) {
                let delta = rva - va;
                if delta < raw_sz {
                    return Ok(raw.saturating_add(delta) as usize);
                }
            }
        }
        Err(format!("RVA {rva:#x} outside PE sections"))
    };

    let exp = rva_to_off(export_rva)?;
    let num_funcs = u32_at(exp + 20)? as usize;
    let num_names = u32_at(exp + 24)? as usize;
    let funcs_off = rva_to_off(u32_at(exp + 28)?)?;
    let names_off = rva_to_off(u32_at(exp + 32)?)?;
    let ords_off = rva_to_off(u32_at(exp + 36)?)?;

    let mut found = [None; N];
    for i in 0..num_names {
        let name_rva = u32_at(names_off + i * 4)?;
        let name_off = rva_to_off(name_rva)?;
        let tail = bytes.get(name_off..).ok_or("truncated export name")?;
        let end = tail.iter().position(|&b| b == 0).ok_or("unterminated export name")?;
        let Ok(name) = std::str::from_utf8(&tail[..end]) else { continue };
        if let Some(slot) = wanted.iter().position(|&w| w == name) {
            let ord = u16_at(ords_off + i * 2)? as usize;
            if ord >= num_funcs { return Err("export ordinal out of bounds".into()); }
            let fn_rva = u32_at(funcs_off + ord * 4)?;
            if fn_rva >= export_rva && fn_rva < export_rva.saturating_add(export_size) {
                return Err(format!("forwarded export '{name}' is not supported"));
            }
            found[slot] = Some(u64::from(fn_rva));
        }
    }
    let mut out = [0u64; N];
    for (i, slot) in found.into_iter().enumerate() {
        out[i] = slot.ok_or_else(|| format!("the DLL has no '{}' export", wanted[i]))?;
    }
    Ok(out)
}

fn largest_window(pid: u32) -> Option<HWND> {
    struct Search {
        pid: u32,
        best: Option<(i64, HWND)>,
    }
    unsafe extern "system" fn each(window: HWND, search: LPARAM) -> i32 {
        // SAFETY: the pointer handed to EnumWindows below.
        unsafe {
            let s = &mut *(search as *mut Search);
            let mut pid = 0;
            GetWindowThreadProcessId(window, &mut pid);
            let own = pid == s.pid && IsWindowVisible(window) != 0;
            if own && GetWindow(window, GW_OWNER).is_null() {
                let mut r: RECT = zeroed();
                GetWindowRect(window, &mut r);
                let size = i64::from(r.right - r.left) * i64::from(r.bottom - r.top);
                if s.best.is_none_or(|(b, _)| size > b) {
                    s.best = Some((size, window));
                }
            }
        }
        1
    }
    let mut search = Search { pid, best: None };
    // SAFETY: the callback runs before this returns.
    unsafe { EnumWindows(Some(each), &raw mut search as LPARAM) };
    search.best.map(|b| b.1)
}

/// The memory shared with the DLL. The starter keeps it, so it can be read
/// after the game is gone. Never unmapped: the starter lives for one run.
pub struct Section {
    handle: HANDLE,
    shared: &'static Shared,
    beat: Arc<AtomicBool>,
}

impl Section {
    pub fn new() -> Result<Section, String> {
        // SAFETY: a new block of zeroes, which is a valid `Shared`.
        let (handle, shared) = unsafe {
            let handle = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                size_of::<Shared>() as u32,
                std::ptr::null(),
            );
            if handle.is_null() {
                return Err(last_error("making shared memory"));
            }
            let map = MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, 0);
            let shared = map.Value.cast::<Shared>().as_ref();
            (handle, shared.ok_or_else(|| last_error("mapping shared memory"))?)
        };
        Ok(Section { handle, shared, beat: Arc::new(AtomicBool::new(true)) })
    }

    pub fn shared(&self) -> &'static Shared {
        self.shared
    }

    /// Shows the DLL that the starter is alive, until the section is dropped.
    pub fn keep_alive(&self) {
        // After `stop_beating` the new thread saw the old "no" and ended at
        // once: the recorder got no sign of life back after its own loop.
        self.beat.store(true, SeqCst);
        let (shared, beat) = (self.shared, self.beat.clone());
        // SAFETY: no arguments.
        let tick = || shared.heartbeat.store(unsafe { GetTickCount64() }, SeqCst);
        tick();
        std::thread::spawn(move || {
            while beat.load(SeqCst) {
                tick();
                std::thread::sleep(Duration::from_millis(250));
            }
        });
    }

    /// Also for the test of a runner that was killed.
    pub fn stop_beating(&self) {
        self.beat.store(false, SeqCst);
    }
}

impl Drop for Section {
    fn drop(&mut self) {
        self.stop_beating();
        // SAFETY: our own handle; the view stays mapped.
        unsafe { CloseHandle(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::time::Instant;

    use super::*;

    #[test]
    fn the_heartbeat_comes_back_after_it_was_stopped() {
        let section = Section::new().unwrap();
        let beat = || section.shared().heartbeat.load(SeqCst);
        section.keep_alive();
        section.stop_beating();
        // Longer than its thread sleeps between two beats: that one has ended.
        std::thread::sleep(Duration::from_millis(400));
        section.keep_alive();
        // The first beat is of `keep_alive` itself, the next ones of its thread.
        let first = beat();
        let from = Instant::now();
        while beat() == first {
            assert!(from.elapsed() < Duration::from_secs(5), "no beat after the first one");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn no_thread_is_started_in_a_32_bit_program() {
        // The 32-bit command line of Windows stands in for a launcher. Its
        // input is a pipe that nobody writes to, so it waits.
        let root = std::env::var("SystemRoot").unwrap_or(r"C:\Windows".into());
        let mut cmd = Command::new(Path::new(&root).join(r"SysWOW64\cmd.exe"));
        cmd.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        // A Windows without 32-bit programs has no such case.
        let Ok(mut launcher) = cmd.creation_flags(CREATE_NO_WINDOW).spawn() else { return };
        let member = Member::open(launcher.id()).unwrap();
        let (is_64_bit, done) = (member.is_64_bit(), member.hand_focus_to(std::ptr::null_mut()));
        // A thread at our 64-bit address of the function would have ended it.
        let runs = member.exit_code().is_none();
        launcher.kill().unwrap();
        launcher.wait().unwrap();
        assert!(!is_64_bit && runs);
        assert!(done.unwrap_err().ends_with("(cmd.exe) is a 32-bit program"));
        assert!(Member::open(std::process::id()).unwrap().is_64_bit());
    }

    #[test]
    fn the_memory_of_a_call_that_fails_is_freed() {
        // A program that never gets to run stands in for the game, so all
        // that changes in its memory is ours. Without the right to write
        // there, the call fails when it has its memory. Without the right to
        // start a thread it would not fail: Windows starts one all the same.
        let mut cmd = Command::new("cmd.exe");
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let mut game = cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED).spawn().unwrap();
        let rights = PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ;
        // SAFETY: the handle is our own if there is one.
        let member = unsafe {
            let handle = OpenProcess(rights, 0, game.id());
            assert!(!handle.is_null());
            Member::new(OwnedHandle::from_raw_handle(handle), game.id())
        };
        let code = system(windows_sys::core::w!("kernel32.dll"), c"GetTickCount").unwrap();
        let before = member.private_blocks();
        let failed = member.call("a test", code, b"some bytes", Duration::from_secs(1));
        let after = member.private_blocks();
        game.kill().unwrap();
        game.wait().unwrap();
        let e = failed.unwrap_err();
        assert!(e.starts_with("a test: writing into the game: Windows error "), "{e}");
        assert_eq!(before, after);
    }

    #[test]
    fn deelevated_restricted_token_strips_elevation_and_quotes_args() {
        let token = deelevate::deelevated_restricted_token().expect("LUA restricted token");
        assert!(!deelevate::token_is_elevated(token.as_raw_handle()), "restricted token must not be elevated");

        let cmd = deelevate::windows_command_line(
            Path::new(r"D:\Builds\My Game\game.exe"),
            &["--flag".into(), "with space".into(), r#"quote"and\"#.into()],
        );
        let text = String::from_utf16_lossy(&cmd[..cmd.len() - 1]);
        assert_eq!(text, r#""D:\Builds\My Game\game.exe" --flag "with space" "quote\"and\\""#);
    }
}

/// De-elevated Medium-integrity LUA token launcher for untrusted `--build` binaries (M2).
mod deelevate {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::fs::OpenOptions;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
    const TOKEN_DUPLICATE: u32 = 0x0002;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const TOKEN_INTEGRITY_LEVEL_CLASS: u32 = 25;
    const LUA_TOKEN: u32 = 0x0004;
    const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenMandatoryLabel {
        label: SidAndAttributes,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count_chars: u32,
        y_count_chars: u32,
        fill_attribute: u32,
        flags: u32,
        show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        std_input: HANDLE,
        std_output: HANDLE,
        std_error: HANDLE,
    }

    #[repr(C)]
    struct ProcessInformation {
        process: HANDLE,
        thread: HANDLE,
        process_id: u32,
        thread_id: u32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: HANDLE, desired_access: u32, token: *mut HANDLE) -> i32;
        fn GetTokenInformation(
            token: HANDLE,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
        fn CreateRestrictedToken(
            existing_token: HANDLE,
            flags: u32,
            disable_sid_count: u32,
            sids_to_disable: *const c_void,
            delete_priv_count: u32,
            privs_to_delete: *const c_void,
            restricted_sid_count: u32,
            sids_to_restrict: *const c_void,
            new_token: *mut HANDLE,
        ) -> i32;
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
        fn GetLengthSid(sid: *mut c_void) -> u32;
        fn SetTokenInformation(
            token: HANDLE,
            class: u32,
            info: *const c_void,
            len: u32,
        ) -> i32;
        fn CreateProcessAsUserW(
            token: HANDLE,
            app_name: *const u16,
            cmd_line: *mut u16,
            proc_attrs: *const c_void,
            thread_attrs: *const c_void,
            inherit_handles: i32,
            creation_flags: u32,
            environment: *const c_void,
            current_dir: *const u16,
            startup_info: *const StartupInfoW,
            process_info: *mut ProcessInformation,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetHandleInformation(object: HANDLE, mask: u32, flags: u32) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn TerminateProcess(process: HANDLE, exit_code: u32) -> i32;
    }

    pub(super) fn token_is_elevated(token: HANDLE) -> bool {
        let mut elevation: u32 = 0;
        let mut len: u32 = 0;
        // SAFETY: valid token handle and 4-byte TokenElevation buffer.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&raw mut elevation).cast(),
                size_of::<u32>() as u32,
                &raw mut len,
            )
        };
        ok != 0 && elevation != 0
    }

    pub(super) fn is_current_process_elevated() -> bool {
        let mut token: HANDLE = null_mut();
        // SAFETY: GetCurrentProcess() pseudo-handle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if ok == 0 || token.is_null() {
            return false;
        }
        // SAFETY: newly opened token handle.
        let owned = unsafe { OwnedHandle::from_raw_handle(token) };
        token_is_elevated(owned.as_raw_handle())
    }

    /// Creates a restricted LUA primary token from the current process token and lowers its
    /// integrity level to Medium (`S-1-16-8192`).
    pub(super) fn deelevated_restricted_token() -> Result<OwnedHandle, String> {
        let mut cur: HANDLE = null_mut();
        let access = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
        // SAFETY: GetCurrentProcess() pseudo-handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), access, &raw mut cur) } == 0 || cur.is_null() {
            return Err(last_error("opening current process token"));
        }
        // SAFETY: newly opened token handle.
        let cur_owned = unsafe { OwnedHandle::from_raw_handle(cur) };

        let mut restricted: HANDLE = null_mut();
        // SAFETY: valid existing token; LUA_TOKEN strips Admin SID and elevated privileges.
        if unsafe {
            CreateRestrictedToken(
                cur_owned.as_raw_handle(),
                LUA_TOKEN,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &raw mut restricted,
            )
        } == 0 || restricted.is_null()
        {
            return Err(last_error("creating LUA restricted token"));
        }
        // SAFETY: newly created restricted token handle.
        let restricted_owned = unsafe { OwnedHandle::from_raw_handle(restricted) };

        // Lower integrity level to Medium (S-1-16-8192) when running above Medium.
        let sid_w: Vec<u16> = "S-1-16-8192\0".encode_utf16().collect();
        let mut sid: *mut c_void = null_mut();
        // SAFETY: valid NUL-terminated SID string; freed with LocalFree below.
        if unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &raw mut sid) } != 0 && !sid.is_null() {
            let label = TokenMandatoryLabel {
                label: SidAndAttributes { sid, attributes: SE_GROUP_INTEGRITY },
            };
            let len = size_of::<TokenMandatoryLabel>() as u32 + unsafe { GetLengthSid(sid) };
            let _ = unsafe {
                SetTokenInformation(
                    restricted_owned.as_raw_handle(),
                    TOKEN_INTEGRITY_LEVEL_CLASS,
                    (&raw const label).cast(),
                    len,
                )
            };
            unsafe { LocalFree(sid) };
        }
        Ok(restricted_owned)
    }

    fn quote_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"')) {
            return arg.to_string();
        }
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    }

    pub(super) fn windows_command_line(exe: &Path, args: &[String]) -> Vec<u16> {
        let mut cmd = quote_arg(&exe.to_string_lossy());
        for arg in args {
            cmd.push(' ');
            cmd.push_str(&quote_arg(arg));
        }
        cmd.encode_utf16().chain([0]).collect()
    }

    fn merged_env_block(changes: &[(String, Option<String>)]) -> Vec<u16> {
        // Case-insensitive keys on Windows; keep canonical casing of last write.
        let mut map: BTreeMap<String, (OsString, OsString)> = BTreeMap::new();
        for (k, v) in std::env::vars_os() {
            map.insert(k.to_string_lossy().to_ascii_uppercase(), (k, v));
        }
        for (name, value) in changes {
            let upper = name.to_ascii_uppercase();
            match value {
                Some(val) => {
                    map.insert(upper, (OsString::from(name), OsString::from(val)));
                }
                None => {
                    map.remove(&upper);
                }
            }
        }
        let mut block = Vec::new();
        for (_, (k, v)) in map {
            block.extend(k.encode_wide());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
        block.push(0);
        block
    }

    fn make_inheritable(handle: HANDLE) -> Result<(), String> {
        // SAFETY: valid file handle owned by this function.
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err(last_error("marking stdio handle inheritable"));
        }
        Ok(())
    }

    pub(super) fn spawn_game_deelevated(target: &Target, out: &Path) -> Result<Game, String> {
        let failed = |e: String| format!("{} did not start (de-elevated): {e}", target.exe.display());
        let token = deelevated_restricted_token().map_err(&failed)?;

        let nul_in = OpenOptions::new().read(true).open("NUL").map_err(|e| failed(format!("NUL: {e}")))?;
        let stdout_f = std::fs::File::create(out.join(STDOUT)).map_err(|e| failed(format!("{STDOUT}: {e}")))?;
        let stderr_f = std::fs::File::create(out.join(STDERR)).map_err(|e| failed(format!("{STDERR}: {e}")))?;
        make_inheritable(nul_in.as_raw_handle()).map_err(&failed)?;
        make_inheritable(stdout_f.as_raw_handle()).map_err(&failed)?;
        make_inheritable(stderr_f.as_raw_handle()).map_err(&failed)?;

        let app_w = wide(target.exe.as_os_str());
        let mut cmd_w = windows_command_line(&target.exe, &target.args);
        let cwd_w = wide(out.as_os_str());
        let env_w = merged_env_block(&target.env);

        // SAFETY: zero-initialized STARTUPINFOW and PROCESS_INFORMATION.
        let mut si: StartupInfoW = unsafe { zeroed() };
        si.cb = size_of::<StartupInfoW>() as u32;
        si.flags = STARTF_USESTDHANDLES;
        si.std_input = nul_in.as_raw_handle();
        si.std_output = stdout_f.as_raw_handle();
        si.std_error = stderr_f.as_raw_handle();
        let mut pi: ProcessInformation = unsafe { zeroed() };

        // SAFETY: restricted token from current process requires no SeAssignPrimaryTokenPrivilege.
        let ok = unsafe {
            CreateProcessAsUserW(
                token.as_raw_handle(),
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                1, // bInheritHandles = TRUE
                CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                env_w.as_ptr().cast(),
                cwd_w.as_ptr(),
                &raw const si,
                &raw mut pi,
            )
        };
        if ok == 0 {
            return Err(failed(last_error("CreateProcessAsUserW")));
        }
        // SAFETY: process and thread handles returned by CreateProcessAsUserW.
        let proc_owned = unsafe { OwnedHandle::from_raw_handle(pi.process) };
        unsafe { CloseHandle(pi.thread) };

        match Tree::of_handle(proc_owned.as_raw_handle(), pi.process_id) {
            Ok(tree) => Ok(Game {
                tree,
                members: vec![Member::new(proc_owned, pi.process_id)],
                looked: 0,
                game: None,
            }),
            Err(e) => {
                unsafe { TerminateProcess(proc_owned.as_raw_handle(), 1) };
                Err(failed(e))
            }
        }
    }
}
