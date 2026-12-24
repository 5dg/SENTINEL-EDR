use anyhow::{bail, Result};
use std::{
    collections::HashMap,
    ffi::c_void,
    mem::size_of,
    ptr::{null, null_mut, read_unaligned},
};
use windows_sys::{
    Wdk::System::{
        SystemInformation::{NtQuerySystemInformation, SystemProcessInformation},
        Threading::{NtQueryInformationProcess, ProcessCommandLineInformation},
    },
    Win32::{
        Foundation::{
            CloseHandle, FILETIME, HANDLE, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
            STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
        },
        Security::{
            GetLengthSid, GetTokenInformation, LookupAccountSidW, TokenUser, PSID, TOKEN_QUERY,
            TOKEN_USER,
        },
        System::Threading::{
            GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

const MILLISECONDS_FROM_1601_TO_1970: i64 = 11_644_473_600_000;
const MAX_QUERY_BYTES: u32 = 256 * 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemProcessRecord {
    next_entry_offset: u32,
    _thread_count: u32,
    _working_set_private_size: i64,
    _hard_fault_count: u32,
    _thread_count_high_watermark: u32,
    _cycle_time: u64,
    create_time: i64,
    _user_time: i64,
    _kernel_time: i64,
    image_name: UNICODE_STRING,
    _base_priority: i32,
    process_id: HANDLE,
    parent_process_id: HANDLE,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub started_at_unix_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessDetails {
    pub executable_path: Option<String>,
    pub command_line: Option<String>,
    pub username: Option<String>,
}

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> Option<Self> {
        (!handle.is_null()).then_some(Self(handle))
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

struct AlignedBuffer(Vec<u64>);

impl AlignedBuffer {
    fn with_bytes(bytes: u32) -> Self {
        Self(vec![0; (bytes as usize).div_ceil(size_of::<u64>())])
    }

    fn len(&self) -> usize {
        self.0.len() * size_of::<u64>()
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }

    fn read<T: Copy>(&self, offset: usize) -> Option<T> {
        let end = offset.checked_add(size_of::<T>())?;
        (end <= self.len())
            .then(|| unsafe { read_unaligned(self.0.as_ptr().cast::<u8>().add(offset).cast()) })
    }

    fn string(&self, text: &UNICODE_STRING) -> Option<String> {
        if text.Length == 0 {
            return Some(String::new());
        }
        let offset = (text.Buffer as usize).checked_sub(self.0.as_ptr() as usize)?;
        let units: Option<Vec<u16>> = (0..usize::from(text.Length / 2))
            .map(|index| self.read(offset + index * 2))
            .collect();
        Some(String::from_utf16_lossy(&units?))
    }
}

pub fn list_processes() -> Result<Vec<ProcessEntry>> {
    let mut capacity = 1024 * 1024;
    let buffer = loop {
        let mut buffer = AlignedBuffer::with_bytes(capacity);
        let mut needed = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SystemProcessInformation,
                buffer.as_mut_ptr(),
                capacity,
                &mut needed,
            )
        };
        if status >= 0 {
            break buffer;
        }
        if status != STATUS_INFO_LENGTH_MISMATCH || capacity >= MAX_QUERY_BYTES {
            bail!("list processes failed with status {status:#x}");
        }
        capacity = needed.max(capacity).saturating_add(64 * 1024);
    };

    let mut processes = Vec::new();
    let mut offset = 0;
    loop {
        let Some(record) = buffer.read::<SystemProcessRecord>(offset) else {
            bail!("process list ended unexpectedly");
        };
        let pid = record.process_id as u32;
        let parent_pid = record.parent_process_id as u32;
        if pid != 0 {
            processes.push(ProcessEntry {
                pid,
                parent_pid: (parent_pid != 0).then_some(parent_pid),
                name: buffer.string(&record.image_name).unwrap_or_default(),
                started_at_unix_ms: unix_milliseconds(record.create_time),
            });
        }
        if record.next_entry_offset == 0 {
            return Ok(processes);
        }
        offset += record.next_entry_offset as usize;
    }
}

#[derive(Default)]
pub struct AccountNames(HashMap<Vec<u8>, String>);

impl AccountNames {
    fn lookup(&mut self, sid: PSID) -> Option<String> {
        let length = unsafe { GetLengthSid(sid) } as usize;
        let key = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), length) }.to_vec();
        if let Some(name) = self.0.get(&key) {
            return Some(name.clone());
        }
        let name = account_name(sid)?;
        self.0.insert(key, name.clone());
        Some(name)
    }
}

pub fn process_details(
    pid: u32,
    started_at_unix_ms: Option<i64>,
    accounts: &mut AccountNames,
) -> ProcessDetails {
    let Some(process) =
        OwnedHandle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
    else {
        return ProcessDetails::default();
    };
    if started_at_unix_ms.is_some() && start_time(&process) != started_at_unix_ms {
        return ProcessDetails::default();
    }
    ProcessDetails {
        executable_path: executable_path(&process),
        command_line: command_line(&process),
        username: owner(&process, accounts),
    }
}

fn unix_milliseconds(windows_ticks: i64) -> Option<i64> {
    let milliseconds = windows_ticks / 10_000 - MILLISECONDS_FROM_1601_TO_1970;
    (milliseconds > 0).then_some(milliseconds)
}

fn start_time(process: &OwnedHandle) -> Option<i64> {
    let mut created = FILETIME::default();
    let mut unused = [FILETIME::default(); 3];
    let [exited, kernel, user] = &mut unused;
    if unsafe { GetProcessTimes(process.0, &mut created, exited, kernel, user) } == 0 {
        return None;
    }
    unix_milliseconds((i64::from(created.dwHighDateTime) << 32) | i64::from(created.dwLowDateTime))
}

fn executable_path(process: &OwnedHandle) -> Option<String> {
    let mut path = vec![0_u16; 32_768];
    let mut length = path.len() as u32;
    let found =
        unsafe { QueryFullProcessImageNameW(process.0, 0, path.as_mut_ptr(), &mut length) } != 0;
    (found && length > 0).then(|| String::from_utf16_lossy(&path[..length as usize]))
}

fn command_line(process: &OwnedHandle) -> Option<String> {
    let mut capacity = 1024;
    loop {
        let mut buffer = AlignedBuffer::with_bytes(capacity);
        let mut needed = 0;
        let status = unsafe {
            NtQueryInformationProcess(
                process.0,
                ProcessCommandLineInformation,
                buffer.as_mut_ptr(),
                capacity,
                &mut needed,
            )
        };
        if status >= 0 {
            return buffer.string(&buffer.read(0)?);
        }
        let too_small = [
            STATUS_INFO_LENGTH_MISMATCH,
            STATUS_BUFFER_TOO_SMALL,
            STATUS_BUFFER_OVERFLOW,
        ]
        .contains(&status);
        if !too_small || needed <= capacity {
            return None;
        }
        capacity = needed;
    }
}

fn owner(process: &OwnedHandle, accounts: &mut AccountNames) -> Option<String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = OwnedHandle::new(token)?;
    let mut length = 0;
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut length) };
    let mut buffer = AlignedBuffer::with_bytes(length);
    let found = unsafe {
        GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr(), length, &mut length)
    } != 0;
    if !found {
        return None;
    }
    accounts.lookup(buffer.read::<TOKEN_USER>(0)?.User.Sid)
}

fn account_name(sid: PSID) -> Option<String> {
    let mut name_length = 0;
    let mut domain_length = 0;
    let mut kind = 0;
    unsafe {
        LookupAccountSidW(
            null(),
            sid,
            null_mut(),
            &mut name_length,
            null_mut(),
            &mut domain_length,
            &mut kind,
        )
    };
    let mut name = vec![0_u16; name_length as usize];
    let mut domain = vec![0_u16; domain_length as usize];
    let found = unsafe {
        LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &mut name_length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        )
    } != 0;
    let name = String::from_utf16_lossy(name.get(..name_length as usize)?);
    (found && !name.trim().is_empty()).then_some(name)
}
