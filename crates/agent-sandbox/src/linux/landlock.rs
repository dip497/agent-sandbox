use std::ffi::CString;
use std::io;
use std::path::Path;

const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;
const RULE_PATH_BENEATH: libc::c_int = 1;
/// Rights that apply to a file rather than a directory: EXECUTE, WRITE_FILE,
/// READ_FILE, TRUNCATE, IOCTL_DEV. Landlock rejects directory rights on a file.
const FILE_RIGHTS: u64 = 0b111 | (1 << 14) | (1 << 15);

pub const READ_ONLY: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
pub const READ_EXECUTE: u64 = READ_ONLY | ACCESS_FS_EXECUTE;
pub const READ_WRITE_FILE: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE;

/// Every filesystem right this kernel's Landlock ABI knows (ABI 1: bits 0-12,
/// 2: REFER, 3: TRUNCATE, 5: IOCTL_DEV).
pub fn all_fs_rights(abi: i64) -> u64 {
    let mut rights = (1u64 << 13) - 1;
    if abi >= 2 {
        rights |= 1 << 13;
    }
    if abi >= 3 {
        rights |= 1 << 14;
    }
    if abi >= 5 {
        rights |= 1 << 15;
    }
    rights
}

/// Folder rights without EXECUTE: the chat folder can be read and written but
/// nothing written there can be run as a program.
pub fn folder_rights_without_execute(abi: i64) -> u64 {
    all_fs_rights(abi) & !ACCESS_FS_EXECUTE
}

/// Scope bits this kernel accepts. RHEL 9.7 (5.14.0-611) reports ABI 6 but
/// refuses SCOPE_SIGNAL with EINVAL while accepting SCOPE_ABSTRACT_UNIX_SOCKET,
/// so each bit is probed rather than trusted from the ABI number.
pub fn supported_scopes() -> u64 {
    [SCOPE_ABSTRACT_UNIX_SOCKET, SCOPE_SIGNAL]
        .into_iter()
        .filter(|&bit| {
            let attr = RulesetAttr { handled_access_fs: 1, handled_access_net: 0, scoped: bit };
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    &attr as *const RulesetAttr,
                    std::mem::size_of::<RulesetAttr>(),
                    0u32,
                )
            };
            if fd >= 0 {
                unsafe { libc::close(fd as libc::c_int) };
            }
            fd >= 0
        })
        .fold(0, |acc, bit| acc | bit)
}

pub fn signals_scoped() -> bool {
    supported_scopes() & SCOPE_SIGNAL != 0
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

pub struct Ruleset {
    fd: libc::c_int,
    abi: i64,
}

impl Ruleset {
    /// Handles every filesystem right the ABI knows, TCP bind and connect from
    /// ABI 4 (no network rule is ever added, so both are denied), and the scope
    /// bits the kernel accepts.
    pub fn new(abi: i64) -> io::Result<Ruleset> {
        let attr = RulesetAttr {
            handled_access_fs: all_fs_rights(abi),
            handled_access_net: if abi >= 4 { ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP } else { 0 },
            scoped: supported_scopes(),
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Ruleset { fd: fd as libc::c_int, abi })
    }

    pub fn abi(&self) -> i64 {
        self.abi
    }

    /// Allows `access` beneath `path`. A path that does not exist is skipped,
    /// so one rule list serves distributions with and without /lib64, /sbin.
    pub fn allow(&self, path: &Path, access: u64) -> io::Result<()> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
        let path_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if path_fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(err);
        }
        let is_dir = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            libc::fstat(path_fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        };
        let access = if is_dir { access } else { access & FILE_RIGHTS };
        let attr = PathBeneathAttr { allowed_access: access & all_fs_rights(self.abi), parent_fd: path_fd };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd,
                RULE_PATH_BENEATH,
                &attr as *const PathBeneathAttr,
                0u32,
            )
        };
        unsafe { libc::close(path_fd) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Applies the ruleset to this process and everything it starts. Callers
    /// must have set no_new_privs first.
    pub fn restrict_self(self) -> io::Result<()> {
        let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, self.fd, 0u32) };
        unsafe { libc::close(self.fd) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_follow_the_abi() {
        assert_eq!(all_fs_rights(1), (1 << 13) - 1);
        assert_eq!(all_fs_rights(6), (1 << 16) - 1);
        assert_eq!(folder_rights_without_execute(6) & ACCESS_FS_EXECUTE, 0);
    }
}
