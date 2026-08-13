//! Race-resistant creation of credential-bearing export files.

use std::path::Path;

use anyhow::Result;
#[cfg(not(unix))]
use anyhow::bail;

#[cfg(unix)]
mod unix {
    use std::ffi::{CStr, CString, OsStr, OsString, c_void};
    use std::fs::{self, File};
    use std::io::{self, Write};
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};

    use anyhow::{Context, Result, bail};
    use opendisplay::protocol::escape_terminal_text;

    const PRIVATE_FILE_MODE: libc::mode_t = 0o600;
    const UNSAFE_DIRECTORY_MODE_BITS: libc::mode_t = 0o022;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Identity {
        device: u64,
        inode: u64,
    }

    impl Identity {
        fn from_stat(stat: &libc::stat) -> Self {
            Self {
                device: stat.st_dev as u64,
                inode: stat.st_ino,
            }
        }
    }

    struct PinnedParent {
        directory: File,
        leaf: CString,
        leaf_os: OsString,
        supplied_parent: PathBuf,
        canonical_parent: PathBuf,
        identity: Identity,
    }

    impl PinnedParent {
        fn open(path: &Path) -> Result<Self> {
            let (leaf_os, leaf, supplied_parent) = split_target(path)?;
            let directory = walk_parent_without_symlinks(path).with_context(|| {
                format!(
                    "secret output parent is missing, inaccessible, or contains a symlink: {}",
                    terminal_safe_path(path)
                )
            })?;
            let stat = fstat(&directory).context("failed to inspect secret output parent")?;
            validate_private_parent(&directory, &stat)?;

            let canonical_parent = fs::canonicalize(&supplied_parent).with_context(|| {
                format!(
                    "failed to resolve existing secret output parent {}",
                    terminal_safe_path(&supplied_parent)
                )
            })?;
            verify_path_identity(&canonical_parent, Identity::from_stat(&stat), true)
                .context("secret output parent changed while it was being opened")?;

            Ok(Self {
                directory,
                leaf,
                leaf_os,
                supplied_parent,
                canonical_parent,
                identity: Identity::from_stat(&stat),
            })
        }

        fn create_secret(&self, bytes: &[u8]) -> Result<()> {
            self.verify_parent_stable()?;
            let fd = unsafe {
                // SAFETY: the directory fd and NUL-terminated leaf name remain
                // valid for the call. O_EXCL and O_NOFOLLOW make the new leaf
                // atomic and prevent following a pre-existing symlink.
                libc::openat(
                    self.directory.as_raw_fd(),
                    self.leaf.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    libc::c_uint::from(PRIVATE_FILE_MODE),
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed to create new secret output {}",
                        terminal_safe_path(&self.output_path())
                    )
                });
            }
            let mut file = unsafe {
                // SAFETY: openat returned a fresh owned descriptor above.
                File::from_raw_fd(fd)
            };
            let mut cleanup = UncommittedOutput {
                parent_fd: self.directory.as_raw_fd(),
                leaf: &self.leaf,
                committed: false,
            };

            fchmod_private(&file).context("failed to set secret output mode 0600")?;
            let initial = fstat(&file).context("failed to inspect new secret output")?;
            validate_private_output(&file, &initial)?;

            file.write_all(bytes)
                .context("failed to write complete secret output")?;
            file.sync_all().context("failed to sync secret output")?;

            let final_stat = fstat(&file).context("failed to re-inspect secret output")?;
            if Identity::from_stat(&final_stat) != Identity::from_stat(&initial) {
                bail!("secret output descriptor identity changed while writing");
            }
            validate_private_output(&file, &final_stat)?;
            self.verify_parent_stable()?;
            verify_path_identity(&self.output_path(), Identity::from_stat(&final_stat), false)
                .context("secret output path changed while writing")?;
            self.directory
                .sync_all()
                .context("failed to sync secret output directory")?;
            self.verify_parent_stable()?;
            verify_path_identity(&self.output_path(), Identity::from_stat(&final_stat), false)
                .context("secret output path changed after syncing")?;

            cleanup.committed = true;
            Ok(())
        }

        fn output_path(&self) -> PathBuf {
            self.canonical_parent.join(&self.leaf_os)
        }

        fn verify_parent_stable(&self) -> Result<()> {
            let stat =
                fstat(&self.directory).context("failed to re-inspect secret output parent")?;
            if Identity::from_stat(&stat) != self.identity {
                bail!("secret output parent descriptor identity changed");
            }
            validate_private_parent(&self.directory, &stat)?;
            let canonical_now = fs::canonicalize(&self.supplied_parent)
                .context("secret output parent path no longer resolves")?;
            if canonical_now != self.canonical_parent {
                bail!("secret output parent path changed while writing");
            }
            verify_path_identity(&canonical_now, self.identity, true)
                .context("secret output parent path identity changed")
        }
    }

    struct UncommittedOutput<'a> {
        parent_fd: RawFd,
        leaf: &'a CStr,
        committed: bool,
    }

    impl Drop for UncommittedOutput<'_> {
        fn drop(&mut self) {
            if !self.committed {
                unsafe {
                    // SAFETY: the pinned parent outlives this guard and leaf is
                    // a valid C string. Cleanup is best effort on an error path.
                    libc::unlinkat(self.parent_fd, self.leaf.as_ptr(), 0);
                }
            }
        }
    }

    pub(super) fn write_new_secret(path: &Path, bytes: &[u8]) -> Result<()> {
        PinnedParent::open(path)?.create_secret(bytes)
    }

    fn split_target(path: &Path) -> Result<(OsString, CString, PathBuf)> {
        if path.as_os_str().is_empty() {
            bail!("secret output path cannot be empty");
        }
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            bail!("secret output path must not contain parent-directory traversal (`..`)");
        }
        let leaf_os = match path.components().next_back() {
            Some(Component::Normal(leaf)) => leaf.to_os_string(),
            _ => bail!("secret output path must end in a new file name"),
        };
        let leaf = c_string(&leaf_os).context("secret output file name contains a NUL byte")?;
        let supplied_parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Ok((leaf_os, leaf, supplied_parent))
    }

    fn walk_parent_without_symlinks(path: &Path) -> io::Result<File> {
        let base = if path.is_absolute() {
            open_directory(Path::new("/"))?
        } else {
            open_directory(Path::new("."))?
        };
        let mut current = base;
        let component_count = path.components().count();
        for (index, component) in path.components().enumerate() {
            if index + 1 == component_count {
                break;
            }
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => current = openat_directory(&current, name)?,
                Component::ParentDir => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "parent traversal is forbidden",
                    ));
                }
                Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "path prefix is unsupported",
                    ));
                }
            }
        }
        Ok(current)
    }

    fn open_directory(path: &Path) -> io::Result<File> {
        let path = c_string(path.as_os_str())?;
        let fd = unsafe {
            // SAFETY: path is a valid NUL-terminated string.
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        owned_file(fd)
    }

    fn openat_directory(parent: &File, name: &OsStr) -> io::Result<File> {
        let name = c_string(name)?;
        let fd = unsafe {
            // SAFETY: parent is an open directory and name remains valid for
            // the call. O_NOFOLLOW rejects a symlink component.
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        owned_file(fd)
    }

    fn owned_file(fd: RawFd) -> io::Result<File> {
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe {
                // SAFETY: the successful syscall returned a fresh descriptor.
                File::from_raw_fd(fd)
            })
        }
    }

    fn c_string(value: &OsStr) -> io::Result<CString> {
        CString::new(value.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
    }

    fn fstat(file: &File) -> io::Result<libc::stat> {
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        let result = unsafe {
            // SAFETY: stat points to valid writable storage for fstat.
            libc::fstat(file.as_raw_fd(), stat.as_mut_ptr())
        };
        if result == 0 {
            Ok(unsafe {
                // SAFETY: a successful fstat initialized the structure.
                stat.assume_init()
            })
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn fchmod_private(file: &File) -> io::Result<()> {
        let result = unsafe {
            // SAFETY: file is a live owned descriptor.
            libc::fchmod(file.as_raw_fd(), PRIVATE_FILE_MODE)
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn validate_private_parent(directory: &File, stat: &libc::stat) -> Result<()> {
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            bail!("secret output parent is not a directory");
        }
        let effective_uid = unsafe {
            // SAFETY: geteuid has no preconditions.
            libc::geteuid()
        };
        if stat.st_uid != effective_uid {
            bail!("secret output parent is not owned by the current operator");
        }
        if stat.st_mode & UNSAFE_DIRECTORY_MODE_BITS != 0 {
            bail!("secret output parent is group- or world-writable");
        }
        reject_allow_acl(directory).context("secret output parent has an unsafe access ACL")
    }

    fn validate_private_output(file: &File, stat: &libc::stat) -> Result<()> {
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            bail!("secret output is not a regular file");
        }
        let effective_uid = unsafe {
            // SAFETY: geteuid has no preconditions.
            libc::geteuid()
        };
        if stat.st_uid != effective_uid {
            bail!("secret output is not owned by the current operator");
        }
        if stat.st_nlink != 1 {
            bail!("secret output has an unexpected hard-link count");
        }
        if stat.st_mode & 0o777 != PRIVATE_FILE_MODE {
            bail!("secret output permissions are not exactly mode 0600");
        }
        reject_allow_acl(file).context("secret output inherited an unsafe access ACL")
    }

    fn verify_path_identity(path: &Path, expected: Identity, directory: bool) -> Result<()> {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("failed to inspect path {}", terminal_safe_path(path)))?;
        use std::os::unix::fs::MetadataExt;
        if metadata.file_type().is_symlink() {
            bail!("path became a symlink: {}", terminal_safe_path(path));
        }
        if directory != metadata.is_dir() {
            bail!("path type changed: {}", terminal_safe_path(path));
        }
        let actual = Identity {
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        if actual != expected {
            bail!("path identity changed: {}", terminal_safe_path(path));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn reject_allow_acl(file: &File) -> Result<()> {
        type Acl = *mut c_void;
        type AclEntry = *mut c_void;

        const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
        const ACL_FIRST_ENTRY: libc::c_int = 0;
        const ACL_NEXT_ENTRY: libc::c_int = -1;
        const ACL_EXTENDED_ALLOW: libc::c_int = 1;

        unsafe extern "C" {
            fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> Acl;
            fn acl_get_entry(acl: Acl, entry_id: libc::c_int, entry: *mut AclEntry) -> libc::c_int;
            fn acl_get_tag_type(entry: AclEntry, tag: *mut libc::c_int) -> libc::c_int;
            fn acl_free(object: *mut c_void) -> libc::c_int;
        }

        let acl = unsafe {
            // SAFETY: fd is valid and ACL_TYPE_EXTENDED is the macOS ACL type.
            acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED)
        };
        if acl.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(error).context("failed to inspect extended ACL");
        }

        struct AclGuard(*mut c_void);
        impl Drop for AclGuard {
            fn drop(&mut self) {
                unsafe {
                    // SAFETY: this pointer was returned by acl_get_fd_np.
                    acl_free(self.0);
                }
            }
        }
        let _guard = AclGuard(acl);
        let mut entry: AclEntry = std::ptr::null_mut();
        let mut selector = ACL_FIRST_ENTRY;
        loop {
            let result = unsafe {
                // SAFETY: acl and entry output pointer are valid.
                acl_get_entry(acl, selector, &mut entry)
            };
            if result != 0 {
                let error = io::Error::last_os_error();
                if selector == ACL_NEXT_ENTRY && error.raw_os_error() == Some(libc::EINVAL) {
                    return Ok(());
                }
                return Err(error).context("failed to enumerate extended ACL");
            }
            let mut tag = 0;
            if unsafe {
                // SAFETY: a successful acl_get_entry returned a valid entry.
                acl_get_tag_type(entry, &mut tag)
            } != 0
            {
                return Err(io::Error::last_os_error()).context("failed to inspect ACL entry");
            }
            if tag == ACL_EXTENDED_ALLOW {
                bail!("an extended ALLOW ACL entry is present");
            }
            selector = ACL_NEXT_ENTRY;
        }
    }

    #[cfg(target_os = "linux")]
    fn reject_allow_acl(file: &File) -> Result<()> {
        const MAX_XATTR_NAMES: usize = 64 * 1024;
        let length = unsafe {
            // SAFETY: a null buffer with length zero queries the required size.
            libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0)
        };
        if length < 0 {
            let error = io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(libc::ENOTSUP | libc::EOPNOTSUPP)) {
                return Ok(());
            }
            return Err(error).context("failed to list access-control attributes");
        }
        let length = usize::try_from(length).context("invalid access-control attribute length")?;
        if length > MAX_XATTR_NAMES {
            bail!("access-control attribute list is unexpectedly large");
        }
        if length == 0 {
            return Ok(());
        }
        let mut names = vec![0_u8; length];
        let actual = unsafe {
            // SAFETY: names has the queried writable capacity for this fd.
            libc::flistxattr(
                file.as_raw_fd(),
                names.as_mut_ptr().cast::<libc::c_char>(),
                names.len(),
            )
        };
        if actual < 0 {
            return Err(io::Error::last_os_error())
                .context("failed to read access-control attributes");
        }
        names.truncate(usize::try_from(actual).context("invalid attribute-list length")?);
        if names.split(|byte| *byte == 0).any(|name| {
            matches!(
                name,
                b"system.posix_acl_access" | b"system.posix_acl_default"
            )
        }) {
            bail!("a POSIX access or inheritance ACL is present");
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn reject_allow_acl(_file: &File) -> Result<()> {
        bail!("secure ACL validation is not supported on this Unix platform")
    }

    fn terminal_safe_path(path: &Path) -> String {
        escape_terminal_text(&path.to_string_lossy()).into_owned()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        fn private_tempdir() -> tempfile::TempDir {
            let directory = tempfile::tempdir().unwrap();
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
            directory
        }

        fn canonical_root(directory: &tempfile::TempDir) -> PathBuf {
            fs::canonicalize(directory.path()).unwrap()
        }

        #[test]
        fn creates_exact_private_bytes_without_overwriting() {
            let directory = private_tempdir();
            let output = canonical_root(&directory).join("config.bin");
            write_new_secret(&output, b"credential bytes").unwrap();
            assert_eq!(fs::read(&output).unwrap(), b"credential bytes");
            let metadata = fs::metadata(&output).unwrap();
            assert_eq!(metadata.mode() & 0o777, 0o600);
            assert_eq!(metadata.nlink(), 1);

            let error = write_new_secret(&output, b"replacement").unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("failed to create new secret output")
            );
            assert_eq!(fs::read(&output).unwrap(), b"credential bytes");
        }

        #[test]
        fn rejects_symlink_ancestry_and_destination_symlinks() {
            let directory = private_tempdir();
            let root = canonical_root(&directory);
            let real_parent = root.join("real");
            fs::create_dir(&real_parent).unwrap();
            fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700)).unwrap();
            let alias = root.join("alias");
            symlink(&real_parent, &alias).unwrap();
            assert!(write_new_secret(&alias.join("secret"), b"secret").is_err());
            assert!(!real_parent.join("secret").exists());

            let outside = root.join("outside");
            fs::write(&outside, b"unchanged").unwrap();
            let destination = real_parent.join("destination");
            symlink(&outside, &destination).unwrap();
            assert!(write_new_secret(&destination, b"secret").is_err());
            assert_eq!(fs::read(outside).unwrap(), b"unchanged");
        }

        #[test]
        fn rejects_parent_traversal_and_unsafe_parent_permissions() {
            let directory = private_tempdir();
            let parent = canonical_root(&directory).join("private");
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
            let traversal = parent.join("..").join("private").join("secret");
            let error = write_new_secret(&traversal, b"secret").unwrap_err();
            assert!(error.to_string().contains("parent-directory traversal"));

            fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
            let error = write_new_secret(&parent.join("secret"), b"secret").unwrap_err();
            assert!(format!("{error:#}").contains("group- or world-writable"));
        }

        #[test]
        fn detects_parent_path_replacement_and_removes_uncommitted_output() {
            let directory = private_tempdir();
            let root = canonical_root(&directory);
            let parent = root.join("private");
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
            let output = parent.join("secret");
            let pinned = PinnedParent::open(&output).unwrap();

            let moved = root.join("moved");
            fs::rename(&parent, &moved).unwrap();
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
            let error = pinned.create_secret(b"secret").unwrap_err();
            assert!(error.to_string().contains("parent path"));
            assert!(!parent.join("secret").exists());
            assert!(!moved.join("secret").exists());
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn rejects_macos_allow_acl_on_parent() {
            use std::process::Command;

            let directory = private_tempdir();
            let parent = canonical_root(&directory).join("private");
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
            let status = Command::new("/bin/chmod")
                .args(["+a", "everyone allow read"])
                .arg(&parent)
                .status()
                .unwrap();
            assert!(status.success());
            let error = write_new_secret(&parent.join("secret"), b"secret").unwrap_err();
            assert!(format!("{error:#}").contains("unsafe access ACL"));
        }
    }
}

/// Write a credential-bearing value to a new file without following attacker-
/// controlled paths or inheriting access grants.
pub(crate) fn write_new_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        unix::write_new_secret(path, bytes)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, bytes);
        bail!("secure secret export is currently supported only on Unix platforms")
    }
}
