//! Shared Unix private-file checks for local state and explicit private outputs.
//! State callers must additionally pin and verify encrypted record bytes;
//! plaintext callers must use the zeroizing reader and validate their context.
//! No implicit creation, overwrite or repair is performed by a retained read.
//! File identity checks cannot exclude privileged ancestor swaps or rollback.
use anyhow::{ensure, Context, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) fn reject_raw_dot_segments(path: &Path) -> Result<()> {
    let raw = path.as_os_str().as_encoded_bytes();
    ensure!(
        !raw.is_empty()
            && !raw.contains(&0)
            && !raw
                .split(|byte| *byte == b'/' || *byte == b'\\')
                .any(|segment| segment == b"." || segment == b".."),
        "Private state paths must not contain empty, NUL, or dot or parent aliases"
    );
    Ok(())
}

fn absolute(path: &Path) -> Result<PathBuf> {
    reject_raw_dot_segments(path)?;
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    reject_raw_dot_segments(&path)?;
    ensure!(
        path.components().all(|part| matches!(
            part,
            Component::RootDir | Component::Prefix(_) | Component::Normal(_)
        )),
        "Private state paths must not contain dot or parent aliases"
    );
    ensure!(
        path.file_name().is_some(),
        "Private state filename required"
    );
    Ok(path)
}
fn controlled_parent(path: &Path) -> Result<fs::Metadata> {
    reject_raw_dot_segments(path)?;
    ensure!(
        path.is_absolute()
            && path.components().all(|part| matches!(
                part,
                Component::RootDir | Component::Prefix(_) | Component::Normal(_)
            )),
        "Private state parents must not contain dot or parent aliases"
    );
    let components: Vec<_> = path.components().collect();
    ensure!(!components.is_empty(), "Private state parent required");
    let mut traversed = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        traversed.push(component);
        // The final private parent has a stricter owned/nonwritable policy
        // below. Observe it once under that complete policy; ancestors keep
        // their separate root-owned-sticky allowance. No observation is kept
        // across a guard, read, supplied clock or application callback.
        if index + 1 == components.len() {
            break;
        }
        let metadata = fs::symlink_metadata(&traversed)?;
        ensure!(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "Private state parents must be actual nonsymlink directories"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // A root-owned sticky directory (for example /tmp) protects owned
            // child entries while permitting normal private temporary folders.
            // Other shared writable ancestors or foreign-owner paths fail.
            ensure!(
                (metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() })
                    && (metadata.mode() & 0o022 == 0
                        || (metadata.uid() == 0 && metadata.mode() & 0o1000 != 0)),
                "Private state ancestors must be controlled or root-owned sticky directories"
            );
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(&traversed)?;
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0,
            "Private state parent must be owned and disallow other writers"
        );
        Ok(metadata)
    }
    #[cfg(not(unix))]
    {
        anyhow::bail!("Private state storage requires Unix private-file identity support")
    }
}
fn private_metadata(metadata: &fs::Metadata) -> Result<()> {
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "Private state must be a regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            "Private state must be owned mode 0600 without hardlink aliases"
        );
    }
    Ok(())
}
fn same_file(file: &File, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        let held = file.metadata()?;
        same_metadata(&held, metadata)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (file, metadata);
    }
    Ok(())
}
fn open_private_parent(parent: &Path) -> Result<File> {
    controlled_parent(parent)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(
            libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        );
    }
    let held_parent = options.open(parent)?;
    same_file(&held_parent, &fs::symlink_metadata(parent)?)?;
    Ok(held_parent)
}

fn same_metadata(held: &fs::Metadata, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            held.dev() == metadata.dev() && held.ino() == metadata.ino(),
            "Private state file or parent was replaced"
        );
    }
    #[cfg(not(unix))]
    let _ = (held, metadata);
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn require_no_extended_acl(file: &File) -> Result<()> {
    use std::{ffi::c_void, mem::MaybeUninit, os::fd::AsRawFd};

    const FILESEC_ACL: libc::c_int = 5;
    unsafe extern "C" {
        fn filesec_init() -> *mut c_void;
        fn filesec_free(security: *mut c_void);
        fn filesec_query_property(
            security: *mut c_void,
            property: libc::c_int,
            valid: *mut libc::c_int,
        ) -> libc::c_int;
        #[cfg_attr(target_arch = "x86_64", link_name = "fstatx_np$INODE64")]
        fn fstatx_np(
            fd: libc::c_int,
            metadata: *mut libc::stat,
            security: *mut c_void,
        ) -> libc::c_int;
    }

    let fd = file.as_raw_fd();
    // Distinguish a successful absence observation from unsupported security
    // metadata or a descriptor lookup failure.
    ensure!(
        unsafe { libc::fpathconf(fd, libc::_PC_EXTENDED_SECURITY_NP) } > 0,
        "Cannot verify private file extended security"
    );
    let security = unsafe { filesec_init() };
    ensure!(!security.is_null(), "Cannot inspect private file security");
    let mut metadata = MaybeUninit::uninit();
    let mut acl_present = 1;
    let observed = unsafe {
        let observed = fstatx_np(fd, metadata.as_mut_ptr(), security) == 0
            && filesec_query_property(security, FILESEC_ACL, &mut acl_present) == 0;
        filesec_free(security);
        observed
    };
    ensure!(
        observed && acl_present == 0,
        "Private answer custody requires verified absence of an extended ACL"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn require_no_extended_acl(file: &File) -> Result<()> {
    use std::os::fd::AsRawFd;

    let fd = file.as_raw_fd();
    // Distinguish verified ACL absence (ENODATA) from an existing ACL or a
    // filesystem/descriptor that does not support POSIX ACL verification.
    for attr in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        // SAFETY: `fd` is a live owned file descriptor and `attr` is NUL-terminated.
        let size = unsafe { libc::fgetxattr(fd, attr.as_ptr(), std::ptr::null_mut(), 0) };
        if size >= 0 {
            anyhow::bail!("Private custody requires verified absence of a Linux POSIX ACL");
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ENODATA) => {}
            Some(libc::EOPNOTSUPP | libc::ENOSYS) => {
                anyhow::bail!("Cannot verify private file Linux POSIX ACL absence");
            }
            _ => {
                return Err(error).context("Cannot verify private file Linux POSIX ACL absence");
            }
        }
    }
    Ok(())
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
pub(crate) fn require_no_extended_acl(_file: &File) -> Result<()> {
    anyhow::bail!("Cannot verify private custody extended ACL absence on this Unix platform")
}

/// Readonly identity metadata, without a file handle or restoration authority.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrivateFileIdentity {
    file_device: u64,
    file_inode: u64,
    parent_device: u64,
    parent_inode: u64,
}

#[cfg(unix)]
impl PrivateFileIdentity {
    pub(crate) fn same_parent(&self, other: &Self) -> bool {
        self.parent_device == other.parent_device && self.parent_inode == other.parent_inode
    }

    pub(crate) fn from_files(file: &File, parent: &File) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let file = file.metadata()?;
        let parent = parent.metadata()?;
        Ok(Self {
            file_device: file.dev(),
            file_inode: file.ino(),
            parent_device: parent.dev(),
            parent_inode: parent.ino(),
        })
    }
}

/// Original parent held before a deferred private create.
pub(crate) struct HeldPrivateParent {
    path: PathBuf,
    directory: File,
}

impl HeldPrivateParent {
    pub(crate) fn open_for(path: &Path) -> Result<Self> {
        let path = absolute(path)?;
        let parent = path.parent().context("Private state parent required")?;
        let held = Self {
            path: parent.to_owned(),
            directory: open_private_parent(parent)?,
        };
        held.guard()?;
        Ok(held)
    }

    pub(crate) fn guard(&self) -> Result<()> {
        same_file(&self.directory, &controlled_parent(&self.path)?)
    }

    pub(crate) fn guard_owner_only(&self) -> Result<()> {
        self.guard()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                self.directory.metadata()?.mode() & 0o7777 == 0o700,
                "Private directory must be owned mode 0700"
            );
            require_no_extended_acl(&self.directory)?;
            Ok(())
        }
        #[cfg(not(unix))]
        anyhow::bail!("Private directory requires Unix identity support")
    }

    #[cfg(unix)]
    pub(crate) fn identifies_directory(&self, directory: &File) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;

        let parent = self.directory.metadata()?;
        let other = directory.metadata()?;
        Ok(parent.dev() == other.dev() && parent.ino() == other.ino())
    }

    /// Caller guards before choosing to create and retains the returned file.
    pub(crate) fn create_new(&self, path: &Path) -> Result<PrivateFile> {
        let path = absolute(path)?;
        ensure!(
            path.parent() == Some(self.path.as_path()),
            "Different private parent selected"
        );
        PrivateFile::create_new_in_guarded_parent(&path, &self.directory)
    }

    /// Verify a complete private output before publishing its final name on
    /// macOS and Linux. The held file remains the same across publication.
    pub(crate) fn publish_new_checked(
        &self,
        path: &Path,
        bytes: &[u8],
        max: usize,
        verify: impl FnOnce(&mut PrivateFile) -> Result<()>,
    ) -> Result<PrivateFile> {
        let path = absolute(path)?;
        ensure!(
            path.parent() == Some(self.path.as_path()),
            "Different private parent selected"
        );
        self.guard()?;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use std::os::fd::AsRawFd;

            let destination = private_child_name(
                path.file_name()
                    .context("Private output filename required")?,
            )?;
            let staged = self
                .path
                .join(format!(".ting-private-{}.stage", uuid::Uuid::new_v4()));
            ensure!(staged != path, "Private stage and final name must differ");
            let mut output = self.create_new(&staged)?;
            let promoted = (|| {
                output.write_new(bytes, max)?;
                verify(&mut output)?;
                self.guard()?;
                output.guard()?;
                let original = self.original_child_name(&output)?;
                rename_private_child_exclusive(&self.directory, &original, &destination)
            })();
            if let Err(error) = promoted {
                let cleaned = (|| -> Result<()> {
                    self.guard()?;
                    let original = self.original_child_name(&output)?;
                    // SAFETY: the held parent and checked original name are live.
                    if unsafe { libc::unlinkat(self.directory.as_raw_fd(), original.as_ptr(), 0) }
                        != 0
                    {
                        return Err(std::io::Error::last_os_error().into());
                    }
                    self.directory.sync_all()?;
                    Ok(())
                })();
                return Err(match cleaned {
                    Ok(()) => error,
                    Err(cleanup) => {
                        error.context(format!("Private stage cleanup unconfirmed: {cleanup:#}"))
                    }
                });
            }
            // After the exclusive rename the final name may already be visible.
            // Later sync or custody failures leave the complete file in place.
            output.path = path;
            self.directory.sync_all()
            .context("Complete private output was promoted before directory sync failed")?;
            output.guard()?;
            Ok(output)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let staged = self
                .path
                .join(format!(".ting-private-{}.stage", uuid::Uuid::new_v4()));
            ensure!(staged != path, "Private stage and final name must differ");
            let mut output = self.create_new(&staged)?;
            let promoted = (|| -> Result<()> {
                output.write_new(bytes, max)?;
                verify(&mut output)?;
                self.guard()?;
                output.guard()?;
                PrivateFile::preflight_new(&path)?;
                fs::rename(&staged, &path)?;
                Ok(())
            })();
            if let Err(error) = promoted {
                let cleaned = fs::remove_file(&staged);
                return Err(match cleaned {
                    Ok(()) => error,
                    Err(cleanup) => {
                        error.context(format!("Private stage cleanup unconfirmed: {cleanup:#}"))
                    }
                });
            }
            output.path = path;
            output.guard()?;
            Ok(output)
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn original_child_name(&self, original: &PrivateFile) -> Result<std::ffi::CString> {
        use std::{mem::MaybeUninit, os::fd::AsRawFd};

        let name = private_child_name(
            original
                .path
                .file_name()
                .context("Private stage filename required")?,
        )?;
        let mut held = MaybeUninit::<libc::stat>::uninit();
        let mut entry = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: both descriptors and the name are live. Read each stat only
        // after the calls populate both output structures successfully.
        let (held, entry) = unsafe {
            if libc::fstat(original.file.as_raw_fd(), held.as_mut_ptr()) != 0
                || libc::fstatat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    entry.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                ) != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            (held.assume_init(), entry.assume_init())
        };
        ensure!(
            held.st_dev == entry.st_dev && held.st_ino == entry.st_ino && entry.st_nlink == 1,
            "Private stage name no longer identifies the original file"
        );
        Ok(name)
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn rename_private_child_exclusive(
    parent: &File,
    original: &std::ffi::CStr,
    destination: &std::ffi::CStr,
) -> Result<()> {
    use std::os::fd::AsRawFd;

    let fd = parent.as_raw_fd();
    // SAFETY: both names and the original parent remain live for the syscall.
    #[cfg(target_os = "macos")]
    let status = unsafe {
        libc::renameatx_np(
            fd,
            original.as_ptr(),
            fd,
            destination.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(target_os = "linux")]
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            fd,
            original.as_ptr(),
            fd,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub(crate) struct PrivateFile {
    path: PathBuf,
    parent: PathBuf,
    held_parent: File,
    file: File,
    created: bool,
}
impl PrivateFile {
    /// The exact selected absolute path; this conveys no file or write access.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn identity(&self) -> Result<PrivateFileIdentity> {
        self.guard()?;
        #[cfg(unix)]
        {
            let identity = PrivateFileIdentity::from_files(&self.file, &self.held_parent)?;
            self.guard()?;
            Ok(identity)
        }
        #[cfg(not(unix))]
        anyhow::bail!("Original private identity requires Unix file support")
    }
    /// Readonly early rejection before private inputs are unlocked. This creates
    /// no file or directory and does not reserve the destination. Actual open
    /// with create_new must still recheck the controlled path at commit time.
    pub(crate) fn preflight_new(path: &Path) -> Result<()> {
        let path = absolute(path)?;
        let parent = path.parent().context("Private state parent required")?;
        controlled_parent(parent)?;
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
            Ok(_) => anyhow::bail!("Private destination already exists"),
        }
    }

    pub(crate) fn open(path: &Path, create: bool) -> Result<Self> {
        Self::open_with_access(path, create, create)
    }

    #[cfg(unix)]
    pub(crate) fn open_existing_writable(path: &Path) -> Result<Self> {
        Self::open_with_access(path, false, true)
    }

    #[cfg(unix)]
    pub(crate) fn duplicate_descriptor(&self) -> Result<File> {
        self.guard()?;
        Ok(self.file.try_clone()?)
    }

    fn open_with_access(path: &Path, create: bool, writable: bool) -> Result<Self> {
        let path = absolute(path)?;
        if create {
            Self::preflight_new(&path)?;
        }
        let parent = path
            .parent()
            .context("Private state parent required")?
            .to_owned();
        let held_parent = open_private_parent(&parent)?;
        if !create {
            private_metadata(&fs::symlink_metadata(&path)?)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(writable).create_new(create);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(&path)?;
        let access = Self {
            path,
            parent,
            held_parent,
            file,
            created: create,
        };
        access.guard()?;
        Ok(access)
    }

    /// Create under the caller's freshly guarded parent descriptor. The caller
    /// retains the returned access before its first guarded write or observation.
    pub(crate) fn create_new_in_guarded_parent(path: &Path, held_parent: &File) -> Result<Self> {
        let path = absolute(path)?;
        let parent = path
            .parent()
            .context("Private state parent required")?
            .to_owned();
        let name = path
            .file_name()
            .context("Private state filename required")?;
        let held_parent = held_parent.try_clone()?;
        let file = create_private_file_at(&held_parent, name)?;
        Ok(Self {
            path,
            parent,
            held_parent,
            file,
            created: true,
        })
    }

    /// Provisioning output requires an owner-only directory, retained by an input.
    pub(crate) fn guard_owner_only_parent(&self) -> Result<()> {
        self.guard()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                self.held_parent.metadata()?.mode() & 0o7777 == 0o700,
                "Private attempt directory must be mode 0700"
            );
            require_no_extended_acl(&self.held_parent)?;
            require_no_extended_acl(&self.file)?;
            Ok(())
        }
        #[cfg(not(unix))]
        anyhow::bail!("Private attempt directory requires Unix identity support")
    }

    #[cfg(unix)]
    pub(crate) fn clone_owner_only_parent(&self) -> Result<File> {
        self.guard_owner_only_parent()?;
        Ok(self.held_parent.try_clone()?)
    }

    /// Read-only access to one fixed sibling in this file's held parent.
    #[cfg(unix)]
    pub(crate) fn open_existing_private_sibling(&self, name: &str) -> Result<Option<Self>> {
        use std::{
            mem::MaybeUninit,
            os::fd::{AsRawFd, FromRawFd},
        };

        let child = private_child_name(std::ffi::OsStr::new(name))?;
        let held_parent = self.clone_owner_only_parent()?;
        let failed_lookup = || {
            let error = std::io::Error::last_os_error();
            self.guard_owner_only_parent()?;
            if error.kind() == std::io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(error.into())
            }
        };
        let mut metadata = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the held directory, C filename and output slot are live.
        let status = unsafe {
            libc::fstatat(
                held_parent.as_raw_fd(),
                child.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if status != 0 {
            return failed_lookup();
        }
        // SAFETY: the successful call initialized the metadata.
        let metadata = unsafe { metadata.assume_init() };
        ensure!(
            metadata.st_mode & libc::S_IFMT == libc::S_IFREG
                && metadata.st_uid == unsafe { libc::geteuid() }
                && metadata.st_mode & 0o7777 == 0o600
                && metadata.st_nlink == 1,
            "Private sibling must be a mode-0600 owned regular file without hardlink aliases"
        );
        // SAFETY: the held directory descriptor and C filename are live.
        let fd = unsafe {
            libc::openat(
                held_parent.as_raw_fd(),
                child.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return failed_lookup();
        }
        // SAFETY: successful openat returned one owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let access = Self {
            path: self.parent.join(name),
            parent: self.parent.clone(),
            held_parent,
            file,
            created: false,
        };
        self.guard_owner_only_parent()?;
        access.guard_owner_only_parent()?;
        Ok(Some(access))
    }

    /// Create once relative to the exact input parent, without reopening its path.
    #[cfg(unix)]
    pub(crate) fn open_new_private_sibling(&self, name: &str) -> Result<Self> {
        let held_parent = self.clone_owner_only_parent()?;
        let path = self.parent.join(name);
        let file = create_private_file_at(&held_parent, std::ffi::OsStr::new(name))?;
        let access = Self {
            path,
            parent: self.parent.clone(),
            held_parent,
            file,
            created: true,
        };
        self.guard_owner_only_parent()?;
        access.guard_owner_only_parent()?;
        Ok(access)
    }

    /// Commit one just-created empty file once; ambiguity cannot be retried.
    pub(crate) fn write_new(&mut self, bytes: &[u8], max: usize) -> Result<()> {
        ensure!(
            self.created && self.file.metadata()?.len() == 0,
            "Only a newly created empty private state file may be written"
        );
        ensure!(bytes.len() <= max, "Private state exceeds byte limit");
        self.guard()?;
        self.created = false;
        self.file.write_all(bytes)?;
        self.file.sync_all()?;
        self.held_parent.sync_all()?;
        let readback = self.read_zeroizing(max)?;
        ensure!(
            readback.as_slice() == bytes,
            "Private state write readback differs"
        );
        Ok(())
    }
    /// Lock the same checked file without exposing a file or writable handle.
    /// The returned owner keeps the lock even if this access object is dropped.
    pub(crate) fn try_lock(&self) -> Result<crate::peer_process_lock::ProcessLock> {
        self.guard()?;
        let lock = crate::peer_process_lock::ProcessLock::acquire(self.file.try_clone()?)
            .map_err(std::io::Error::other)?;
        self.guard()?;
        Ok(lock)
    }
    fn guard(&self) -> Result<()> {
        let parent = controlled_parent(&self.parent)?;
        same_file(&self.held_parent, &parent)?;
        let held = self.file.metadata()?;
        private_metadata(&held)?;
        let metadata = fs::symlink_metadata(&self.path)?;
        private_metadata(&metadata)?;
        same_metadata(&held, &metadata)
    }
    /// Legacy explicit ordinary-buffer API for encrypted/public record bytes.
    /// Private plaintext callers must use read_zeroizing instead.
    pub(crate) fn read(&mut self, max: usize) -> Result<Vec<u8>> {
        let mut bytes = self.read_zeroizing(max)?;
        Ok(std::mem::take(&mut *bytes))
    }
    /// Fixed, initialized buffer protects every error path after reading starts.
    /// Allocation never grows/reallocates while it contains private plaintext.
    pub(crate) fn read_zeroizing(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        let bound = max
            .checked_add(1)
            .context("Private state byte bound overflow")?;
        self.guard()?;
        ensure!(
            self.file.metadata()?.len() <= max as u64,
            "Private state exceeds byte limit"
        );
        self.file.seek(SeekFrom::Start(0))?;
        let mut bytes = Zeroizing::new(vec![0; bound]);
        let mut used = 0;
        while used < bound {
            let n = match self.file.read(&mut bytes[used..]) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if n == 0 {
                break;
            }
            used += n;
        }
        ensure!(used <= max, "Private state grew beyond byte limit");
        self.guard()?;
        bytes.truncate(used);
        Ok(bytes)
    }
}

#[cfg(unix)]
fn private_child_name(name: &std::ffi::OsStr) -> Result<std::ffi::CString> {
    let path = Path::new(name);
    ensure!(
        matches!(path.components().next(), Some(Component::Normal(_)))
            && path.file_name() == Some(name),
        "Private child requires one normal filename"
    );
    Ok(std::ffi::CString::new(name.as_encoded_bytes())?)
}

/// Exclusively create one child in a caller-guarded directory descriptor.
pub(crate) fn create_private_file_at(parent: &File, name: &std::ffi::OsStr) -> Result<File> {
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let name = private_child_name(name)?;
        // SAFETY: parent and the NUL-terminated name remain live for this call.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful openat returns one owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
    #[cfg(not(unix))]
    {
        let _ = (parent, name);
        anyhow::bail!("Private child creation requires Unix descriptor support")
    }
}

/// Exclusively create and hold one child in a caller-guarded parent.
#[cfg(unix)]
pub(crate) fn create_private_directory_at(parent: &File, name: &std::ffi::OsStr) -> Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let name = private_child_name(name)?;
    let parent_fd = parent.as_raw_fd();
    // SAFETY: parent and the NUL-terminated name remain live for both calls.
    if unsafe { libc::mkdirat(parent_fd, name.as_ptr(), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error()).context("Create private directory");
    }
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY
                | libc::O_NOFOLLOW
                | libc::O_DIRECTORY
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("Hold new private directory");
    }
    // SAFETY: successful openat returns one owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) struct PrivateDirectory {
    path: PathBuf,
    parent: PathBuf,
    held_parent: File,
    directory: File,
}

#[cfg(unix)]
fn private_directory_metadata(metadata: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    ensure!(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o7777 == 0o700,
        "Private directory must be owned mode 0700"
    );
    Ok(())
}

#[cfg(unix)]
impl PrivateDirectory {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Exclusively create one fixed child in the original held directory.
    pub(crate) fn create_new_child(&self, name: &str) -> Result<PrivateFile> {
        self.guard()?;
        private_child_name(std::ffi::OsStr::new(name))?;
        let access =
            PrivateFile::create_new_in_guarded_parent(&self.path().join(name), &self.directory)?;
        self.guard()?;
        access.guard_owner_only_parent()?;
        Ok(access)
    }

    /// The command retains one lock for this held directory description.
    pub(crate) fn lock(&self) -> Result<crate::peer_process_lock::ProcessLock> {
        self.guard()?;
        let lock = crate::peer_process_lock::ProcessLock::acquire(self.directory.try_clone()?)
            .map_err(std::io::Error::other)?;
        self.guard()?;
        Ok(lock)
    }

    pub(crate) fn guard(&self) -> Result<()> {
        let parent = controlled_parent(&self.parent)?;
        let held_parent = self.held_parent.metadata()?;
        private_directory_metadata(&parent)?;
        private_directory_metadata(&held_parent)?;
        same_metadata(&held_parent, &parent)?;

        let directory = fs::symlink_metadata(&self.path)?;
        let held_directory = self.directory.metadata()?;
        private_directory_metadata(&directory)?;
        private_directory_metadata(&held_directory)?;
        same_metadata(&held_directory, &directory)?;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            require_no_extended_acl(&self.held_parent)?;
            require_no_extended_acl(&self.directory)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
impl PrivateFile {
    /// Create one owner-only directory in the exact retained input parent.
    /// A failure after creation leaves the directory for explicit inspection.
    pub(crate) fn create_new_private_sibling_directory(
        &self,
        name: &str,
    ) -> Result<PrivateDirectory> {
        self.guard_owner_only_parent()?;
        let path = self.parent.join(name);
        let held_parent = self.held_parent.try_clone()?;
        let directory = create_private_directory_at(&held_parent, std::ffi::OsStr::new(name))?;
        let directory = PrivateDirectory {
            path,
            parent: self.parent.clone(),
            held_parent,
            directory,
        };
        self.guard_owner_only_parent()?;
        directory.guard()?;
        directory.directory.sync_all()
        .context("Sync new private directory")?;
        directory.held_parent.sync_all()
        .context("Sync private directory parent")?;
        self.guard_owner_only_parent()?;
        directory.guard()?;
        Ok(directory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn checked_publication_exposes_only_verified_bytes_at_the_original_inode() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("complete");
        let parent = HeldPrivateParent::open_for(&path)?;
        let raw = b"complete generated private output";
        let mut staged_identity = None;
        let mut staged_path = None;
        let mut file = parent.publish_new_checked(&path, raw, 128, |staged| {
            assert_eq!(staged.path().parent(), path.parent());
            assert!(!path.exists());
            assert_eq!(staged.read(128)?, raw);
            staged_path = Some(staged.path().to_owned());
            staged_identity = Some(staged.identity()?);
            Ok(())
        })?;
        assert_eq!(file.path(), path);
        assert!(Some(file.identity()?) == staged_identity);
        assert_eq!(file.read(128)?, raw);
        assert!(!staged_path.unwrap().exists());
        assert_eq!(fs::read_dir(temp.path())?.count(), 1);
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn checked_publication_preserves_a_destination_occupied_before_promotion() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("complete");
        let parent = HeldPrivateParent::open_for(&path)?;
        let mut occupied = None;
        let outcome = parent.publish_new_checked(&path, b"verified candidate", 128, |staged| {
            assert!(!path.exists());
            assert_eq!(staged.read(128)?, b"verified candidate");
            let mut original = parent.create_new(&path)?;
            original.write_new(b"previous complete output", 128)?;
            occupied = Some(original);
            Ok(())
        });
        let error = match outcome {
            Ok(_) => panic!("exclusive publication replaced the occupied destination"),
            Err(error) => error,
        };
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(libc::EEXIST)
        );
        let mut original = occupied.unwrap();
        let reopened = PrivateFile::open(&path, false)?;
        assert!(original.identity()? == reopened.identity()?);
        assert_eq!(original.read(128)?, b"previous complete output");
        assert_eq!(fs::read_dir(temp.path())?.count(), 1);
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn checked_publication_cleanup_refuses_a_rebound_stage_name() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("complete");
        let displaced = temp.path().join("owned-original");
        let parent = HeldPrivateParent::open_for(&path)?;
        let mut replacement = None;
        let outcome = parent.publish_new_checked(&path, b"verified candidate", 128, |staged| {
            fs::rename(staged.path(), &displaced)?;
            let mut other = parent.create_new(staged.path())?;
            other.write_new(b"separate private file", 128)?;
            replacement = Some(other);
            Ok(())
        });
        let error = match outcome {
            Ok(_) => panic!("publication accepted a rebound stage name"),
            Err(error) => error,
        };
        assert!(error
            .to_string()
            .contains("Private stage cleanup unconfirmed"));
        assert!(!path.exists());
        assert_eq!(fs::read(displaced)?, b"verified candidate");
        assert_eq!(replacement.unwrap().read(128)?, b"separate private file");
        assert_eq!(fs::read_dir(temp.path())?.count(), 2);
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn checked_publication_cleanup_leaves_stage_when_parent_is_no_longer_controlled() -> Result<()>
    {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let path = temp.path().join("complete");
        let parent = HeldPrivateParent::open_for(&path)?;
        let permissions = fs::metadata(temp.path())?.permissions();
        let mut stage_path = None;
        let outcome = parent.publish_new_checked(&path, b"verified candidate", 128, |staged| {
            stage_path = Some(staged.path().to_owned());
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o770))?;
            Ok(())
        });
        fs::set_permissions(temp.path(), permissions)?;
        let error = match outcome {
            Ok(_) => panic!("publication accepted a parent with other writers"),
            Err(error) => error,
        };
        assert!(error
            .to_string()
            .contains("Private stage cleanup unconfirmed"));
        assert!(!path.exists());
        assert_eq!(fs::read(stage_path.unwrap())?, b"verified candidate");
        assert_eq!(fs::read_dir(temp.path())?.count(), 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn private_lock_retains_exclusivity_and_checks_original_identity() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("private-lock");
        let mut original = PrivateFile::open(&path, true)?;
        original.write_new(b"original lock", 64)?;
        let lock = original.try_lock()?;
        let second = PrivateFile::open(&path, false)?;
        assert!(second.try_lock().is_err());
        drop(lock);
        let next = second.try_lock()?;
        drop(next);
        fs::rename(&path, temp.path().join("retained-original"))?;
        fs::write(&path, b"original lock")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(original.try_lock().is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn preflight_of_absent_path_does_not_create_or_change_files_or_parent() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("new-private-output");
        let metadata = fs::metadata(temp.path())?;
        let before = fs::read_dir(temp.path())?.count();
        PrivateFile::preflight_new(&path)?;
        assert!(!path.exists());
        assert_eq!(fs::read_dir(temp.path())?.count(), before);
        let after = fs::metadata(temp.path())?;
        assert_eq!(after.ino(), metadata.ino());
        assert_eq!(after.mode(), metadata.mode());
        let mut created = PrivateFile::open(&path, true)?;
        created.write_new(b"synthetic private output", 128)?;
        assert_eq!(
            created.read_zeroizing(128)?.as_slice(),
            b"synthetic private output"
        );
        assert!(PrivateFile::preflight_new(&path).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn preflight_rejects_existing_files_directories_symlinks_and_fifo_without_mutation(
    ) -> Result<()> {
        use std::{
            ffi::CString,
            os::unix::ffi::OsStrExt,
            os::unix::fs::{symlink, MetadataExt},
        };
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("existing");
        fs::write(&file, b"existing synthetic content")?;
        let file_before = fs::metadata(&file)?;
        let empty = temp.path().join("empty");
        fs::write(&empty, b"")?;
        let directory = temp.path().join("directory");
        fs::create_dir(&directory)?;
        let linked = temp.path().join("linked");
        symlink(&file, &linked)?;
        let missing = temp.path().join("missing-target");
        let dangling = temp.path().join("dangling");
        symlink(&missing, &dangling)?;
        let fifo = temp.path().join("fifo");
        let name = CString::new(fifo.as_os_str().as_bytes())?;
        ensure!(
            unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0,
            "Cannot create synthetic FIFO"
        );
        let before = fs::read_dir(temp.path())?.count();
        for path in [&file, &empty, &directory, &linked, &dangling, &fifo] {
            assert!(PrivateFile::preflight_new(path).is_err());
        }
        assert_eq!(fs::read_dir(temp.path())?.count(), before);
        assert_eq!(fs::read(&file)?, b"existing synthetic content");
        assert_eq!(fs::read(&empty)?, b"");
        assert!(!missing.exists());
        assert_eq!(fs::metadata(&file)?.ino(), file_before.ino());
        assert_eq!(fs::metadata(&file)?.mode(), file_before.mode());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn preflight_rejects_uncontrolled_symlinked_missing_and_parent_alias_paths() -> Result<()> {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = tempfile::tempdir()?;
        let missing = temp.path().join("missing/new");
        assert!(PrivateFile::preflight_new(&missing).is_err());
        assert!(!temp.path().join("missing").exists());
        let actual = temp.path().join("actual");
        fs::create_dir(&actual)?;
        let linked = temp.path().join("linked-parent");
        symlink(&actual, &linked)?;
        assert!(PrivateFile::preflight_new(&linked.join("new")).is_err());
        assert_eq!(fs::read_dir(&actual)?.count(), 0);
        assert!(PrivateFile::preflight_new(&actual.join("../new")).is_err());
        fs::set_permissions(&actual, fs::Permissions::from_mode(0o777))?;
        assert!(PrivateFile::preflight_new(&actual.join("new")).is_err());
        let protected_child = actual.join("protected");
        fs::create_dir(&protected_child)?;
        fs::set_permissions(&protected_child, fs::Permissions::from_mode(0o700))?;
        assert!(PrivateFile::preflight_new(&protected_child.join("new")).is_err());
        assert_eq!(fs::read_dir(&protected_child)?.count(), 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn successful_preflight_never_reserves_path_or_permits_overwrite_after_a_race() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("output");
        PrivateFile::preflight_new(&path)?;
        fs::write(&path, b"intervening synthetic file")?;
        assert!(PrivateFile::open(&path, true).is_err());
        assert!(PrivateFile::preflight_new(&path).is_err());
        assert_eq!(fs::read(&path)?, b"intervening synthetic file");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn protected_reads_enforce_bounds_and_guards_without_mutating_private_file() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("private");
        let data = [0xc3; 128]; // Synthetic plaintext, never an operational key.
        let mut file = PrivateFile::open(&path, true)?;
        file.write_new(&data, data.len())?;
        let protected: Zeroizing<Vec<u8>> = file.read_zeroizing(data.len())?;
        assert_eq!(protected.as_slice(), &data);
        assert_eq!(protected.len(), data.len());
        assert!(file.read_zeroizing(data.len() - 1).is_err());
        assert!(file.read_zeroizing(usize::MAX).is_err());
        assert_eq!(fs::read(&path)?, data);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(file.read_zeroizing(data.len()).is_err());
        assert_eq!(fs::read(&path)?, data);
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o7777, 0o644);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn original_identity_refuses_file_and_parent_replacement() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for replace_parent in [false, true] {
            let temp = tempfile::tempdir()?;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
            let parent = temp.path().join("original");
            fs::create_dir(&parent)?;
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
            let path = parent.join("input");
            let mut held = PrivateFile::open(&path, true)?;
            held.write_new(b"same selected bytes", 64)?;
            let original = held.identity()?;
            if replace_parent {
                fs::rename(&parent, temp.path().join("retained-parent"))?;
                fs::create_dir(&parent)?;
                fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
            } else {
                fs::rename(&path, parent.join("retained-input"))?;
            }
            let mut replacement = PrivateFile::open(&path, true)?;
            replacement.write_new(b"same selected bytes", 64)?;
            assert!(held.identity().is_err());
            assert!(original != replacement.identity()?);
            assert_eq!(replacement.read(64)?, b"same selected bytes");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn private_write_readback_stays_single_commit_and_existing_reader_cannot_write() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("private");
        let mut created = PrivateFile::open(&path, true)?;
        created.write_new(b"synthetic plaintext", 64)?;
        assert!(created.write_new(b"replacement", 64).is_err());
        let mut reopened = PrivateFile::open(&path, false)?;
        assert!(reopened.write_new(b"replacement", 64).is_err());
        assert_eq!(
            reopened.read_zeroizing(64)?.as_slice(),
            b"synthetic plaintext"
        );
        assert_eq!(reopened.read(64)?, b"synthetic plaintext");
        assert_eq!(fs::read(&path)?, b"synthetic plaintext");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn preflight_open_held_parent_and_controlled_parent_reject_symlink_dot_aliases() -> Result<()> {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let temp = tempfile::tempdir()?;
        let root = fs::canonicalize(temp.path())?;
        let holder = root.join("holder");
        fs::create_dir(&holder)?;
        fs::set_permissions(&holder, fs::Permissions::from_mode(0o700))?;

        let real_dir = holder.join("real");
        fs::create_dir(&real_dir)?;
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700))?;

        let symlink_dir = holder.join("symlink");
        symlink(&real_dir, &symlink_dir)?;

        let dot_symlink = PathBuf::from(format!("{}/.", symlink_dir.display()));
        let dot_symlink_child = PathBuf::from(format!("{}/./secret.bin", symlink_dir.display()));
        let dot_real = PathBuf::from(format!("{}/.", real_dir.display()));
        let dot_real_child = PathBuf::from(format!("{}/./secret.bin", real_dir.display()));
        let parent_alias_child =
            PathBuf::from(format!("{}/../real/secret.bin", symlink_dir.display()));
        let relative_dot = PathBuf::from("./secret.bin");

        for bad in [
            &dot_symlink,
            &dot_symlink_child,
            &dot_real,
            &dot_real_child,
            &parent_alias_child,
            &relative_dot,
        ] {
            assert!(
                PrivateFile::preflight_new(bad).is_err(),
                "preflight_new should reject {bad:?}"
            );
            assert!(
                PrivateFile::open(bad, true).is_err(),
                "open(create=true) should reject {bad:?}"
            );
            assert!(
                HeldPrivateParent::open_for(bad).is_err(),
                "HeldPrivateParent::open_for should reject {bad:?}"
            );
        }

        assert!(controlled_parent(&dot_symlink).is_err());
        assert!(controlled_parent(&symlink_dir).is_err());
        assert!(controlled_parent(&dot_real).is_err());
        assert!(controlled_parent(&real_dir).is_ok());

        let clean_path = real_dir.join("secret.bin");
        assert!(!clean_path.exists());
        let mut created = PrivateFile::open(&clean_path, true)?;
        created.write_new(b"custody-secret", 64)?;
        drop(created);

        for bad in [
            &dot_symlink,
            &dot_symlink_child,
            &dot_real,
            &dot_real_child,
            &symlink_dir.join("secret.bin"),
        ] {
            assert!(
                PrivateFile::open(bad, false).is_err(),
                "open(create=false) should reject {bad:?}"
            );
        }

        let mut reopened = PrivateFile::open(&clean_path, false)?;
        assert_eq!(reopened.read(64)?, b"custody-secret");
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_acl_tests {
    use super::*;
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };

    fn create_owner_only_dir(path: &Path) -> Result<()> {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    fn minimal_posix_acl_xattr(owner_perm: u16) -> Vec<u8> {
        const POSIX_ACL_XATTR_VERSION: u32 = 0x0002;
        const ACL_USER_OBJ: u16 = 0x01;
        const ACL_USER: u16 = 0x02;
        const ACL_GROUP_OBJ: u16 = 0x04;
        const ACL_MASK: u16 = 0x10;
        const ACL_OTHER: u16 = 0x20;
        const ACL_UNDEFINED_ID: u32 = u32::MAX;

        // SAFETY: `geteuid` is always safe to call and returns the process EUID.
        let euid = unsafe { libc::geteuid() };
        let mut bytes = Vec::with_capacity(4 + 5 * 8);
        bytes.extend_from_slice(&POSIX_ACL_XATTR_VERSION.to_le_bytes());
        for (tag, perm, id) in [
            (ACL_USER_OBJ, owner_perm, ACL_UNDEFINED_ID),
            (ACL_USER, 0x04, euid),
            (ACL_GROUP_OBJ, 0x00, ACL_UNDEFINED_ID),
            (ACL_MASK, 0x00, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0x00, ACL_UNDEFINED_ID),
        ] {
            bytes.extend_from_slice(&tag.to_le_bytes());
            bytes.extend_from_slice(&perm.to_le_bytes());
            bytes.extend_from_slice(&id.to_le_bytes());
        }
        bytes
    }

    fn attach_posix_acl(file: &File, attr: &std::ffi::CStr, owner_perm: u16) -> Result<()> {
        let bytes = minimal_posix_acl_xattr(owner_perm);
        // SAFETY: `file` is a live owned descriptor, `attr` is NUL-terminated,
        // and `bytes` is a complete valid POSIX ACL v2 xattr payload.
        let rc = unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                attr.as_ptr(),
                bytes.as_ptr().cast(),
                bytes.len(),
                0,
            )
        };
        ensure!(
            rc == 0,
            "fsetxattr failed for {}: {}",
            attr.to_string_lossy(),
            std::io::Error::last_os_error()
        );
        Ok(())
    }

    fn open_dir_readonly(path: &Path) -> Result<File> {
        Ok(OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?)
    }

    #[test]
    fn clean_owner_only_file_and_directory_pass_linux_acl_guards() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = fs::canonicalize(temp.path())?;
        let dir = root.join("owner-only");
        create_owner_only_dir(&dir)?;
        let seed_path = dir.join("seed");
        let mut seed = PrivateFile::open(&seed_path, true)?;
        seed.write_new(b"clean private custody", 64)?;
        seed.guard_owner_only_parent()?;

        let mut sibling = seed.open_new_private_sibling("sibling")?;
        sibling.write_new(b"clean sibling", 64)?;
        let reopened = seed
            .open_existing_private_sibling("sibling")?
            .context("expected clean private sibling")?;
        reopened.guard_owner_only_parent()?;

        let priv_dir = seed.create_new_private_sibling_directory("nested")?;
        priv_dir.guard()?;
        let mut child = priv_dir.create_new_child("child")?;
        child.write_new(b"clean nested child", 64)?;
        child.guard_owner_only_parent()?;
        priv_dir.guard()?;
        Ok(())
    }

    #[test]
    fn private_file_refuses_linux_posix_acl_on_file_and_parent_with_unchanged_mode() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = fs::canonicalize(temp.path())?;
        for case in ["file-access-acl", "parent-access-acl", "parent-default-acl"] {
            let dir = root.join(case);
            create_owner_only_dir(&dir)?;
            let path = dir.join("secret");
            let mut file = PrivateFile::open(&path, true)?;
            file.write_new(b"custody payload", 64)?;
            file.guard_owner_only_parent()?;

            match case {
                "file-access-acl" => {
                    let rw = OpenOptions::new().read(true).write(true).open(&path)?;
                    attach_posix_acl(&rw, c"system.posix_acl_access", 0x06)?;
                    assert_eq!(fs::metadata(&path)?.mode() & 0o7777, 0o600);
                }
                "parent-access-acl" => {
                    let dir_fd = open_dir_readonly(&dir)?;
                    attach_posix_acl(&dir_fd, c"system.posix_acl_access", 0x07)?;
                    assert_eq!(fs::metadata(&dir)?.mode() & 0o7777, 0o700);
                }
                _ => {
                    let dir_fd = open_dir_readonly(&dir)?;
                    attach_posix_acl(&dir_fd, c"system.posix_acl_default", 0x07)?;
                    assert_eq!(fs::metadata(&dir)?.mode() & 0o7777, 0o700);
                }
            }

            let err = file
                .guard_owner_only_parent()
                .expect_err("POSIX ACL must be refused fail-closed");
            assert!(
                format!("{err:#}").contains("Linux POSIX ACL"),
                "unexpected error for {case}: {err:#}"
            );
            assert!(file.open_new_private_sibling("blocked").is_err());
            assert!(file
                .create_new_private_sibling_directory("blocked-dir")
                .is_err());
        }
        Ok(())
    }

    #[test]
    fn private_directory_refuses_linux_posix_acl_on_directory_and_parent() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = fs::canonicalize(temp.path())?;
        for case in [
            "dir-access-acl",
            "dir-default-acl",
            "parent-access-acl",
            "parent-default-acl",
        ] {
            let outer = root.join(case);
            create_owner_only_dir(&outer)?;
            let mut seed = PrivateFile::open(&outer.join("seed"), true)?;
            seed.write_new(b"seed", 32)?;
            let priv_dir = seed.create_new_private_sibling_directory("inner")?;
            priv_dir.guard()?;

            match case {
                "dir-access-acl" => {
                    let fd = open_dir_readonly(priv_dir.path())?;
                    attach_posix_acl(&fd, c"system.posix_acl_access", 0x07)?;
                    assert_eq!(fs::metadata(priv_dir.path())?.mode() & 0o7777, 0o700);
                }
                "dir-default-acl" => {
                    let fd = open_dir_readonly(priv_dir.path())?;
                    attach_posix_acl(&fd, c"system.posix_acl_default", 0x07)?;
                    assert_eq!(fs::metadata(priv_dir.path())?.mode() & 0o7777, 0o700);
                }
                "parent-access-acl" => {
                    let fd = open_dir_readonly(&outer)?;
                    attach_posix_acl(&fd, c"system.posix_acl_access", 0x07)?;
                    assert_eq!(fs::metadata(&outer)?.mode() & 0o7777, 0o700);
                }
                _ => {
                    let fd = open_dir_readonly(&outer)?;
                    attach_posix_acl(&fd, c"system.posix_acl_default", 0x07)?;
                    assert_eq!(fs::metadata(&outer)?.mode() & 0o7777, 0o700);
                }
            }

            let err = priv_dir
                .guard()
                .expect_err("PrivateDirectory must refuse POSIX ACL fail-closed");
            assert!(
                format!("{err:#}").contains("Linux POSIX ACL"),
                "unexpected error for {case}: {err:#}"
            );
            assert!(priv_dir.create_new_child("blocked").is_err());
        }
        Ok(())
    }

    #[test]
    fn require_no_extended_acl_fails_closed_when_xattr_is_unsupported() -> Result<()> {
        let mut fds = [-1 as libc::c_int; 2];
        ensure!(
            unsafe { libc::pipe(fds.as_mut_ptr()) } == 0,
            "pipe creation failed: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: `pipe` populated two valid owned file descriptors.
        let read_end = unsafe { File::from_raw_fd(fds[0]) };
        let _write_end = unsafe { File::from_raw_fd(fds[1]) };
        let err = require_no_extended_acl(&read_end)
            .expect_err("pipe without xattr support must fail closed");
        assert!(
            format!("{err:#}").contains("Cannot verify private file Linux POSIX ACL absence"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}
