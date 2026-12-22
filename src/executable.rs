// Copyright (c) 2026 Irrevia Studios
// SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

//! Resolve policy files and executable targets through trusted path components.

use std::{
    collections::VecDeque,
    ffi::{CString, OsStr, OsString},
    fs::{File, Metadata},
    io::{self, ErrorKind},
    os::{
        fd::AsRawFd as _,
        unix::{
            ffi::OsStrExt as _,
            fs::{FileExt as _, MetadataExt as _},
        },
    },
};

use nix::{
    fcntl::{AtFlags, OFlag, open, openat, readlinkat},
    sys::{
        stat::Mode,
        statfs::{PROC_SUPER_MAGIC, fstatfs},
    },
    unistd::execveat,
};

/// Linux limits pathname resolution to 40 followed symbolic links.
const MAX_SYMLINKS: usize = 40;

/// Bits granting write access to the file's group or other users.
const GROUP_OR_OTHER_WRITE: u32 = 0o022;

/// Additional checks required for the object being opened.
#[derive(Clone, Copy)]
pub enum FilePurpose {
    /// A native helper that can be handed off to by descriptor.
    Executable,
    /// A root-managed policy file read as data.
    Policy,
}

/// Open a regular file through checked directory descriptors.
pub fn open_verified(path: &OsStr, purpose: FilePurpose) -> io::Result<File> {
    let root = File::from(open(
        "/",
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?);
    resolve(root, path, purpose, 0)
}

/// Replace this process with the already verified descriptor and its validated arguments.
pub fn handoff(file: &File, arguments: &[CString], environment: &[CString]) -> io::Result<()> {
    sigpipe_default::restore()?;
    match execveat(file, c"", arguments, environment, AtFlags::AT_EMPTY_PATH) {
        Ok(never) => match never {},
        Err(error) => Err(error.into()),
    }
}

/// Walk a literal absolute request under an already opened root directory.
fn resolve(root: File, path: &OsStr, purpose: FilePurpose, owner: u32) -> io::Result<File> {
    if !path.as_bytes().strip_prefix(b"/").is_some_and(|tail| {
        tail.split(|byte| *byte == b'/')
            .all(|name| !name.is_empty() && !matches!(name, b"." | b".."))
    }) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let path_flags = OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    if !trusted(&root.metadata()?, owner) {
        return Err(ErrorKind::PermissionDenied.into());
    }

    let mut directories = vec![root];
    let mut pending = VecDeque::new();
    prepend_path(&mut pending, path);
    let mut followed = 0;
    while let Some(name) = pending.pop_front() {
        match name.as_bytes() {
            b"/" => directories.truncate(1),
            b".." => directories.truncate(directories.len().saturating_sub(1).max(1)),
            b"." => (),
            _ => {
                let parent = directories.last().ok_or(ErrorKind::PermissionDenied)?;
                let entry =
                    File::from(openat(parent, name.as_os_str(), path_flags, Mode::empty())?);
                let metadata = entry.metadata()?;
                if !trusted(&metadata, owner) {
                    return Err(ErrorKind::PermissionDenied.into());
                }
                if metadata.is_symlink() {
                    if followed == MAX_SYMLINKS {
                        return Err(ErrorKind::PermissionDenied.into());
                    }
                    followed = followed.saturating_add(1);
                    let link = readlinkat(&entry, "")?;
                    prepend_path(&mut pending, &link);
                } else if pending.is_empty() {
                    return open_regular(parent, &name, &entry, purpose, owner);
                } else if metadata.is_dir() {
                    directories.push(entry);
                } else {
                    return Err(ErrorKind::NotADirectory.into());
                }
            }
        }
    }
    Err(ErrorKind::InvalidInput.into())
}

/// Add components without normalizing away a trailing directory requirement.
fn prepend_path(pending: &mut VecDeque<OsString>, path: &OsStr) {
    let bytes = path.as_bytes();
    if bytes.ends_with(b"/") {
        pending.push_front(OsString::from("."));
    }
    for name in bytes
        .rsplit(|byte| *byte == b'/')
        .filter(|name| !name.is_empty())
    {
        pending.push_front(OsStr::from_bytes(name).to_os_string());
    }
    if bytes.starts_with(b"/") {
        pending.push_front(OsString::from("/"));
    }
}

/// Trust only objects of the selected owner, ignoring mode bits on Linux symlinks.
fn trusted(metadata: &Metadata, owner: u32) -> bool {
    metadata.uid() == owner
        && (metadata.is_symlink() || metadata.mode() & GROUP_OR_OTHER_WRITE == 0)
}

/// Recheck the binding with `O_PATH`, then read the original inode through genuine procfs.
fn open_regular(
    parent: &File,
    name: &OsStr,
    entry: &File,
    purpose: FilePurpose,
    owner: u32,
) -> io::Result<File> {
    let checked = entry.metadata()?;
    if !checked.is_file() {
        return Err(ErrorKind::PermissionDenied.into());
    }

    let current = File::from(openat(
        parent,
        name,
        OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?);
    if !same_inode(&checked, &current.metadata()?) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    // A later rename cannot substitute a device or a different inode for this read.
    let descriptors = File::open("/proc/thread-self/fd")?;
    if fstatfs(&descriptors)?.filesystem_type() != PROC_SUPER_MAGIC {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let fd_name = entry.as_raw_fd().to_string();
    let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
    let file = File::from(openat(
        &descriptors,
        fd_name.as_str(),
        flags,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() || !trusted(&metadata, owner) || !same_inode(&metadata, &checked) {
        return Err(ErrorKind::PermissionDenied.into());
    }

    if matches!(purpose, FilePurpose::Executable) {
        verify_native(&file, name, &metadata)?;
    }
    Ok(file)
}

/// Compare the identities returned by the filesystem for two open descriptors.
fn same_inode(first: &Metadata, second: &Metadata) -> bool {
    (first.dev(), first.ino()) == (second.dev(), second.ino())
}

/// Require a native executable and reject shell targets reached through symlinks.
fn verify_native(file: &File, name: &OsStr, metadata: &Metadata) -> io::Result<()> {
    if metadata.mode() & 0o111 == 0
        || matches!(
            name.as_bytes(),
            b"sh" | b"bash" | b"dash" | b"ash" | b"ksh" | b"zsh" | b"fish"
        )
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut header = [0; 64];
    file.read_exact_at(&mut header, 0)?;
    // Linux validates the remaining ELF fields during exec. Require ELF64, little endian,
    // ET_EXEC or ET_DYN and EM_X86_64 here so scripts and other formats fail before exec.
    if header.first_chunk() != Some(b"\x7fELF\x02\x01\x01")
        || !matches!(header.get(16..24), Some([2 | 3, 0, 62, 0, 1, 0, 0, 0]))
    {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::assertions_on_result_states,
    clippy::panic_in_result_fn,
    reason = "Fixture setup propagates I/O errors and assertions report policy failures"
)]
mod tests {
    //! Validate real file types, modes, link traversal, and replacement behavior.

    use core::sync::atomic::{AtomicU64, Ordering};
    use std::{
        ffi::OsStr,
        fs::{self, File, Permissions},
        io::{self, ErrorKind},
        os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink},
        path::PathBuf,
        process,
    };

    use nix::{
        fcntl::{OFlag, openat},
        sys::stat::Mode,
        unistd::{geteuid, mkfifo},
    };

    use super::{FilePurpose, MAX_SYMLINKS, open_regular, resolve, trusted};

    /// Give concurrent tests separate fixture roots inside the build directory.
    static FIXTURE_NUMBER: AtomicU64 = AtomicU64::new(0);

    /// Remove only the private directory created for this fixture.
    struct Fixture(PathBuf);

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _cleanup = fs::remove_dir_all(&self.0);
        }
    }

    impl Fixture {
        fn new() -> io::Result<Self> {
            fs::create_dir_all("target")?;
            let path = PathBuf::from(format!(
                "target/path-policy-{}-{}",
                process::id(),
                FIXTURE_NUMBER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path)?;
            fs::set_permissions(&path, Permissions::from_mode(0o700))?;
            Ok(Self(path))
        }

        fn open(&self, name: &str) -> io::Result<File> {
            resolve(
                File::open(&self.0)?,
                OsStr::new(name),
                FilePurpose::Policy,
                geteuid().as_raw(),
            )
        }
    }

    #[test]
    fn checks_component_ownership_and_write_modes() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let component = fixture.0.join("component");
        fs::create_dir_all(&component)?;
        fs::write(component.join("data"), b"checked")?;
        for mode in [0o775, 0o757] {
            fs::set_permissions(&component, Permissions::from_mode(mode))?;
            assert!(
                fixture
                    .open("/component/data")
                    .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied)
            );
        }
        fs::set_permissions(&component, Permissions::from_mode(0o755))?;
        assert!(fixture.open("/component/data").is_ok());
        let dir = fs::symlink_metadata(&component)?;
        let link = fixture.0.join("link");
        symlink("component", &link)?;
        let link_metadata = fs::symlink_metadata(link)?;
        let different_owner = u32::from(dir.uid() == 0);
        assert!(!trusted(&dir, different_owner));
        assert!(!trusted(&link_metadata, different_owner));
        assert!(trusted(&link_metadata, link_metadata.uid()));
        Ok(())
    }

    #[test]
    fn bounds_link_chains_and_preserves_path_rules() -> io::Result<()> {
        let fixture = Fixture::new()?;
        fs::write(fixture.0.join("data"), b"checked")?;
        let mut next = String::from("data");
        for count in 1..=MAX_SYMLINKS.saturating_add(1) {
            let link = format!("link-{count}");
            symlink(&next, fixture.0.join(&link))?;
            next = link;
        }
        assert!(fixture.open("/link-40").is_ok());
        assert!(
            fixture
                .open("/link-41")
                .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied)
        );
        symlink("loop", fixture.0.join("loop"))?;
        assert!(
            fixture
                .open("/loop")
                .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied)
        );
        fs::create_dir_all(fixture.0.join("sub"))?;
        symlink("../data", fixture.0.join("sub/relative"))?;
        assert!(fixture.open("/sub/relative").is_ok());
        for path in ["/sub/../data", "/data/", "/./data"] {
            assert!(
                fixture
                    .open(path)
                    .is_err_and(|error| error.kind() == ErrorKind::InvalidInput)
            );
        }
        symlink("data/", fixture.0.join("trailing"))?;
        assert!(
            fixture
                .open("/trailing")
                .is_err_and(|error| error.kind() == ErrorKind::NotADirectory)
        );
        Ok(())
    }

    #[test]
    fn rejects_inode_swap_and_special_files() -> io::Result<()> {
        let fixture = Fixture::new()?;
        fs::write(fixture.0.join("data"), b"old")?;
        let parent = File::open(&fixture.0)?;
        let snapshot = File::from(openat(
            &parent,
            "data",
            OFlag::O_PATH | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )?);
        fs::rename(fixture.0.join("data"), fixture.0.join("old"))?;
        fs::write(fixture.0.join("data"), b"replacement")?;
        assert!(
            open_regular(
                &parent,
                OsStr::new("data"),
                &snapshot,
                FilePurpose::Policy,
                geteuid().as_raw()
            )
            .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied)
        );
        fs::create_dir_all(fixture.0.join("directory"))?;
        mkfifo(&fixture.0.join("fifo"), Mode::S_IRUSR | Mode::S_IWUSR)?;
        for path in ["/directory", "/fifo"] {
            assert!(
                fixture
                    .open(path)
                    .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied)
            );
        }
        let devices = File::open("/dev")?;
        let device = File::from(openat(
            &devices,
            "null",
            OFlag::O_PATH | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )?);
        assert!(
            open_regular(
                &devices,
                OsStr::new("null"),
                &device,
                FilePurpose::Policy,
                geteuid().as_raw()
            )
            .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied)
        );
        Ok(())
    }
}
