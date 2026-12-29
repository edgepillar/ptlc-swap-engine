//! Private files and directories for the session journal and the keystore:
//! permission and identity checks, and an advisory lock tied to one open
//! file description.

use std::{
    fs::{File, Metadata, OpenOptions, TryLockError},
    io,
    ops::{Deref, DerefMut},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

/// A regular file with one link that only its owner can read or write.
pub(crate) fn private_regular(metadata: &Metadata) -> bool {
    metadata.is_file() && metadata.nlink() == 1 && metadata.mode() & 0o077 == 0
}

pub(crate) fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// Open a directory without following a symbolic link.
pub(crate) fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

/// Read access to a file with mode 0600, without following a symbolic link.
pub(crate) fn private_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
}

/// Owns one advisory lock on a separately opened file description.
pub(crate) struct LockedFile(File);

impl LockedFile {
    pub(crate) fn try_acquire(file: File, shared: bool) -> Result<Self, TryLockError> {
        if shared {
            file.try_lock_shared()?;
        } else {
            file.try_lock()?;
        }
        Ok(Self(file))
    }
}

impl Deref for LockedFile {
    type Target = File;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for LockedFile {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        // A duplicated or inherited descriptor can otherwise outlive the lock owner.
        let _ = self.0.unlock();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, OpenOptions, Permissions},
        os::unix::fs::{PermissionsExt, symlink},
    };

    use super::*;
    use crate::session::tests::directory;

    fn open(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
    }

    /// A file is private if it is a plain one, has no other name, and nobody but its
    /// owner may do anything with it.
    #[test]
    fn only_a_plain_file_of_one_name_is_private() {
        let folder = directory();
        let path = folder.join("secret");
        drop(open(&path));
        let is_private = |path: &Path| private_regular(&fs::symlink_metadata(path).unwrap());
        for mode in [0o600, 0o400, 0o700] {
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            assert!(is_private(&path), "{mode:o}");
        }
        for bit in 0..6 {
            fs::set_permissions(&path, Permissions::from_mode(0o600 | 1 << bit)).unwrap();
            assert!(!is_private(&path), "{bit}");
        }
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        let other = folder.join("other");
        fs::hard_link(&path, &other).unwrap();
        assert!(!is_private(&path));
        fs::remove_file(&other).unwrap();
        assert!(is_private(&path));
        // A FIFO has one name too, and can have the same mode.
        let fifo = folder.join("fifo");
        let mut make = std::process::Command::new("mkfifo");
        assert!(
            make.args(["-m", "600"])
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(!is_private(&fifo));
    }

    /// Neither a file nor a directory is opened through a link in its place.
    #[test]
    fn nothing_is_opened_through_a_link() {
        let folder = directory();
        let (file, inner) = (folder.join("file"), folder.join("inner"));
        drop(open(&file));
        fs::create_dir(&inner).unwrap();
        let link = |to: &Path| {
            let link = to.with_extension("link");
            symlink(to, &link).unwrap();
            link
        };
        private_file_options().open(&file).unwrap();
        assert!(private_file_options().open(link(&file)).is_err());
        open_directory(&inner).unwrap();
        assert!(open_directory(&link(&inner)).is_err());
        assert!(open_directory(&file).is_err());
    }

    #[test]
    fn an_owner_releases_its_lock_while_a_duplicate_is_open() {
        let path = directory().join("locked");
        let owner = LockedFile::try_acquire(open(&path), false).unwrap();
        let duplicate = owner.try_clone().unwrap();
        assert!(LockedFile::try_acquire(open(&path), false).is_err());
        assert!(LockedFile::try_acquire(open(&path), true).is_err());
        drop(owner);
        let reopened = LockedFile::try_acquire(open(&path), false).unwrap();
        drop(duplicate);
        assert!(LockedFile::try_acquire(open(&path), true).is_err());
        drop(reopened);
    }

    #[test]
    fn shared_owners_release_only_their_own_locks() {
        let path = directory().join("shared");
        let left = LockedFile::try_acquire(open(&path), true).unwrap();
        let right = LockedFile::try_acquire(open(&path), true).unwrap();
        let left_duplicate = left.try_clone().unwrap();
        drop(left);
        assert!(LockedFile::try_acquire(open(&path), false).is_err());
        drop(right);
        let writer = LockedFile::try_acquire(open(&path), false).unwrap();
        drop(left_duplicate);
        assert!(LockedFile::try_acquire(open(&path), true).is_err());
        drop(writer);
    }
}
