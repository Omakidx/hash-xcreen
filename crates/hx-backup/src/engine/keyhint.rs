//! Opening a repository with one named key file (docs/ipc.md section 6.14, decision 55).
//!
//! `rustic_core` 0.14 opens a repository by trying every key file with the password (each try is a
//! slow scrypt derivation) and has no public way to name the one to use. [`KeyHint`] wraps the
//! repository backend and lists only that key file, so that the open tries it alone. A hint that
//! names no key of the repository leaves the listing empty, and the open fails like a wrong
//! password. Everything else, including the removal and the writing of key files, goes to the
//! wrapped backend unchanged.

use std::sync::Arc;

use bytes::Bytes;
use rustic_core::{FileType, Id, ReadBackend, RusticResult, WriteBackend};

/// The backend that shows one key file.
pub(super) struct KeyHint {
    inner: Arc<dyn WriteBackend>,
    key: Id,
}

impl KeyHint {
    pub(super) fn new(inner: Arc<dyn WriteBackend>, key: Id) -> Self {
        Self { inner, key }
    }
}

impl ReadBackend for KeyHint {
    fn location(&self) -> String {
        self.inner.location()
    }
    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        self.inner.warmup_path(tpe, id)
    }
    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        let mut l = self.inner.list_with_size(tpe)?;
        if tpe == FileType::Key {
            l.retain(|(id, _)| *id == self.key);
        }
        Ok(l)
    }
    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<Bytes> {
        self.inner.read_full(tpe, id)
    }
    fn read_partial(
        &self,
        tpe: FileType,
        id: &Id,
        cacheable: bool,
        offset: u32,
        length: u32,
    ) -> RusticResult<Bytes> {
        self.inner.read_partial(tpe, id, cacheable, offset, length)
    }
}

impl WriteBackend for KeyHint {
    fn create(&self) -> RusticResult<()> {
        self.inner.create()
    }
    fn write_bytes(
        &self,
        tpe: FileType,
        id: &Id,
        cacheable: bool,
        content: rustic_core::BytesList,
    ) -> RusticResult<()> {
        self.inner.write_bytes(tpe, id, cacheable, content)
    }
    fn remove(&self, tpe: FileType, id: &Id, cacheable: bool) -> RusticResult<()> {
        self.inner.remove(tpe, id, cacheable)
    }
}
