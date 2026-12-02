//! Canonical byte encoding of commitments and proofs, and helpers for
//! encoding composite types.

use crate::{Result, VkdError};

/// Canonical byte encoding.
///
/// It must be deterministic: generic code may hash commitments through it,
/// proof sizes are measured as its length, and it is what goes over the
/// network.
pub trait Wire: Sized {
    /// Encodes `self`.
    fn to_wire(&self) -> Vec<u8>;
    /// Decodes a value produced by [`Wire::to_wire`].
    fn from_wire(bytes: &[u8]) -> Result<Self>;
}

impl Wire for Vec<u8> {
    fn to_wire(&self) -> Vec<u8> {
        self.clone()
    }
    fn from_wire(bytes: &[u8]) -> Result<Self> {
        Ok(bytes.to_vec())
    }
}

impl Wire for [u8; 32] {
    fn to_wire(&self) -> Vec<u8> {
        self.to_vec()
    }
    fn from_wire(bytes: &[u8]) -> Result<Self> {
        bytes
            .try_into()
            .map_err(|_| VkdError::Decode(format!("expected 32 bytes, got {}", bytes.len())))
    }
}

impl Wire for u64 {
    fn to_wire(&self) -> Vec<u8> {
        self.to_le_bytes().to_vec()
    }
    fn from_wire(bytes: &[u8]) -> Result<Self> {
        Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| {
            VkdError::Decode("expected 8 bytes".into())
        })?))
    }
}

impl Wire for () {
    fn to_wire(&self) -> Vec<u8> {
        Vec::new()
    }
    fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            Ok(())
        } else {
            Err(VkdError::Decode("expected empty encoding".into()))
        }
    }
}

/// Length-prefixed concatenation, for building `Wire` impls of composite types.
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    /// An empty buffer.
    pub fn new() -> Self {
        Writer(Vec::new())
    }
    /// Appends a little-endian `u32`.
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    /// Appends a little-endian `u64`.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    /// Appends a length-prefixed byte string.
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u64(b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }
}

/// Reads what a [`Writer`] wrote.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(VkdError::Decode("truncated".into()));
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h)
    }
    /// Reads a little-endian `u32`.
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    /// Reads a little-endian `u64`.
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    /// Reads a length-prefixed byte string.
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u64()? as usize;
        self.take(n)
    }
    /// Fails if anything is left unread.
    pub fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(VkdError::Decode("trailing bytes".into()))
        }
    }
}
