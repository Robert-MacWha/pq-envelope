use crate::{OpenError, RecvChannel, SendChannel, Suite, channel::Direction, kdf::Kdf};

/// A channel for scanning a sender's own messages after recovering a channel from its INIT.
pub struct RecoveryChannel<S: Suite>(RecvChannel<S>);

impl<S: Suite> RecoveryChannel<S> {
    pub(crate) fn new(root: <S::Kdf as Kdf>::Prk) -> Self {
        Self(RecvChannel::new(root, Direction::Initiator))
    }

    /// See [`RecvChannel::open`].
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, OpenError> {
        self.0.open(ciphertext)
    }

    /// See [`RecvChannel::open_at`].
    pub fn open_at(&mut self, i: u64, ct: &[u8]) -> Result<Vec<u8>, OpenError> {
        self.0.open_at(i, ct)
    }

    /// See [`RecvChannel::expected_tag`].
    pub fn expected_tag(&self, i: u64) -> S::Tag {
        self.0.expected_tag(i)
    }

    /// See [`RecvChannel::expected_tags`].
    pub fn expected_tags(&self) -> impl Iterator<Item = (S::Tag, u64)> {
        self.0.expected_tags()
    }

    /// Converts this channel into a sending channel.
    pub fn into_send(self) -> SendChannel<S> {
        SendChannel::resume(self.0.root().clone(), Direction::Initiator, self.0.latest())
    }
}
