use std::io::{self, IoSlice, Read};
use std::pin::Pin;
use std::task::{Context, Poll};

use rustls::crypto::cipher::OutboundPlain;
use rustls::{Connection, SideData, Tcp, TlsInputBuffer, VecInput};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

pub(crate) const DEFAULT_BUFFER_LIMIT: usize = 64 * 1024;

mod handshake;
pub(crate) use handshake::{IoSession, MidHandshake};

/// A `Vec<u8>` with an advancing read cursor.
///
/// Rustls appends output to a `Vec<u8>`, while Tokio may consume that output a
/// little at a time. Keeping a cursor avoids shifting the remaining bytes on
/// every partial read or write.
#[derive(Default)]
pub(crate) struct CursorVec {
    bytes: Vec<u8>,
    start: usize,
}

impl std::fmt::Debug for CursorVec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CursorVec")
            .field("pending", &self.len())
            .finish()
    }
}

impl CursorVec {
    pub(crate) fn from_vec(bytes: Vec<u8>) -> Self {
        Self { bytes, start: 0 }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn len(&self) -> usize {
        self.bytes.len() - self.start
    }

    pub(crate) fn pending(&self) -> &[u8] {
        &self.bytes[self.start..]
    }

    pub(crate) fn consume(&mut self, amount: usize) {
        assert!(amount <= self.len());
        self.start += amount;

        if self.start == self.bytes.len() {
            self.bytes.clear();
            self.start = 0;
        }
    }

    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.start = 0;
    }

    /// Returns the backing vector for APIs that only append to it.
    ///
    /// The vector may still contain a consumed prefix, so callers must not
    /// inspect or replace its existing contents.
    ///
    /// Compact only after at least half the stored bytes have been consumed.
    /// This bounds the retained prefix across appends while making compaction
    /// amortized linear.
    pub(crate) fn append_vec(&mut self) -> &mut Vec<u8> {
        let remaining = self.len();
        if remaining == 0 {
            self.clear();
        } else if self.start >= remaining {
            self.bytes.copy_within(self.start.., 0);
            self.bytes.truncate(remaining);
            self.start = 0;
        }

        &mut self.bytes
    }

    #[cfg(test)]
    fn into_pending_vec(mut self) -> Vec<u8> {
        let remaining = self.len();
        if self.start != 0 {
            self.bytes.copy_within(self.start.., 0);
            self.bytes.truncate(remaining);
        }
        self.bytes
    }
}

#[derive(Debug)]
pub(crate) enum TlsState {
    #[cfg(feature = "early-data")]
    EarlyData(usize, Vec<u8>),
    Stream,
    ReadShutdown,
    WriteShutdown,
    FullyShutdown,
}

impl TlsState {
    #[inline]
    pub(crate) fn shutdown_read(&mut self) {
        match *self {
            Self::WriteShutdown | Self::FullyShutdown => *self = Self::FullyShutdown,
            _ => *self = Self::ReadShutdown,
        }
    }

    #[inline]
    pub(crate) fn shutdown_write(&mut self) {
        match *self {
            Self::ReadShutdown | Self::FullyShutdown => *self = Self::FullyShutdown,
            _ => *self = Self::WriteShutdown,
        }
    }

    #[inline]
    pub(crate) fn writeable(&self) -> bool {
        !matches!(*self, Self::WriteShutdown | Self::FullyShutdown)
    }

    #[inline]
    pub(crate) fn readable(&self) -> bool {
        !matches!(*self, Self::ReadShutdown | Self::FullyShutdown)
    }

    #[inline]
    #[cfg(feature = "early-data")]
    pub(crate) fn is_early_data(&self) -> bool {
        matches!(self, Self::EarlyData(..))
    }

    #[inline]
    #[cfg(not(feature = "early-data"))]
    pub(crate) const fn is_early_data(&self) -> bool {
        false
    }
}

pub(crate) struct Stream<'a, IO, S: SideData> {
    pub(crate) io: &'a mut IO,
    pub(crate) session: &'a mut Connection<S, Tcp>,
    pub(crate) input: &'a mut VecInput,
    pub(crate) tls: &'a mut CursorVec,
    pub(crate) plaintext: &'a mut CursorVec,
    pub(crate) eof: bool,
    pub(crate) need_flush: bool,
}

impl<'a, IO: AsyncRead + AsyncWrite + Unpin, S: SideData> Stream<'a, IO, S> {
    pub(crate) fn new(
        io: &'a mut IO,
        session: &'a mut Connection<S, Tcp>,
        input: &'a mut VecInput,
        tls: &'a mut CursorVec,
        plaintext: &'a mut CursorVec,
    ) -> Self {
        Stream {
            io,
            session,
            input,
            tls,
            plaintext,
            // The state so far is only used to detect EOF, so both Stream
            // and EarlyData states should be acceptable.
            eof: false,
            // Whether a previous flush returned pending, or a write occured without a flush.
            need_flush: false,
        }
    }

    pub(crate) fn set_eof(mut self, eof: bool) -> Self {
        self.eof = eof;
        self
    }

    pub(crate) fn set_need_flush(mut self, need_flush: bool) -> Self {
        self.need_flush = need_flush;
        self
    }

    pub(crate) fn as_mut_pin(&mut self) -> Pin<&mut Self> {
        Pin::new(self)
    }

    #[cfg(feature = "early-data")]
    pub(crate) fn write_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        poll_write_tls(self.io, self.tls, &mut self.need_flush, cx)
    }

    fn process_input(&mut self) -> io::Result<bool> {
        self.session
            .read_tls(self.input, self.tls.append_vec())
            .handle_all(self.plaintext.append_vec())
            .map(|state| state.peer_has_closed())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    pub(crate) fn handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let peer_has_closed = self.process_input()?;
            let write = poll_flush_tls(self.io, self.tls, &mut self.need_flush, cx);
            if !self.session.is_handshaking() {
                return write;
            }
            if let Poll::Ready(Err(err)) = write {
                return Poll::Ready(Err(err));
            }
            if peer_has_closed
                || self.eof
                || self.input.has_seen_eof()
                || ready!(poll_read_tls(self.io, self.input, cx))? == 0
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tls handshake eof",
                )));
            }
        }
    }

    pub(crate) fn poll_fill_buf(mut self, cx: &mut Context<'_>) -> Poll<io::Result<&'a [u8]>> {
        while self.plaintext.is_empty() {
            // A completed handshake can leave application records in the input buffer.
            // Process those before waiting for another socket read.
            let peer_has_closed = match self.process_input() {
                Ok(closed) => closed,
                Err(err) => {
                    // Try to send a fatal alert without masking the TLS error.
                    let _ = poll_flush_tls(self.io, self.tls, &mut self.need_flush, cx);
                    return Poll::Ready(Err(err));
                }
            };
            if !self.plaintext.is_empty() || peer_has_closed {
                break;
            }
            if self.eof
                || self.input.has_seen_eof()
                || ready!(poll_read_tls(self.io, self.input, cx))? == 0
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed connection without sending TLS close_notify",
                )));
            }
        }
        Poll::Ready(Ok(self.plaintext.pending()))
    }
}

pub(crate) fn poll_read_tls<IO: AsyncRead + Unpin>(
    io: &mut IO,
    input: &mut VecInput,
    cx: &mut Context<'_>,
) -> Poll<io::Result<usize>> {
    let mut reader = SyncReadAdapter { io, cx };
    match input.read(&mut reader) {
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        result => Poll::Ready(result),
    }
}

fn poll_write_tls<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    tls: &mut CursorVec,
    need_flush: &mut bool,
    cx: &mut Context<'_>,
) -> Poll<io::Result<usize>> {
    if tls.is_empty() {
        return Poll::Ready(Ok(0));
    }

    let available = tls.len();
    match ready!(Pin::new(io).poll_write(cx, tls.pending()))? {
        0 => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        n if n > available => {
            // The amount actually written is unknowable after this contract violation.
            tls.clear();
            Poll::Ready(Err(io::Error::other(format!(
                "illegal poll_write() return value ({n} > {available})"
            ))))
        }
        n => {
            tls.consume(n);
            *need_flush = true;
            Poll::Ready(Ok(n))
        }
    }
}

fn poll_drain_tls<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    tls: &mut CursorVec,
    need_flush: &mut bool,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while !tls.is_empty() {
        ready!(poll_write_tls(io, tls, need_flush, cx))?;
    }
    Poll::Ready(Ok(()))
}

pub(crate) fn poll_flush_tls<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    tls: &mut CursorVec,
    need_flush: &mut bool,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    let write = poll_drain_tls(io, tls, need_flush, cx);
    if let Poll::Ready(Err(err)) = write {
        return Poll::Ready(Err(err));
    }
    if *need_flush {
        ready!(Pin::new(io).poll_flush(cx))?;
        *need_flush = false;
    }
    write
}

impl<IO: AsyncRead + AsyncWrite + Unpin, S: SideData> AsyncRead for Stream<'_, IO, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let data = ready!(self.as_mut().poll_fill_buf(cx))?;
        let amount = buf.remaining().min(data.len());
        buf.put_slice(&data[..amount]);
        self.plaintext.consume(amount);
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin, S: SideData> AsyncBufRead for Stream<'_, IO, S> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        Stream {
            // reborrow
            io: this.io,
            session: this.session,
            input: this.input,
            tls: this.tls,
            plaintext: this.plaintext,
            eof: this.eof,
            need_flush: this.need_flush,
        }
        .poll_fill_buf(cx)
    }

    fn consume(mut self: Pin<&mut Self>, amt: usize) {
        self.plaintext.consume(amt);
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin, S: SideData> AsyncWrite for Stream<'_, IO, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Do not grow the caller-owned TLS output buffer without bound. Pending
        // output must make progress before we accept more plaintext.
        let this = &mut *self;
        ready!(poll_drain_tls(this.io, this.tls, &mut this.need_flush, cx))?;

        let len = buf.len().min(DEFAULT_BUFFER_LIMIT);
        if let Err(err) = this
            .session
            .write((&buf[..len]).into(), this.tls.append_vec())
        {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
        }

        // The plaintext has been accepted even when the socket now blocks. The
        // generated TLS bytes remain in `tls` for the next poll.
        let _ = poll_drain_tls(this.io, this.tls, &mut this.need_flush, cx);

        Poll::Ready(Ok(len))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if bufs.iter().all(|buf| buf.is_empty()) {
            return Poll::Ready(Ok(0));
        }

        let this = &mut *self;
        ready!(poll_drain_tls(this.io, this.tls, &mut this.need_flush, cx))?;

        let mut remaining = DEFAULT_BUFFER_LIMIT;
        let mut slices = Vec::new();
        for buf in bufs.iter().filter(|buf| !buf.is_empty()) {
            let len = buf.len().min(remaining);
            slices.push(&buf[..len]);
            remaining -= len;
            if remaining == 0 {
                break;
            }
        }
        if let Err(err) = this
            .session
            .write(OutboundPlain::new(&slices), this.tls.append_vec())
        {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
        }

        let _ = poll_drain_tls(this.io, this.tls, &mut this.need_flush, cx);

        Poll::Ready(Ok(DEFAULT_BUFFER_LIMIT - remaining))
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(poll_drain_tls(this.io, this.tls, &mut this.need_flush, cx))?;

        match Pin::new(&mut self.io).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.need_flush = false;
                Poll::Ready(Ok(()))
            }
            poll => poll,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(poll_drain_tls(this.io, this.tls, &mut this.need_flush, cx))?;

        Poll::Ready(match ready!(Pin::new(&mut self.io).poll_shutdown(cx)) {
            Ok(()) => Ok(()),
            // When trying to shutdown, not being connected seems fine
            Err(err) if err.kind() == io::ErrorKind::NotConnected => Ok(()),
            Err(err) => Err(err),
        })
    }
}

/// An adapter that implements a [`Read`] interface for [`AsyncRead`] types and an
/// associated [`Context`].
///
/// Turns `Poll::Pending` into `WouldBlock`.
struct SyncReadAdapter<'a, 'b, T> {
    pub(crate) io: &'a mut T,
    pub(crate) cx: &'a mut Context<'b>,
}

impl<T: AsyncRead + Unpin> Read for SyncReadAdapter<'_, '_, T> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut buf = ReadBuf::new(buf);
        match Pin::new(&mut self.io).poll_read(self.cx, &mut buf) {
            Poll::Ready(Ok(())) => Ok(buf.filled().len()),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

#[cfg(test)]
mod cursor_vec_tests {
    use super::CursorVec;

    #[test]
    fn preserves_pending_bytes_across_compaction() {
        let mut buffer = CursorVec::from_vec(b"abcdef".to_vec());
        buffer.consume(2);
        buffer.append_vec().extend_from_slice(b"gh");
        buffer.consume(3);
        buffer.append_vec().extend_from_slice(b"ij");

        assert_eq!(buffer.pending(), b"fghij");
        assert_eq!(buffer.into_pending_vec(), b"fghij");
    }

    #[test]
    fn repeated_small_consumption_and_append_keeps_storage_bounded() {
        let mut buffer = CursorVec::from_vec(vec![0, 1]);

        for byte in 2..=u8::MAX {
            buffer.consume(1);
            buffer.append_vec().push(byte);

            assert_eq!(buffer.len(), 2);
            assert!(buffer.bytes.len() <= 2 * buffer.len());
        }

        assert_eq!(buffer.pending(), &[u8::MAX - 1, u8::MAX]);
    }
}

#[cfg(test)]
mod test_stream;
