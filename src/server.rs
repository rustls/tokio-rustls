use std::future::Future;
use std::io;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, RawSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::server::ServerHandshake;
use rustls::{Connection, NeedsInput, ServerConfig, ServerSide, Tcp, TlsInputBuffer, VecInput};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

use crate::common::{
    CursorVec, IoSession, MidHandshake, Stream, TlsState, poll_flush_tls, poll_read_tls,
};

type ServerConnection = Connection<ServerSide, Tcp>;

/// A wrapper around a `rustls::ServerConfig`, providing an async `accept` method.
#[derive(Clone)]
pub struct TlsAcceptor {
    inner: Arc<ServerConfig>,
}

impl From<Arc<ServerConfig>> for TlsAcceptor {
    fn from(inner: Arc<ServerConfig>) -> Self {
        Self { inner }
    }
}

impl TlsAcceptor {
    /// Returns a future for completing a TLS handshake for a client using `stream`.
    ///
    /// You likely want to wrap this in a timeout (for example with [`tokio::time::timeout`][])
    /// to bound the handshake time.
    ///
    /// [`tokio::time::timeout`]: https://docs.rs/tokio/latest/tokio/time/fn.timeout.html
    #[inline]
    pub fn accept<IO>(&self, stream: IO) -> Accept<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.accept_with(stream, |_| ())
    }

    /// Similar to [`Self::accept()`], but calls `f` before performing the handshake.
    ///
    /// As with [`Self::accept()`] you likely want to wrap this in a timeout to
    /// bound the handshake time.
    ///
    /// The `f` handler can use its mutable reference to configure the rustls server
    /// connection before the handshake.
    ///
    /// Because no data has been read from `stream` yet when `f` is called ClientHello
    /// dependent state (like early data) is not yet available.
    pub fn accept_with<IO, F>(&self, stream: IO, f: F) -> Accept<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut ServerConnection),
    {
        let mut session = match ServerConnection::new(self.inner.clone()) {
            Ok(session) => session,
            Err(error) => {
                return Accept(MidHandshake::Error {
                    io: stream,
                    // TODO(eliza): should this really return an `io::Error`?
                    // Probably not...
                    error: io::Error::other(error),
                });
            }
        };
        f(&mut session);

        match ServerHandshake::try_from(session) {
            Ok(handshake) => Accept(MidHandshake::Handshaking(Accepting::new(
                stream,
                handshake,
                VecInput::default(),
                CursorVec::default(),
            ))),
            Err(error) => Accept(MidHandshake::Error {
                io: stream,
                error: io::Error::other(error),
            }),
        }
    }

    /// Get a read-only reference to underlying config
    pub fn config(&self) -> &Arc<ServerConfig> {
        &self.inner
    }
}

/// A future for reading a `ClientHello` from `io` without committing to a [`ServerConfig`][].
///
/// Awaiting it yields a [`StartHandshake`], which exposes the
/// [`ClientHello`][] (for example, to choose a config based on SNI) and performs
/// the rest of the handshake via [`StartHandshake::into_stream()`].
///
/// [`ServerConfig`]: https://docs.rs/rustls/latest/rustls/server/struct.ServerConfig.html
/// [`ClientHello`]: https://docs.rs/rustls/latest/rustls/server/struct.ClientHello.html
pub struct LazyConfigAcceptor<IO> {
    handshake: Option<NeedsInput<ServerSide>>,
    io: Option<IO>,
    input: VecInput,
    tls: CursorVec,
    error: Option<io::Error>,
    need_flush: bool,
}

impl<IO> LazyConfigAcceptor<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    /// Returns a new `LazyConfigAcceptor` that reads a `ClientHello` from `io`.
    ///
    /// You likely want to wrap awaiting the acceptor in a timeout to bound how long the
    /// peer may take to send the `ClientHello`.
    ///
    /// Note that awaiting the acceptor is only the first half of the handshake and
    /// [`StartHandshake::into_stream()`] performs the rest.
    ///
    /// To bound the time for the complete handshake, share one deadline across
    /// both awaits (for example with [`tokio::time::timeout_at`][]) rather than giving each
    /// its own timeout.
    ///
    /// If a timeout elapses before the `ClientHello` arrives, [`Self::take_io()`] can
    /// recover the `io`, for example to answer the peer in plaintext before closing.
    ///
    /// [`tokio::time::timeout_at`]: https://docs.rs/tokio/latest/tokio/time/fn.timeout_at.html
    #[inline]
    pub fn new(io: IO) -> Self {
        Self {
            handshake: Some(ServerHandshake::start()),
            io: Some(io),
            input: VecInput::default(),
            tls: CursorVec::default(),
            error: None,
            need_flush: false,
        }
    }

    /// Takes back the client connection. Will return `None` if called more than once or if the
    /// connection has been accepted.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # fn choose_server_config(
    /// #     _: rustls::server::ClientHello,
    /// # ) -> std::sync::Arc<rustls::ServerConfig> {
    /// #     unimplemented!();
    /// # }
    /// # #[allow(unused_variables)]
    /// # async fn listen() {
    /// use tokio::io::AsyncWriteExt;
    /// let listener = tokio::net::TcpListener::bind("127.0.0.1:4443").await.unwrap();
    /// let (stream, _) = listener.accept().await.unwrap();
    ///
    /// let acceptor = tokio_rustls::LazyConfigAcceptor::new(stream);
    /// tokio::pin!(acceptor);
    ///
    /// match acceptor.as_mut().await {
    ///     Ok(start) => {
    ///         let client_hello = start.client_hello();
    ///         let config = choose_server_config(client_hello);
    ///         let stream = start.into_stream(config).await.unwrap();
    ///         // Proceed with handling the ServerConnection...
    ///     }
    ///     Err(err) => {
    ///         if let Some(mut stream) = acceptor.take_io() {
    ///             stream
    ///                 .write_all(
    ///                     format!("HTTP/1.1 400 Invalid Input\r\n\r\n\r\n{:?}\n", err)
    ///                         .as_bytes()
    ///                 )
    ///                 .await
    ///                 .unwrap();
    ///         }
    ///     }
    /// }
    /// # }
    /// ```
    pub fn take_io(&mut self) -> Option<IO> {
        self.io.take()
    }
}

impl<IO> Future for LazyConfigAcceptor<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<StartHandshake<IO>, io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            let io = match this.io.as_mut() {
                Some(io) => io,
                None => {
                    return Poll::Ready(Err(io::Error::other(
                        "acceptor cannot be polled after acceptance",
                    )));
                }
            };

            let sent = ready!(poll_flush_tls(io, &mut this.tls, &mut this.need_flush, cx));
            if let Some(error) = this.error.take() {
                return Poll::Ready(Err(error));
            }
            sent?;

            if this.handshake.is_none() {
                return Poll::Ready(Err(io::Error::other("acceptor has already completed")));
            }
            if ready!(poll_read_tls(io, &mut this.input, cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let handshake = this.handshake.take().expect("handshake checked above");

            match handshake.process(&mut this.input, this.tls.append_vec()) {
                Ok(ServerHandshake::Accepted(accepted)) => {
                    let io = this.io.take().unwrap();
                    return Poll::Ready(Ok(StartHandshake {
                        accepted,
                        io,
                        input: std::mem::take(&mut this.input),
                        tls: std::mem::take(&mut this.tls),
                    }));
                }
                Ok(ServerHandshake::NeedsInput(next)) => {
                    this.handshake = Some(next);
                }
                Ok(_) => {
                    return Poll::Ready(Err(io::Error::other(
                        "unexpected server handshake state before configuration",
                    )));
                }
                Err(error) => {
                    this.error = Some(io::Error::new(io::ErrorKind::InvalidData, error));
                }
            }
        }
    }
}

/// An incoming connection received through [`LazyConfigAcceptor`].
///
/// This contains the generic `IO` asynchronous transport,
/// [`ClientHello`](rustls::server::ClientHello) data,
/// and all the state required to continue the TLS handshake (e.g. via
/// [`StartHandshake::into_stream`]).
#[non_exhaustive]
#[derive(Debug)]
pub struct StartHandshake<IO> {
    accepted: rustls::server::Accepted<Tcp>,
    io: IO,
    input: VecInput,
    tls: CursorVec,
}

impl<IO> StartHandshake<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    /// Create a staged handshake from a previously accepted ClientHello and its transport.
    ///
    /// Pass the same input buffer used to read the ClientHello. The buffer may already
    /// contain more TLS records for the handshake.
    pub fn from_parts(accepted: rustls::server::Accepted<Tcp>, io: IO, input: VecInput) -> Self {
        Self {
            accepted,
            io,
            input,
            tls: CursorVec::default(),
        }
    }

    /// Returns a reference to the underlying transport.
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// Returns a mutable reference to the underlying transport.
    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.io
    }

    /// Returns the ClientHello for this connection.
    pub fn client_hello(&self) -> rustls::server::ClientHello<'_> {
        self.accepted.client_hello()
    }

    /// Sets the application data to embed in future resumption tickets.
    ///
    /// See [`rustls::server::Accepted::set_resumption_data()`] for details.
    pub fn set_resumption_data(&mut self, data: &[u8]) -> Result<(), rustls::Error> {
        self.accepted.set_resumption_data(data)
    }

    /// Returns a future that performs the rest of the TLS handshake using `config`.
    ///
    /// You likely want to wrap this in a timeout to bound the handshake time. Ideally
    /// with [`tokio::time::timeout_at`][], reusing the deadline that also bounded
    /// awaiting the [`LazyConfigAcceptor`] so both halves of the handshake share
    /// one budget. See [`LazyConfigAcceptor::new()`].
    ///
    /// [`tokio::time::timeout_at`]: https://docs.rs/tokio/latest/tokio/time/fn.timeout_at.html
    pub fn into_stream(self, config: Arc<ServerConfig>) -> Accept<IO> {
        let Self {
            accepted,
            io,
            input,
            mut tls,
        } = self;
        match accepted.choose_config(config, tls.append_vec()) {
            Ok(handshake) => Accept(MidHandshake::Handshaking(Accepting::new(
                io, handshake, input, tls,
            ))),
            Err(error) => {
                let error = io::Error::new(io::ErrorKind::InvalidData, error);
                Accept(if tls.is_empty() {
                    MidHandshake::Error { io, error }
                } else {
                    MidHandshake::SendAlert {
                        io,
                        alert: tls,
                        error,
                    }
                })
            }
        }
    }
}

/// Future returned from `TlsAcceptor::accept` which will resolve
/// once the accept handshake has finished.
pub struct Accept<IO>(MidHandshake<Accepting<IO>>);

impl<IO> Accept<IO> {
    #[inline]
    pub fn into_fallible(self) -> FallibleAccept<IO> {
        FallibleAccept(self.0)
    }

    pub fn get_ref(&self) -> Option<&IO> {
        match &self.0 {
            MidHandshake::Handshaking(sess) => Some(&sess.io),
            MidHandshake::SendAlert { io, .. } => Some(io),
            MidHandshake::Error { io, .. } => Some(io),
            MidHandshake::End => None,
        }
    }

    pub fn get_mut(&mut self) -> Option<&mut IO> {
        match &mut self.0 {
            MidHandshake::Handshaking(sess) => Some(&mut sess.io),
            MidHandshake::SendAlert { io, .. } => Some(io),
            MidHandshake::Error { io, .. } => Some(io),
            MidHandshake::End => None,
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Future for Accept<IO> {
    type Output = io::Result<TlsStream<IO>>;

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map_err(|(err, _)| err)
    }
}

/// Like [Accept], but returns `IO` on failure.
pub struct FallibleAccept<IO>(MidHandshake<Accepting<IO>>);

impl<IO: AsyncRead + AsyncWrite + Unpin> Future for FallibleAccept<IO> {
    type Output = Result<TlsStream<IO>, (io::Error, IO)>;

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

/// A wrapper around an underlying raw stream which implements the TLS or SSL
/// protocol.
pub struct TlsStream<IO> {
    pub(crate) io: IO,
    pub(crate) session: ServerConnection,
    pub(crate) input: VecInput,
    pub(crate) tls: CursorVec,
    pub(crate) plaintext: CursorVec,
    early_data: Vec<u8>,
    pub(crate) state: TlsState,
    pub(crate) need_flush: bool,
    /// Buffered error that occurred during batch reading
    pub(crate) error: Option<io::Error>,
}

impl<IO: std::fmt::Debug> std::fmt::Debug for TlsStream<IO> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsStream")
            .field("io", &self.io)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl<IO> TlsStream<IO> {
    #[inline]
    pub fn get_ref(&self) -> (&IO, &ServerConnection) {
        (&self.io, &self.session)
    }

    #[inline]
    pub fn get_mut(&mut self) -> (&mut IO, &mut ServerConnection) {
        (&mut self.io, &mut self.session)
    }

    /// Takes the TLS 1.3 early data received from the client.
    ///
    /// TLS 1.3 early data (0-RTT) may be replayed by an attacker. Only use it
    /// for operations that are safe to repeat. Reading the stream normally
    /// returns application data sent after the handshake.
    pub fn take_early_data(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.early_data)
    }

    /// Extract the transport and TLS state, including any buffered bytes.
    #[inline]
    pub fn into_inner(self) -> (IO, TlsStream<()>) {
        self.replace_io(())
    }

    /// Assembles a stream from a transport and established TLS state.
    ///
    /// Pass the state returned by [`Self::into_inner()`] to preserve buffered data
    /// while changing transports, for example when moving to another Tokio runtime.
    ///
    /// You can also pass a rustls server connection whose handshake was driven
    /// externally. In that case, the connection must have completed its handshake
    /// and any buffered data held outside the connection must have been drained.
    #[inline]
    pub fn from_parts(io: IO, state: impl Into<TlsStream<()>>) -> Self {
        state.into().replace_io(io).1
    }

    fn replace_io<NewIo>(self, io: NewIo) -> (IO, TlsStream<NewIo>) {
        let Self {
            io: old_io,
            session,
            input,
            tls,
            plaintext,
            early_data,
            state,
            need_flush,
            error,
        } = self;
        (
            old_io,
            TlsStream {
                io,
                session,
                input,
                tls,
                plaintext,
                early_data,
                state,
                need_flush,
                error,
            },
        )
    }
}

impl From<ServerConnection> for TlsStream<()> {
    fn from(session: ServerConnection) -> Self {
        debug_assert!(
            !session.is_handshaking(),
            "TlsStream::from_parts() requires a completed handshake"
        );
        Self {
            io: (),
            session,
            input: VecInput::default(),
            tls: CursorVec::default(),
            plaintext: CursorVec::default(),
            early_data: Vec::new(),
            state: TlsState::Stream,
            need_flush: false,
            error: None,
        }
    }
}

struct Accepting<IO> {
    io: IO,
    handshake: Option<ServerHandshake>,
    input: VecInput,
    tls: CursorVec,
    early_data: Vec<u8>,
    need_flush: bool,
}

impl<IO> Accepting<IO> {
    fn new(io: IO, handshake: ServerHandshake, input: VecInput, tls: CursorVec) -> Self {
        Self {
            io,
            handshake: Some(handshake),
            input,
            tls,
            early_data: Vec::new(),
            need_flush: false,
        }
    }

    fn advance(&mut self, mut handshake: ServerHandshake) -> io::Result<()> {
        let mut process_input = true;
        loop {
            handshake = match handshake {
                ServerHandshake::NeedsInput(next) if process_input => {
                    process_input = false;
                    next.process(&mut self.input, self.tls.append_vec())
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
                }
                ServerHandshake::VerifyClientIdentity(verify) => {
                    process_input = true;
                    verify
                        .with_config(self.tls.append_vec())
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
                }
                ServerHandshake::EarlyData(early_data) => {
                    let (data, next) = early_data.into_next();
                    self.early_data.extend_from_slice(&data);
                    process_input = true;
                    ServerHandshake::NeedsInput(next)
                }
                next @ (ServerHandshake::NeedsInput(_) | ServerHandshake::Complete(_)) => {
                    self.handshake = Some(next);
                    return Ok(());
                }
                _ => {
                    return Err(io::Error::other(
                        "unsupported rustls server handshake state",
                    ));
                }
            };
        }
    }
}

impl<IO> IoSession for Accepting<IO> {
    type Io = IO;
    type Output = TlsStream<IO>;

    fn skip_handshake(&self) -> bool {
        false
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            let before = self.input.slice_mut().len();
            let handshake = self.handshake.take().expect("in-progress handshake");
            self.advance(handshake)?;

            // Try both directions even when one is blocked. A bounded transport
            // may require reading the peer's flight before it can accept more output.
            let write = poll_flush_tls(&mut self.io, &mut self.tls, &mut self.need_flush, cx);
            if matches!(self.handshake, Some(ServerHandshake::Complete(_))) {
                return write;
            }
            if let Poll::Ready(Err(err)) = write {
                return Poll::Ready(Err(err));
            }

            // State transitions can leave complete records buffered.
            let remaining = self.input.slice_mut().len();
            if remaining != 0 && remaining < before {
                continue;
            }

            if self.input.has_seen_eof()
                || ready!(poll_read_tls(&mut self.io, &mut self.input, cx))? == 0
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tls handshake eof",
                )));
            }
        }
    }

    fn need_flush(&self) -> bool {
        self.need_flush
    }

    fn into_io_tls(self) -> (Self::Io, CursorVec) {
        (self.io, self.tls)
    }

    fn into_output(self) -> Self::Output {
        let Some(ServerHandshake::Complete(session)) = self.handshake else {
            unreachable!("server handshake must complete before creating its stream");
        };
        TlsStream {
            io: self.io,
            session,
            input: self.input,
            tls: self.tls,
            plaintext: CursorVec::default(),
            early_data: self.early_data,
            state: TlsState::Stream,
            need_flush: self.need_flush,
            error: None,
        }
    }
}

impl<IO> AsyncRead for TlsStream<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(err) = self.error.take() {
            return Poll::Ready(Err(err));
        };
        let data = ready!(self.as_mut().poll_fill_buf(cx))?;
        let len = data.len().min(buf.remaining());
        if len == 0 {
            return Poll::Ready(Ok(()));
        }
        buf.put_slice(&data[..len]);
        self.as_mut().consume(len);

        while buf.remaining() > 0 {
            let data = match self.as_mut().poll_fill_buf(cx) {
                Poll::Ready(Ok([])) => break,
                Poll::Ready(Ok(data)) => data,
                Poll::Ready(Err(err)) => {
                    self.error = Some(err);
                    break;
                }
                Poll::Pending => break,
            };
            let len = Ord::min(data.len(), buf.remaining());
            buf.put_slice(&data[..len]);
            self.as_mut().consume(len);
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO> AsyncBufRead for TlsStream<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        match self.state {
            TlsState::Stream | TlsState::WriteShutdown => {
                let this = self.get_mut();
                let stream = Stream::new(
                    &mut this.io,
                    &mut this.session,
                    &mut this.input,
                    &mut this.tls,
                    &mut this.plaintext,
                )
                .set_eof(!this.state.readable());

                match stream.poll_fill_buf(cx) {
                    Poll::Ready(Ok(buf)) => {
                        if buf.is_empty() {
                            this.state.shutdown_read();
                        }

                        Poll::Ready(Ok(buf))
                    }
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::ConnectionAborted => {
                        this.state.shutdown_read();
                        Poll::Ready(Err(err))
                    }
                    output => output,
                }
            }
            TlsState::ReadShutdown | TlsState::FullyShutdown => Poll::Ready(Ok(&[])),
            #[cfg(feature = "early-data")]
            ref s => unreachable!("server TLS can not hit this state: {:?}", s),
        }
    }

    fn consume(mut self: Pin<&mut Self>, amt: usize) {
        self.plaintext.consume(amt);
    }
}

impl<IO> AsyncWrite for TlsStream<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    /// Note: that it does not guarantee the final data to be sent.
    /// To be cautious, you must manually call `flush`.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut stream = Stream::new(
            &mut this.io,
            &mut this.session,
            &mut this.input,
            &mut this.tls,
            &mut this.plaintext,
        )
        .set_eof(!this.state.readable());
        stream.as_mut_pin().poll_write(cx, buf)
    }

    /// Note: that it does not guarantee the final data to be sent.
    /// To be cautious, you must manually call `flush`.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut stream = Stream::new(
            &mut this.io,
            &mut this.session,
            &mut this.input,
            &mut this.tls,
            &mut this.plaintext,
        )
        .set_eof(!this.state.readable());
        stream.as_mut_pin().poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut stream = Stream::new(
            &mut this.io,
            &mut this.session,
            &mut this.input,
            &mut this.tls,
            &mut this.plaintext,
        )
        .set_eof(!this.state.readable());
        stream.as_mut_pin().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state.writeable() {
            let this = self.as_mut().get_mut();
            this.session
                .send_close_notify(this.tls.append_vec())
                .map_err(io::Error::other)?;
            self.state.shutdown_write();
        }

        let this = self.get_mut();
        let mut stream = Stream::new(
            &mut this.io,
            &mut this.session,
            &mut this.input,
            &mut this.tls,
            &mut this.plaintext,
        )
        .set_eof(!this.state.readable());
        stream.as_mut_pin().poll_shutdown(cx)
    }
}

#[cfg(unix)]
impl<IO> AsRawFd for TlsStream<IO>
where
    IO: AsRawFd,
{
    fn as_raw_fd(&self) -> RawFd {
        self.get_ref().0.as_raw_fd()
    }
}

#[cfg(windows)]
impl<IO> AsRawSocket for TlsStream<IO>
where
    IO: AsRawSocket,
{
    fn as_raw_socket(&self) -> RawSocket {
        self.get_ref().0.as_raw_socket()
    }
}
