use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::{io, mem};

use rustls::server::AcceptedAlert;
use rustls::{ConnectionCommon, SideData};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::common::{Stream, SyncWriteAdapter, TlsState};

pub(crate) trait IoSession {
    type Io;
    type Session;

    fn skip_handshake(&self) -> bool;
    fn get_mut(&mut self) -> (&mut TlsState, &mut Self::Io, &mut Self::Session, &mut bool);
    fn into_io(self) -> Self::Io;
}

pub(crate) enum MidHandshake<IS: IoSession> {
    Handshaking(IS),
    End,
    SendAlert {
        io: IS::Io,
        alert: AcceptedAlert,
        error: io::Error,
    },
    Error {
        io: IS::Io,
        error: io::Error,
    },
    /// The handshake failed with an alert queued: write and flush it before resolving.
    FlushAlert {
        stream: IS,
        error: io::Error,
    },
}

impl<IS, SD> Future for MidHandshake<IS>
where
    IS: IoSession + Unpin,
    IS::Io: AsyncRead + AsyncWrite + Unpin,
    IS::Session: DerefMut + Deref<Target = ConnectionCommon<SD>> + Unpin,
    SD: SideData,
{
    type Output = Result<IS, (io::Error, IS::Io)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        let mut stream = match mem::replace(this, Self::End) {
            Self::Handshaking(stream) => stream,
            Self::SendAlert {
                mut io,
                mut alert,
                error,
            } => loop {
                match alert.write(&mut SyncWriteAdapter { io: &mut io, cx }) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        *this = Self::SendAlert { io, error, alert };
                        return Poll::Pending;
                    }
                    Err(_) => return Poll::Ready(Err((error, io))),
                    Ok(0) => {
                        if Pin::new(&mut io).poll_flush(cx).is_pending() {
                            *this = Self::SendAlert { io, error, alert };
                            return Poll::Pending;
                        }
                        return Poll::Ready(Err((error, io)));
                    }
                    Ok(_) => {}
                };
            },
            // Starting the handshake returned an error; fail the future immediately.
            Self::Error { io, error } => return Poll::Ready(Err((error, io))),
            Self::FlushAlert { mut stream, error } => {
                let (_, io, session, _) = stream.get_mut();
                let mut tls_stream = Stream::new(io, session);
                // Not `Stream::poll_flush`: a failed session's writer returns the error again.
                let pending = loop {
                    if !tls_stream.session.wants_write() {
                        break Pin::new(&mut tls_stream.io).poll_flush(cx).is_pending();
                    }
                    match tls_stream.write_io(cx) {
                        Poll::Ready(Ok(n)) if n > 0 => {}
                        Poll::Pending => break true,
                        Poll::Ready(_) => break false,
                    }
                };
                if pending {
                    *this = Self::FlushAlert { stream, error };
                    return Poll::Pending;
                }
                return Poll::Ready(Err((error, stream.into_io())));
            }
            _ => panic!("unexpected polling after handshake"),
        };

        if !stream.skip_handshake() {
            let (state, io, session, need_flush) = stream.get_mut();
            let mut tls_stream = Stream::new(io, session)
                .set_eof(!state.readable())
                .set_need_flush(*need_flush);

            macro_rules! try_poll {
                ( $e:expr ) => {
                    match $e {
                        Poll::Ready(Ok(x)) => x,
                        // A TLS error has an alert queued or written by the last-gasp write in
                        // `read_io`; a transport error resolves at once.
                        Poll::Ready(Err(err))
                            if err.get_ref().is_some_and(|e| e.is::<rustls::Error>()) =>
                        {
                            *this = MidHandshake::FlushAlert { stream, error: err };
                            return Pin::new(this).poll(cx);
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err((err, stream.into_io()))),
                        Poll::Pending => {
                            *need_flush = tls_stream.need_flush;
                            *this = MidHandshake::Handshaking(stream);
                            return Poll::Pending;
                        }
                    }
                };
            }

            while tls_stream.session.is_handshaking() {
                try_poll!(tls_stream.handshake(cx));
            }

            try_poll!(Pin::new(&mut tls_stream).poll_flush(cx));
        }

        Poll::Ready(Ok(stream))
    }
}
