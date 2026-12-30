use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::{io, mem};

use tokio::io::{AsyncRead, AsyncWrite};

use super::{CursorVec, poll_drain_tls};

pub(crate) trait IoSession {
    type Io;
    type Output;

    fn skip_handshake(&self) -> bool;
    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        Self::Io: AsyncRead + AsyncWrite + Unpin;
    fn need_flush(&self) -> bool;
    fn into_io_tls(self) -> (Self::Io, CursorVec);
    fn into_output(self) -> Self::Output;
}

pub(crate) enum MidHandshake<IS: IoSession> {
    Handshaking(IS),
    End,
    SendAlert {
        io: IS::Io,
        alert: CursorVec,
        error: io::Error,
    },
    Error {
        io: IS::Io,
        error: io::Error,
    },
}

impl<IS> Future for MidHandshake<IS>
where
    IS: IoSession + Unpin,
    IS::Io: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<IS::Output, (io::Error, IS::Io)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            match mem::replace(this, Self::End) {
                Self::Handshaking(mut stream) => {
                    if stream.skip_handshake() {
                        return Poll::Ready(Ok(stream.into_output()));
                    }
                    match stream.poll_handshake(cx) {
                        Poll::Ready(Ok(())) => return Poll::Ready(Ok(stream.into_output())),
                        Poll::Pending => {
                            *this = Self::Handshaking(stream);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(error)) => {
                            let need_flush = stream.need_flush();
                            let tls_error = error
                                .get_ref()
                                .is_some_and(|cause| cause.is::<rustls::Error>());
                            let (io, alert) = stream.into_io_tls();
                            if !tls_error || (alert.is_empty() && !need_flush) {
                                return Poll::Ready(Err((error, io)));
                            }
                            *this = Self::SendAlert { io, alert, error };
                        }
                    }
                }
                Self::SendAlert {
                    mut io,
                    mut alert,
                    error,
                } => {
                    let mut need_flush = false;
                    let sent = match poll_drain_tls(&mut io, &mut alert, &mut need_flush, cx) {
                        Poll::Ready(Ok(())) => Pin::new(&mut io).poll_flush(cx),
                        other => other,
                    };
                    match sent {
                        Poll::Pending => {
                            *this = Self::SendAlert { io, alert, error };
                            return Poll::Pending;
                        }
                        Poll::Ready(_) => return Poll::Ready(Err((error, io))),
                    }
                }
                Self::Error { io, error } => return Poll::Ready(Err((error, io))),
                Self::End => panic!("unexpected polling after handshake"),
            }
        }
    }
}
