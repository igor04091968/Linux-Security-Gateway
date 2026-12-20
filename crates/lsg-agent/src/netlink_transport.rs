//! Shared bounded raw-datagram transport for local Netlink readers.
//!
//! This layer does not decode protocol messages and never logs payload bytes.

use std::{
    io,
    task::{Context, Poll},
};

use bytes::BytesMut;
use futures_util::{future::poll_fn, ready};
use netlink_sys::{Socket, SocketAddr};
use tokio::io::unix::AsyncFd;

pub const MAX_DATAGRAM_BYTES: usize = 1024 * 1024;

pub struct NetlinkTransport(AsyncFd<Socket>);

impl NetlinkTransport {
    pub fn open(protocol: isize) -> io::Result<Self> {
        let mut socket = Socket::new(protocol)?;
        socket.bind_auto()?;
        socket.set_non_blocking(true)?;
        // SAFETY: this wrapper owns the socket until AsyncFd drops it and does
        // not replace or close its descriptor while it is registered.
        Ok(Self(unsafe { AsyncFd::register(socket)? }))
    }

    pub async fn send_to_kernel(&self, bytes: &[u8]) -> io::Result<()> {
        let kernel = SocketAddr::new(0, 0);
        let sent = poll_fn(|cx| self.poll_send_to(cx, bytes, &kernel)).await?;
        if sent != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short Netlink send",
            ));
        }
        Ok(())
    }

    pub async fn recv_datagram(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        poll_fn(|cx| self.poll_recv_full(cx)).await
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        address: &SocketAddr,
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = ready!(self.0.poll_write_ready(cx))?;
            match guard.try_io(|inner| inner.get_ref().send_to(bytes, address, 0)) {
                Ok(result) => return Poll::Ready(result),
                Err(_) => continue,
            }
        }
    }

    fn poll_recv_full(&self, cx: &mut Context<'_>) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
        loop {
            let mut guard = ready!(self.0.poll_read_ready(cx))?;
            match guard.try_io(|inner| recv_bounded(inner.get_ref())) {
                Ok(result) => return Poll::Ready(result),
                Err(_) => continue,
            }
        }
    }
}

fn recv_bounded(socket: &Socket) -> io::Result<(Vec<u8>, SocketAddr)> {
    let mut probe = BytesMut::new();
    let (peeked, _) = socket.recv_from(&mut probe, libc::MSG_PEEK | libc::MSG_TRUNC)?;
    if peeked == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty Netlink datagram",
        ));
    }
    if peeked > MAX_DATAGRAM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Netlink datagram exceeds limit",
        ));
    }
    let mut bytes = vec![0; peeked];
    let (received, address) = socket.recv_from(&mut &mut bytes[..], 0)?;
    if received != peeked {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated Netlink datagram",
        ));
    }
    Ok((bytes, address))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_limit_is_bounded_and_shared() {
        assert_eq!(MAX_DATAGRAM_BYTES, 1024 * 1024);
    }
}
