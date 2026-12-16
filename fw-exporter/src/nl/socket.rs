//! `NETLINK_NETFILTER` sockets.

use super::Error;
use super::consts::*;
use super::msg::{Message, Msg, Msgs, nfnl_request};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// Receive buffer size. Dump datagrams are at most 32 KiB and an event is a
/// single message, so nothing legitimate comes close.
pub const RECV_BUF: usize = 1 << 20;

pub struct Socket {
    fd: OwnedFd,
    buf: Box<[u8]>,
    portid: u32,
    seq: u32,
}

impl Socket {
    /// Opens a socket subscribed to the `NFNLGRP_*` multicast `groups` (none
    /// for a dump socket). `rcvbuf` sets `SO_RCVBUFFORCE`, which needs
    /// `CAP_NET_ADMIN`, as does any conntrack group.
    pub fn open(groups: &[u32], rcvbuf: Option<usize>) -> Result<Socket, Error> {
        let mut mask = 0u32;
        for &g in groups {
            if !(1..=32).contains(&g) {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("netlink group {g} not bindable by mask"),
                )));
            }
            mask |= 1 << (g - 1);
        }

        // SAFETY: plain syscall; the result is checked before use.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if raw < 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        // SAFETY: `raw` is a fresh descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        if let Some(n) = rcvbuf {
            let n = libc::c_int::try_from(n).map_err(|_| {
                Error::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "rcvbuf exceeds c_int",
                ))
            })?;
            setsockopt(&fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, n)?;
        }

        let mut sa = sockaddr_nl();
        sa.nl_groups = mask;
        let len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: `sa` is a valid sockaddr_nl of `len` bytes.
        if unsafe { libc::bind(fd.as_raw_fd(), (&raw const sa).cast(), len) } < 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        let mut len = len;
        // SAFETY: getsockname writes at most `len` bytes into `sa`.
        if unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut sa).cast(), &mut len) } < 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }

        Ok(Socket {
            fd,
            buf: vec![0; RECV_BUF].into_boxed_slice(),
            portid: sa.nl_pid,
            seq: 0,
        })
    }

    /// The port id the kernel assigned at bind.
    pub fn portid(&self) -> u32 {
        self.portid
    }

    pub fn send(&self, req: &[u8]) -> Result<(), Error> {
        let sa = sockaddr_nl();
        loop {
            // SAFETY: `req` and `sa` are valid for the lengths passed.
            let n = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    req.as_ptr().cast(),
                    req.len(),
                    0,
                    (&raw const sa).cast(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if n >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(Error::Io(e));
            }
        }
    }

    /// Blocks for the next datagram from the kernel.
    pub fn recv(&mut self) -> Result<&[u8], Error> {
        match self.recv_into(0)? {
            Some(n) => Ok(&self.buf[..n]),
            None => Err(Error::Io(io::ErrorKind::WouldBlock.into())),
        }
    }

    /// The next queued datagram, or `None` if the queue is empty.
    pub fn try_recv(&mut self) -> Result<Option<&[u8]>, Error> {
        Ok(self.recv_into(libc::MSG_DONTWAIT)?.map(|n| &self.buf[..n]))
    }

    /// Receives into `buf`, dropping datagrams not sent by the kernel: any
    /// local process may unicast to our port id.
    fn recv_into(&mut self, flags: libc::c_int) -> Result<Option<usize>, Error> {
        loop {
            let mut sa = sockaddr_nl();
            let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: `buf` and `sa` are valid for the lengths passed. With
            // MSG_TRUNC the return is the datagram's full length, but at most
            // `buf.len()` bytes are written.
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                    flags | libc::MSG_TRUNC,
                    (&raw mut sa).cast(),
                    &mut len,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                return match e.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => Ok(None),
                    Some(libc::ENOBUFS) => Err(Error::Lost),
                    _ => Err(Error::Io(e)),
                };
            }
            let n = n as usize;
            if sa.nl_pid != 0 {
                continue;
            }
            if n > self.buf.len() {
                return Err(Error::Truncated(n));
            }
            return Ok(Some(n));
        }
    }

    /// Requests a dump of every IPv4 conntrack entry and returns the request's
    /// sequence number. Replies are `IPCTNL_MSG_CT_NEW` messages carrying it,
    /// ended by `Msg::Done` with it.
    pub fn start_ct_dump(&mut self) -> Result<u32, Error> {
        self.seq = self.seq.wrapping_add(1);
        let req = nfnl_request(
            NFNL_SUBSYS_CTNETLINK,
            IPCTNL_MSG_CT_GET,
            NLM_F_DUMP,
            self.seq,
            AF_INET,
        );
        self.send(&req)?;
        Ok(self.seq)
    }

    /// Runs a conntrack dump to completion, calling `f` for each reply.
    /// Leftovers of an earlier, abandoned dump are skipped by sequence number.
    pub fn ct_dump(&mut self, mut f: impl FnMut(Message<'_>)) -> Result<(), Error> {
        let seq = self.start_ct_dump()?;
        loop {
            for m in Msgs::new(self.recv()?) {
                match m? {
                    Msg::Data(m) if m.seq == seq => f(m),
                    Msg::Done { seq: s } if s == seq => return Ok(()),
                    _ => {}
                }
            }
        }
    }
}

impl AsFd for Socket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn sockaddr_nl() -> libc::sockaddr_nl {
    // SAFETY: sockaddr_nl is plain data; all-zero is valid.
    let mut sa: libc::sockaddr_nl = unsafe { zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa
}

fn setsockopt(
    fd: &OwnedFd,
    level: libc::c_int,
    opt: libc::c_int,
    v: libc::c_int,
) -> Result<(), Error> {
    // SAFETY: `v` is a c_int, the size passed.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            (&raw const v).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    Ok(())
}
