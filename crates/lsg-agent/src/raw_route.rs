//! Strict, bounded NETLINK_ROUTE datagram receive and framing.
//!
//! Raw datagrams are captured before typed decoding. The capture store is
//! private to the agent, bounded, and expires entries after a short TTL.

use std::{
    collections::VecDeque,
    io,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::BytesMut;
use futures_util::{future::poll_fn, ready};
use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NLM_F_REQUEST, NetlinkBuffer, NetlinkMessage,
    NetlinkPayload,
};
use netlink_packet_route::{RouteNetlinkMessage, address::AddressMessage, link::LinkMessage};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use tokio::{io::unix::AsyncFd, time::timeout};

pub const MAX_DATAGRAM_BYTES: usize = 1024 * 1024;
const MAX_CAPTURE_BYTES_PER_SNAPSHOT: usize = 4 * 1024 * 1024;
const MAX_CAPTURE_BYTES_TOTAL: usize = 12 * 1024 * 1024;
const MAX_CAPTURE_SNAPSHOTS: usize = 8;
const CAPTURE_TTL: Duration = Duration::from_secs(45);
const DUMP_TIMEOUT: Duration = Duration::from_secs(2);
const DUMP_ATTEMPTS: usize = 2;
const NLMSG_HEADER_BYTES: usize = 16;

static NEXT_SEQUENCE: AtomicU32 = AtomicU32::new(1);
static RAW_CAPTURES: OnceLock<Mutex<RawCaptureStore>> = OnceLock::new();

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RouteCounters {
    pub requests_sent: u64,
    pub datagrams_received: u64,
    pub bytes_received: u64,
    pub messages_received: u64,
    pub newlink_received: u64,
    pub newaddr_received: u64,
    pub decode_success: u64,
    pub decode_errors: u64,
    pub filtered_records: u64,
    pub dump_done: u64,
    pub dump_interrupted: u64,
    pub truncated_messages: u64,
    pub sequence_mismatch: u64,
    pub kernel_errors: u64,
    pub messages_without_multi: u64,
    pub raw_bytes_captured: u64,
    pub raw_capture_complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DumpKind {
    Links,
    Addresses,
}

#[derive(Debug, thiserror::Error)]
pub enum RouteReadError {
    #[error("permission denied")]
    PermissionDenied,
    #[error("netlink dump incomplete")]
    Incomplete,
    #[error("netlink decode failed")]
    Decode,
    #[error("netlink sequence mismatch")]
    SequenceMismatch,
    #[error("kernel rejected netlink request")]
    Kernel,
    #[error("unexpected netlink message")]
    UnexpectedMessage,
}

#[derive(Debug)]
pub enum DumpRecords {
    Links(Vec<LinkMessage>),
    Addresses(Vec<AddressMessage>),
}

#[derive(Debug, Default)]
struct DumpAccumulator {
    links: Vec<LinkMessage>,
    addresses: Vec<AddressMessage>,
    complete: bool,
}

impl DumpAccumulator {
    fn ingest(
        &mut self,
        kind: DumpKind,
        messages: Vec<NetlinkMessage<RouteNetlinkMessage>>,
        counters: &mut RouteCounters,
    ) -> Result<bool, RouteReadError> {
        let last_index = messages.len().saturating_sub(1);
        for (index, message) in messages.into_iter().enumerate() {
            check_interrupted(message.header.flags, counters)?;
            match message.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link))
                    if kind == DumpKind::Links =>
                {
                    counters.newlink_received += 1;
                    if message.header.flags & NLM_F_MULTIPART == 0 {
                        counters.messages_without_multi += 1;
                    }
                    self.links.push(link);
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(address))
                    if kind == DumpKind::Addresses =>
                {
                    counters.newaddr_received += 1;
                    if message.header.flags & NLM_F_MULTIPART == 0 {
                        counters.messages_without_multi += 1;
                    }
                    self.addresses.push(address);
                }
                NetlinkPayload::Done(done) => {
                    counters.dump_done += 1;
                    if index != last_index {
                        return Err(RouteReadError::UnexpectedMessage);
                    }
                    check_done_code(done.code, counters)?;
                    self.complete = true;
                    return Ok(true);
                }
                NetlinkPayload::Error(error) => {
                    if error.code.is_some_and(|code| code.get() != 0) {
                        counters.kernel_errors += 1;
                        return Err(RouteReadError::Kernel);
                    }
                }
                NetlinkPayload::Overrun(_) => {
                    counters.kernel_errors += 1;
                    return Err(RouteReadError::Incomplete);
                }
                NetlinkPayload::Noop => counters.filtered_records += 1,
                NetlinkPayload::InnerMessage(_) => {
                    counters.filtered_records += 1;
                    return Err(RouteReadError::UnexpectedMessage);
                }
                _ => return Err(RouteReadError::UnexpectedMessage),
            }
        }
        Ok(false)
    }

    fn finish(self, kind: DumpKind) -> Result<DumpRecords, RouteReadError> {
        if !self.complete {
            return Err(RouteReadError::Incomplete);
        }
        match kind {
            DumpKind::Links => Ok(DumpRecords::Links(self.links)),
            DumpKind::Addresses => Ok(DumpRecords::Addresses(self.addresses)),
        }
    }
}

#[derive(Debug)]
struct RawDatagram {
    bytes: Vec<u8>,
    /// Byte ranges are the exact original nlmsghdr+payload+alignment padding.
    message_ranges: Vec<(usize, usize)>,
}

#[derive(Debug)]
struct RawCapture {
    id: String,
    created: Instant,
    bytes: usize,
    complete: bool,
    datagrams: Vec<RawDatagram>,
}

#[derive(Debug, Default)]
struct RawCaptureStore {
    snapshots: VecDeque<RawCapture>,
    bytes: usize,
}

impl RawCaptureStore {
    fn prune(&mut self) {
        while self
            .snapshots
            .front()
            .is_some_and(|entry| entry.created.elapsed() > CAPTURE_TTL)
        {
            if let Some(old) = self.snapshots.pop_front() {
                self.bytes = self.bytes.saturating_sub(old.bytes);
            }
        }
    }

    fn record_datagram(&mut self, id: &str, bytes: &[u8]) -> bool {
        self.prune();
        let index = match self.snapshots.iter().position(|entry| entry.id == id) {
            Some(index) => index,
            None => {
                while self.snapshots.len() >= MAX_CAPTURE_SNAPSHOTS {
                    if let Some(old) = self.snapshots.pop_front() {
                        self.bytes = self.bytes.saturating_sub(old.bytes);
                    }
                }
                self.snapshots.push_back(RawCapture {
                    id: id.to_owned(),
                    created: Instant::now(),
                    bytes: 0,
                    complete: true,
                    datagrams: Vec::new(),
                });
                self.snapshots.len() - 1
            }
        };
        let entry = &mut self.snapshots[index];
        if entry.bytes.saturating_add(bytes.len()) > MAX_CAPTURE_BYTES_PER_SNAPSHOT {
            entry.complete = false;
            return false;
        }
        while self.bytes.saturating_add(bytes.len()) > MAX_CAPTURE_BYTES_TOTAL {
            let Some(old) = self.snapshots.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(old.bytes);
            if old.id == id {
                self.snapshots.push_back(old);
                if let Some(current) = self.snapshots.iter_mut().find(|value| value.id == id) {
                    current.complete = false;
                }
                return false;
            }
        }
        let Some(entry) = self.snapshots.iter_mut().find(|value| value.id == id) else {
            return false;
        };
        entry.bytes += bytes.len();
        entry.datagrams.push(RawDatagram {
            bytes: bytes.to_vec(),
            message_ranges: Vec::new(),
        });
        self.bytes += bytes.len();
        true
    }

    fn record_message_range(&mut self, id: &str, datagram_index: usize, range: (usize, usize)) {
        self.prune();
        if let Some(entry) = self.snapshots.iter_mut().find(|entry| entry.id == id)
            && let Some(datagram) = entry.datagrams.get_mut(datagram_index)
        {
            datagram.message_ranges.push(range);
        }
    }

    fn is_lossless(&mut self, id: &str) -> bool {
        self.prune();
        self.snapshots
            .iter()
            .find(|entry| entry.id == id)
            .is_some_and(|entry| {
                entry.complete
                    && entry.datagrams.iter().all(|datagram| {
                        let mut cursor = 0;
                        for (offset, length) in &datagram.message_ranges {
                            if *offset != cursor
                                || length == &0
                                || offset.saturating_add(*length) > datagram.bytes.len()
                            {
                                return false;
                            }
                            cursor += length;
                        }
                        cursor == datagram.bytes.len()
                    })
            })
    }

    #[cfg(test)]
    fn datagrams(&mut self, id: &str) -> Option<(bool, Vec<(Vec<u8>, Vec<(usize, usize)>)>)> {
        self.prune();
        self.snapshots
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| {
                (
                    entry.complete,
                    entry
                        .datagrams
                        .iter()
                        .map(|frame| (frame.bytes.clone(), frame.message_ranges.clone()))
                        .collect(),
                )
            })
    }
}

fn raw_store() -> &'static Mutex<RawCaptureStore> {
    RAW_CAPTURES.get_or_init(|| Mutex::new(RawCaptureStore::default()))
}

fn capture_datagram(id: &str, bytes: &[u8]) -> bool {
    raw_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_datagram(id, bytes)
}

fn capture_message_range(id: &str, datagram_index: usize, range: (usize, usize)) {
    raw_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_message_range(id, datagram_index, range);
}

fn capture_is_lossless(id: &str) -> bool {
    raw_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_lossless(id)
}

struct RouteSocket(AsyncFd<Socket>);

impl RouteSocket {
    fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.set_non_blocking(true)?;
        // SAFETY: this wrapper owns the socket until AsyncFd drops it and does
        // not replace or close its descriptor while it is registered.
        Ok(Self(unsafe { AsyncFd::register(socket)? }))
    }

    async fn send(&self, bytes: &[u8]) -> io::Result<()> {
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

    async fn recv_datagram(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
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

pub async fn dump(
    kind: DumpKind,
    capture_id: &str,
    counters: &mut RouteCounters,
) -> Result<DumpRecords, RouteReadError> {
    let mut last_error = RouteReadError::Incomplete;
    for _ in 0..DUMP_ATTEMPTS {
        match timeout(DUMP_TIMEOUT, dump_once(kind, capture_id, counters)).await {
            Ok(Ok(records)) => return Ok(records),
            Ok(Err(RouteReadError::PermissionDenied)) => {
                return Err(RouteReadError::PermissionDenied);
            }
            Ok(Err(error @ RouteReadError::SequenceMismatch)) => return Err(error),
            Ok(Err(error @ RouteReadError::Decode)) => return Err(error),
            Ok(Err(error @ RouteReadError::Kernel)) => return Err(error),
            Ok(Err(error)) => last_error = error,
            Err(_) => last_error = RouteReadError::Incomplete,
        }
    }
    Err(last_error)
}

async fn dump_once(
    kind: DumpKind,
    capture_id: &str,
    counters: &mut RouteCounters,
) -> Result<DumpRecords, RouteReadError> {
    let socket = RouteSocket::open().map_err(map_io_error)?;
    let sequence = NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed).max(1);
    let capture_id = format!("{capture_id}-{sequence}");
    let request = make_request(kind, sequence);
    socket.send(&request).await.map_err(map_io_error)?;
    counters.requests_sent += 1;
    let mut dump = DumpAccumulator::default();
    let mut datagram_index = 0_usize;
    loop {
        let (datagram, source) = match timeout(DUMP_TIMEOUT, socket.recv_datagram()).await {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                return Err(map_receive_error(error, counters));
            }
            Err(_) => return Err(RouteReadError::Incomplete),
        };
        counters.datagrams_received += 1;
        counters.bytes_received += datagram.len() as u64;
        if !capture_datagram(&capture_id, &datagram) {
            return Err(RouteReadError::Incomplete);
        }
        counters.raw_bytes_captured += datagram.len() as u64;
        if source.port_number() != 0 {
            counters.sequence_mismatch += 1;
            return Err(RouteReadError::SequenceMismatch);
        }
        let messages = decode_datagram(&datagram, sequence, counters, &capture_id, datagram_index)?;
        datagram_index += 1;
        if dump.ingest(kind, messages, counters)? {
            if !capture_is_lossless(&capture_id) {
                return Err(RouteReadError::Incomplete);
            }
            counters.raw_capture_complete = true;
            return dump.finish(kind);
        }
    }
}

fn make_request(kind: DumpKind, sequence: u32) -> Vec<u8> {
    let payload = match kind {
        DumpKind::Links => RouteNetlinkMessage::GetLink(LinkMessage::default()),
        DumpKind::Addresses => RouteNetlinkMessage::GetAddress(AddressMessage::default()),
    };
    let mut message = NetlinkMessage::from(payload);
    message.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    message.header.sequence_number = sequence;
    message.finalize();
    let mut bytes = vec![0; message.buffer_len()];
    message.serialize(&mut bytes);
    bytes
}

fn decode_datagram(
    datagram: &[u8],
    expected_sequence: u32,
    counters: &mut RouteCounters,
    capture_id: &str,
    datagram_index: usize,
) -> Result<Vec<NetlinkMessage<RouteNetlinkMessage>>, RouteReadError> {
    let mut offset = 0;
    let mut messages = Vec::new();
    while offset < datagram.len() {
        let remainder = &datagram[offset..];
        if remainder.len() < NLMSG_HEADER_BYTES {
            counters.decode_errors += 1;
            counters.truncated_messages += 1;
            return Err(RouteReadError::Decode);
        }
        let buffer = NetlinkBuffer::new_checked(remainder).map_err(|_| {
            counters.decode_errors += 1;
            RouteReadError::Decode
        })?;
        let length = buffer.length() as usize;
        if length < NLMSG_HEADER_BYTES || length > remainder.len() {
            counters.decode_errors += 1;
            counters.truncated_messages += 1;
            return Err(RouteReadError::Decode);
        }
        let aligned_length = length.saturating_add(3) & !3;
        let segment_length = if aligned_length <= remainder.len() {
            aligned_length
        } else if length == remainder.len() {
            length
        } else {
            counters.decode_errors += 1;
            counters.truncated_messages += 1;
            return Err(RouteReadError::Decode);
        };
        capture_message_range(capture_id, datagram_index, (offset, segment_length));
        counters.messages_received += 1;
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&remainder[..length])
            .map_err(|_| {
                counters.decode_errors += 1;
                RouteReadError::Decode
            })?;
        counters.decode_success += 1;
        if message.header.sequence_number != expected_sequence {
            counters.sequence_mismatch += 1;
            return Err(RouteReadError::SequenceMismatch);
        }
        messages.push(message);
        offset += segment_length;
    }
    Ok(messages)
}

fn check_interrupted(flags: u16, counters: &mut RouteCounters) -> Result<(), RouteReadError> {
    if flags & NLM_F_DUMP_INTR != 0 {
        counters.dump_interrupted += 1;
        Err(RouteReadError::Incomplete)
    } else {
        Ok(())
    }
}

fn check_done_code(code: i32, counters: &mut RouteCounters) -> Result<(), RouteReadError> {
    if code == 0 {
        Ok(())
    } else {
        counters.kernel_errors += 1;
        Err(RouteReadError::Kernel)
    }
}

fn map_io_error(error: io::Error) -> RouteReadError {
    match error.kind() {
        io::ErrorKind::PermissionDenied => RouteReadError::PermissionDenied,
        _ => RouteReadError::Incomplete,
    }
}

fn map_receive_error(error: io::Error, counters: &mut RouteCounters) -> RouteReadError {
    if error.raw_os_error() == Some(libc::ENOBUFS) {
        counters.kernel_errors += 1;
        RouteReadError::Incomplete
    } else if error.kind() == io::ErrorKind::PermissionDenied {
        RouteReadError::PermissionDenied
    } else {
        if error.kind() == io::ErrorKind::InvalidData
            || error.kind() == io::ErrorKind::UnexpectedEof
        {
            counters.truncated_messages += 1;
        }
        RouteReadError::Incomplete
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::link::{LinkAttribute, LinkFlags};

    fn message(payload: RouteNetlinkMessage, sequence: u32, flags: u16) -> Vec<u8> {
        let mut message = NetlinkMessage::from(payload);
        message.header.sequence_number = sequence;
        message.header.flags = flags;
        message.finalize();
        let mut bytes = vec![0; message.buffer_len()];
        message.serialize(&mut bytes);
        bytes.resize((bytes.len() + 3) & !3, 0);
        bytes
    }

    fn synthetic_link(index: u32, name: &str) -> RouteNetlinkMessage {
        let mut link = LinkMessage::default();
        link.header.index = index;
        link.header.flags = LinkFlags::Up;
        link.attributes.push(LinkAttribute::IfName(name.to_owned()));
        RouteNetlinkMessage::NewLink(link)
    }

    #[test]
    fn framing_accepts_multiple_messages_and_datagrams_without_dropping() {
        let first = message(synthetic_link(1, "fixture-a"), 9, NLM_F_MULTIPART);
        let second = message(synthetic_link(2, "fixture-b"), 9, NLM_F_MULTIPART);
        let mut done_message: NetlinkMessage<RouteNetlinkMessage> =
            NetlinkMessage::new(Default::default(), NetlinkPayload::Done(Default::default()));
        done_message.header.sequence_number = 9;
        done_message.header.flags = NLM_F_MULTIPART;
        done_message.finalize();
        let mut done = vec![0; done_message.buffer_len()];
        done_message.serialize(&mut done);
        let mut datagram = first.clone();
        datagram.extend_from_slice(&second);
        let mut counters = RouteCounters::default();
        let parsed = decode_datagram(&datagram, 9, &mut counters, "fixture-frames", 0).unwrap();
        assert_eq!(parsed.len(), 2);
        let mut accumulator = DumpAccumulator::default();
        assert!(
            !accumulator
                .ingest(DumpKind::Links, parsed, &mut counters)
                .unwrap()
        );
        let tail = decode_datagram(&done, 9, &mut counters, "fixture-frames", 1).unwrap();
        assert_eq!(tail.len(), 1);
        assert!(matches!(tail[0].payload, NetlinkPayload::Done(_)));
        assert!(
            accumulator
                .ingest(DumpKind::Links, tail, &mut counters)
                .unwrap()
        );
        let DumpRecords::Links(records) = accumulator.finish(DumpKind::Links).unwrap() else {
            panic!("expected link records")
        };
        assert_eq!(records.len(), 2);
        assert_eq!(counters.messages_received, 3);
        assert_eq!(counters.decode_success, 3);
    }

    #[test]
    fn missing_done_and_done_error_never_finish_as_empty_success() {
        let accumulator = DumpAccumulator::default();
        assert!(matches!(
            accumulator.finish(DumpKind::Links),
            Err(RouteReadError::Incomplete)
        ));
        let mut accumulator = DumpAccumulator::default();
        let mut counters = RouteCounters::default();
        let mut done_payload = netlink_packet_core::DoneMessage::default();
        done_payload.code = -5;
        let mut done: NetlinkMessage<RouteNetlinkMessage> =
            NetlinkMessage::new(Default::default(), NetlinkPayload::Done(done_payload));
        done.header.sequence_number = 4;
        done.finalize();
        let mut bytes = vec![0; done.buffer_len()];
        done.serialize(&mut bytes);
        let parsed = decode_datagram(&bytes, 4, &mut counters, "done-error", 0).unwrap();
        assert!(matches!(
            accumulator.ingest(DumpKind::Links, parsed, &mut counters),
            Err(RouteReadError::Kernel)
        ));
        assert_eq!(counters.kernel_errors, 1);
    }

    #[test]
    fn raw_capture_keeps_datagram_message_order_padding_and_duplicates() {
        let mut link = LinkMessage::default();
        link.header.index = 4;
        link.attributes
            .push(LinkAttribute::IfName("first".to_owned()));
        link.attributes
            .push(LinkAttribute::IfName("second".to_owned()));
        let mut bytes = message(RouteNetlinkMessage::NewLink(link), 11, NLM_F_MULTIPART);
        let pad = bytes.len() - 1;
        bytes[pad] = 0xa5;
        let mut counters = RouteCounters::default();
        let id = format!("raw-test-{}", NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed));
        assert!(capture_datagram(&id, &bytes));
        let parsed = decode_datagram(&bytes, 11, &mut counters, &id, 0).unwrap();
        assert_eq!(parsed.len(), 1);
        let capture = raw_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .datagrams(&id)
            .unwrap();
        assert!(capture.0);
        assert_eq!(capture.1[0].0, bytes);
        let range = capture.1[0].1[0];
        assert_eq!(
            &capture.1[0].0[range.0..range.0 + range.1],
            bytes.as_slice()
        );
        raw_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshots
            .retain(|entry| entry.id != id);
    }

    #[test]
    fn malformed_truncated_and_sequence_mismatch_are_visible_errors() {
        let mut counters = RouteCounters::default();
        assert!(decode_datagram(&[1, 2, 3], 1, &mut counters, "bad", 0).is_err());
        assert_eq!(counters.decode_errors, 1);
        let raw = message(synthetic_link(1, "fixture"), 2, NLM_F_MULTIPART);
        assert!(matches!(
            decode_datagram(&raw, 3, &mut counters, "seq", 0),
            Err(RouteReadError::SequenceMismatch)
        ));
        assert_eq!(counters.sequence_mismatch, 1);
    }

    #[test]
    fn repeated_link_attributes_are_preserved_by_typed_projection() {
        let mut link = LinkMessage::default();
        link.header.index = 4;
        link.attributes
            .push(LinkAttribute::IfName("first".to_owned()));
        link.attributes
            .push(LinkAttribute::IfName("second".to_owned()));
        let raw = message(RouteNetlinkMessage::NewLink(link), 17, NLM_F_MULTIPART);
        let parsed = decode_datagram(&raw, 17, &mut RouteCounters::default(), "dupe", 0).unwrap();
        let RouteNetlinkPayload::Link(link) = payload(&parsed[0]);
        assert_eq!(
            link.attributes
                .iter()
                .filter(|a| matches!(a, LinkAttribute::IfName(_)))
                .count(),
            2
        );
    }

    #[test]
    fn unknown_nested_linkinfo_is_retained_by_the_typed_packet_decoder() {
        use netlink_packet_route::link::{InfoData, InfoKind, LinkInfo};
        let mut link = LinkMessage::default();
        link.header.index = 44;
        link.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Other("future-link-kind".into())),
            LinkInfo::Data(InfoData::Other(vec![0x04, 0x00, 0xf1, 0x7f])),
        ]));
        let bytes = message(RouteNetlinkMessage::NewLink(link), 19, NLM_F_MULTIPART);
        let decoded =
            decode_datagram(&bytes, 19, &mut RouteCounters::default(), "nested", 0).unwrap();
        let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) = &decoded[0].payload
        else {
            panic!("expected new-link message")
        };
        assert!(link.attributes.iter().any(|attribute| matches!(
            attribute,
            LinkAttribute::LinkInfo(info) if info.iter().any(|value| matches!(value, LinkInfo::Data(InfoData::Other(raw)) if raw == &[0x04, 0x00, 0xf1, 0x7f]))
        )));
    }

    enum RouteNetlinkPayload<'a> {
        Link(&'a LinkMessage),
    }
    fn payload(message: &NetlinkMessage<RouteNetlinkMessage>) -> RouteNetlinkPayload<'_> {
        match &message.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) => {
                RouteNetlinkPayload::Link(link)
            }
            _ => panic!("unexpected payload"),
        }
    }

    #[test]
    fn capture_store_enforces_limits_without_leaking_raw_bytes_to_diagnostics() {
        let id = format!(
            "limit-test-{}",
            NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let bytes = vec![0x5a; MAX_CAPTURE_BYTES_PER_SNAPSHOT + 1];
        assert!(!capture_datagram(&id, &bytes));
        let capture = raw_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .datagrams(&id)
            .unwrap();
        assert!(!capture.0);
        raw_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshots
            .retain(|entry| entry.id != id);
    }

    #[test]
    fn interrupted_dump_and_done_error_are_explicit_failures() {
        let mut counters = RouteCounters::default();
        assert!(matches!(
            check_interrupted(NLM_F_DUMP_INTR, &mut counters),
            Err(RouteReadError::Incomplete)
        ));
        assert_eq!(counters.dump_interrupted, 1);
        assert!(matches!(
            check_done_code(-5, &mut counters),
            Err(RouteReadError::Kernel)
        ));
        assert_eq!(counters.kernel_errors, 1);
    }

    #[test]
    fn enobufs_and_unexpected_socket_termination_are_visible_incomplete_errors() {
        let mut counters = RouteCounters::default();
        assert!(matches!(
            map_receive_error(io::Error::from_raw_os_error(libc::ENOBUFS), &mut counters),
            RouteReadError::Incomplete
        ));
        assert_eq!(counters.kernel_errors, 1);
        assert!(matches!(
            map_receive_error(
                io::Error::new(io::ErrorKind::UnexpectedEof, "fixture"),
                &mut counters
            ),
            RouteReadError::Incomplete
        ));
        assert_eq!(counters.truncated_messages, 1);
    }

    #[test]
    fn raw_capture_is_not_declared_lossless_until_framing_covers_every_byte() {
        let id = format!(
            "lossless-check-{}",
            NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let bytes = message(synthetic_link(1, "fixture"), 1, NLM_F_MULTIPART);
        assert!(capture_datagram(&id, &bytes));
        assert!(!capture_is_lossless(&id));
        let mut counters = RouteCounters::default();
        assert!(decode_datagram(&bytes, 1, &mut counters, &id, 0).is_ok());
        assert!(capture_is_lossless(&id));
        raw_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshots
            .retain(|entry| entry.id != id);
    }
}
