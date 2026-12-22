//! Offline-only decoder for synthetic Netfilter messages.
//!
//! This crate never opens a socket and never applies kernel state. Raw wire
//! bytes are retained independently of the typed projection. Any parse error
//! invalidates the whole datagram; it is never converted into an empty ruleset.

use netlink_packet_core::ParseableParametrized;
use netlink_packet_core::{
    DefaultNla, NLA_F_NET_BYTEORDER, NLA_TYPE_MASK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkHeader,
    NetlinkMessage, NetlinkPayload, Nla,
};
use netlink_packet_netfilter::{
    NetfilterHeader, NetfilterMessage, NetfilterMessageInner, NetfilterProtoFamily,
    nftables::{
        Bitwise, ChainMessage, Cmp, DataAttribute, ExpressionAttribute, Expressions, Immediate,
        ListAttribute, Lookup, Meta, MetaKey, NfTablesMessage, Operator, Payload, Register,
        RuleAttribute, RuleMessage, SetElementList, SetElementMessage, SetMessage, TableMessage,
        Verdict, VerdictAttribute,
    },
};

const NLMSG_HEADER_LEN: usize = 16;
const NFGEN_HEADER_LEN: usize = 4;
const NFNL_SUBSYS_NFTABLES: u8 = 10;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_MULTIPART: u16 = 0x2;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const MAX_EXPRESSION_NAME_CHARS: usize = 64;
const MAX_EXPRESSION_ATTRIBUTES: usize = 32;
const NLMSG_OVERRUN: u16 = 4;

/// Fixed nftables inventory operations. No caller-controlled netlink type or
/// payload is accepted by this builder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InventoryDump {
    Tables,
    Chains,
    Rules,
    Sets,
    Objects,
    Flowtables,
}

/// Closed list of read-only Netfilter dump decoders supported by the crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DumpSubsystem {
    Conntrack,
    Nftables,
}

impl DumpSubsystem {
    const fn number(self) -> u8 {
        match self {
            Self::Conntrack => 1,
            Self::Nftables => NFNL_SUBSYS_NFTABLES,
        }
    }
}

impl InventoryDump {
    /// Linux NFT_MSG_GET* operation number. This value is composed only from
    /// the closed enum above, so this API cannot emit NEW/DEL operations.
    pub const fn operation(self) -> u8 {
        match self {
            Self::Tables => 1,
            Self::Chains => 4,
            Self::Rules => 7,
            Self::Sets => 10,
            Self::Objects => 19,
            Self::Flowtables => 23,
        }
    }
}

/// Emit a single allowlisted read-only nftables dump request.
pub fn build_inventory_request(dump: InventoryDump, sequence: u32) -> Vec<u8> {
    let inner = match dump {
        InventoryDump::Tables => NfTablesMessage::GetTable(TableMessage { attributes: vec![] }),
        InventoryDump::Chains => NfTablesMessage::GetChain(ChainMessage { attributes: vec![] }),
        InventoryDump::Rules => NfTablesMessage::GetRule(RuleMessage { attributes: vec![] }),
        InventoryDump::Sets => NfTablesMessage::GetSet(SetMessage { attributes: vec![] }),
        InventoryDump::Objects => NfTablesMessage::GetObject(vec![]),
        InventoryDump::Flowtables => NfTablesMessage::GetFlowTable(vec![]),
    };
    serialize_inventory_request(inner, sequence)
}

/// Build the fixed GETSETELEM operation scoped to one kernel-discovered set.
/// Names are accepted only from already decoded kernel responses.
pub fn build_set_elements_request(
    sequence: u32,
    table: &str,
    set: &str,
) -> Result<Vec<u8>, &'static str> {
    if !safe_nft_name(table) || !safe_nft_name(set) {
        return Err("invalid_kernel_set_name");
    }
    Ok(serialize_inventory_request(
        NfTablesMessage::GetSetElement(SetElementMessage {
            attributes: vec![
                SetElementList::Table(table.to_owned()),
                SetElementList::Set(set.to_owned()),
            ],
        }),
        sequence,
    ))
}

/// Build only the fixed conntrack inventory GET dump. No tuple selector or
/// caller-controlled Netlink type is accepted.
pub fn build_conntrack_request(family: NetfilterProtoFamily, sequence: u32) -> Vec<u8> {
    let payload = NetfilterMessage::new(
        NetfilterHeader::new(family, 0, 0),
        netlink_packet_netfilter::conntrack::ConntrackMessage::Get(vec![]),
    );
    let mut message = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::from(payload));
    message.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    message.header.sequence_number = sequence;
    message.finalize();
    let mut bytes = vec![0; message.buffer_len()];
    message.serialize(&mut bytes);
    bytes
}

fn safe_nft_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
}

fn serialize_inventory_request(inner: NfTablesMessage, sequence: u32) -> Vec<u8> {
    let payload = NetfilterMessage::new(
        NetfilterHeader::new(NetfilterProtoFamily::Unspec, 0, 0),
        inner,
    );
    let mut message = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::from(payload));
    message.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    message.header.sequence_number = sequence;
    message.finalize();
    let mut bytes = vec![0; message.buffer_len()];
    message.serialize(&mut bytes);
    bytes
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireHeader {
    pub message_type: u16,
    pub flags: u16,
    pub sequence: u32,
    pub port_id: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleProjection {
    pub operation: String,
    pub family: String,
    pub table: Option<String>,
    pub chain: Option<String>,
    pub handle: Option<u64>,
    pub expressions: Vec<String>,
    pub expression_details: Vec<ExpressionProjection>,
    pub opaque: bool,
    pub editable: bool,
    pub read_only_reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpressionProjection {
    pub name: String,
    pub attributes: Vec<ExpressionAttributeProjection>,
    pub decoded: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpressionAttributeProjection {
    pub kind: u16,
    pub field: String,
    pub value: Option<String>,
    pub recognized: bool,
}

#[derive(Clone, Debug)]
pub struct DecodedMessage {
    pub order: usize,
    /// Exact bytes from nlmsghdr through nlmsg_len (padding remains in raw_datagram).
    pub original_frame: Vec<u8>,
    pub wire: WireHeader,
    /// Typed projection produced by netlink-packet-netfilter 0.4.0.
    pub typed: NetfilterMessage,
    pub projection: RuleProjection,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    /// The complete input datagram, including alignment bytes.
    pub raw_datagram: Vec<u8>,
    /// Preserves input order; no sorting or normalization is performed.
    pub messages: Vec<DecodedMessage>,
    pub interrupted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodeError {
    EmptyInput,
    TruncatedHeader {
        offset: usize,
        remaining: usize,
    },
    InvalidMessageLength {
        offset: usize,
        length: usize,
    },
    TruncatedMessage {
        offset: usize,
        declared: usize,
        remaining: usize,
    },
    TruncatedPadding {
        offset: usize,
        aligned: usize,
        remaining: usize,
    },
    WrongSubsystem {
        offset: usize,
        subsystem: u8,
    },
    InvalidNetfilterMessage {
        offset: usize,
        detail: String,
    },
    NoMessages,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "пустой вход: снимок не является пустой конфигурацией"),
            Self::TruncatedHeader { offset, remaining } => write!(
                f,
                "усечён заголовок Netlink по смещению {offset}: осталось {remaining} байт"
            ),
            Self::InvalidMessageLength { offset, length } => write!(
                f,
                "недопустимая длина Netlink-сообщения {length} по смещению {offset}"
            ),
            Self::TruncatedMessage {
                offset,
                declared,
                remaining,
            } => write!(
                f,
                "усечено Netlink-сообщение по смещению {offset}: объявлено {declared} байт, доступно {remaining}"
            ),
            Self::TruncatedPadding {
                offset,
                aligned,
                remaining,
            } => write!(
                f,
                "усечено выравнивание Netlink по смещению {offset}: требуется {aligned}, доступно {remaining}"
            ),
            Self::WrongSubsystem { offset, subsystem } => write!(
                f,
                "неожиданное семейство Netfilter {subsystem} по смещению {offset}; ожидается nftables"
            ),
            Self::InvalidNetfilterMessage { offset, detail } => write!(
                f,
                "не удалось разобрать Netfilter-сообщение по смещению {offset}: {detail}"
            ),
            Self::NoMessages => write!(f, "в датаграмме нет сообщений; снимок недействителен"),
        }
    }
}

impl std::error::Error for DecodeError {}

#[derive(Clone, Debug)]
pub struct DumpDatagram {
    /// Exact received bytes, including message alignment and padding.
    pub original_datagram: Vec<u8>,
    /// Exact byte ranges for each framed message in original order.
    pub frame_ranges: Vec<(usize, usize)>,
    /// Typed projection of nftables data messages. Control messages remain in
    /// `original_datagram` and `frame_ranges` rather than being normalized.
    pub messages: Vec<DecodedMessage>,
    /// True only when this datagram contains a valid final NLMSG_DONE.
    pub done: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DumpDecodeError {
    EmptyDatagram,
    TruncatedHeader { offset: usize },
    InvalidLength { offset: usize, length: usize },
    TruncatedMessage { offset: usize, length: usize },
    TruncatedPadding { offset: usize },
    SequenceMismatch { offset: usize },
    Interrupted,
    KernelError(i32),
    Overrun,
    InvalidControlMessage { offset: usize },
    DataMessageNotMultipart { offset: usize },
    Data(DecodeError),
    MessageAfterDone { offset: usize },
}

impl std::fmt::Display for DumpDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyDatagram => write!(f, "empty Netfilter datagram"),
            Self::TruncatedHeader { offset } => write!(f, "truncated Netlink header at {offset}"),
            Self::InvalidLength { offset, length } => {
                write!(f, "invalid Netlink message length {length} at {offset}")
            }
            Self::TruncatedMessage { offset, length } => {
                write!(
                    f,
                    "truncated Netlink message of length {length} at {offset}"
                )
            }
            Self::TruncatedPadding { offset } => write!(f, "truncated Netlink padding at {offset}"),
            Self::SequenceMismatch { offset } => write!(f, "Netlink sequence mismatch at {offset}"),
            Self::Interrupted => write!(f, "Netlink dump was interrupted"),
            Self::KernelError(code) => write!(f, "kernel rejected Netlink request ({code})"),
            Self::Overrun => write!(f, "Netlink receive queue overrun"),
            Self::InvalidControlMessage { offset } => {
                write!(f, "invalid Netlink control message at {offset}")
            }
            Self::DataMessageNotMultipart { offset } => {
                write!(f, "non-multipart data message at {offset}")
            }
            Self::Data(error) => write!(f, "invalid nftables data message: {error}"),
            Self::MessageAfterDone { offset } => write!(f, "message after NLMSG_DONE at {offset}"),
        }
    }
}

impl std::error::Error for DumpDecodeError {}

/// Frames one received Netfilter dump datagram before typed decoding.
/// Sequence, multipart, terminal status and framing errors are surfaced;
/// callers must continue receiving until `done` is true.
pub fn decode_dump_datagram(
    bytes: &[u8],
    expected_sequence: u32,
) -> Result<DumpDatagram, DumpDecodeError> {
    decode_dump_datagram_for(bytes, expected_sequence, DumpSubsystem::Nftables)
}

/// Frames one datagram for the closed list of supported Netfilter dump
/// families, preserving exact input bytes and rejecting wrong subsystems.
pub fn decode_dump_datagram_for(
    bytes: &[u8],
    expected_sequence: u32,
    subsystem: DumpSubsystem,
) -> Result<DumpDatagram, DumpDecodeError> {
    if bytes.is_empty() {
        return Err(DumpDecodeError::EmptyDatagram);
    }
    let mut offset = 0usize;
    let mut ranges = Vec::new();
    let mut messages = Vec::new();
    let mut done = false;
    while offset < bytes.len() {
        if done {
            return Err(DumpDecodeError::MessageAfterDone { offset });
        }
        let remaining = bytes.len() - offset;
        if remaining < NLMSG_HEADER_LEN {
            return Err(DumpDecodeError::TruncatedHeader { offset });
        }
        let length = u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        let message_type = u16::from_ne_bytes(bytes[offset + 4..offset + 6].try_into().unwrap());
        let flags = u16::from_ne_bytes(bytes[offset + 6..offset + 8].try_into().unwrap());
        let sequence = u32::from_ne_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
        if length < NLMSG_HEADER_LEN {
            return Err(DumpDecodeError::InvalidLength { offset, length });
        }
        if length > remaining {
            return Err(DumpDecodeError::TruncatedMessage { offset, length });
        }
        if sequence != expected_sequence {
            return Err(DumpDecodeError::SequenceMismatch { offset });
        }
        if flags & NLM_F_DUMP_INTR != 0 {
            return Err(DumpDecodeError::Interrupted);
        }
        let aligned = length
            .checked_add(3)
            .ok_or(DumpDecodeError::InvalidLength { offset, length })?
            & !3;
        let frame_length = if aligned <= remaining {
            aligned
        } else if length == remaining {
            length
        } else {
            return Err(DumpDecodeError::TruncatedPadding { offset });
        };
        ranges.push((offset, frame_length));
        let payload = &bytes[offset + NLMSG_HEADER_LEN..offset + length];
        match message_type {
            NLMSG_ERROR => {
                if payload.len() < 4 {
                    return Err(DumpDecodeError::InvalidControlMessage { offset });
                }
                let code = i32::from_ne_bytes(payload[..4].try_into().unwrap());
                if code != 0 {
                    return Err(DumpDecodeError::KernelError(code));
                }
            }
            NLMSG_DONE => {
                if payload.len() < 4 {
                    return Err(DumpDecodeError::InvalidControlMessage { offset });
                }
                let status = i32::from_ne_bytes(payload[..4].try_into().unwrap());
                if status != 0 {
                    return Err(DumpDecodeError::KernelError(status));
                }
                done = true;
            }
            NLMSG_OVERRUN => return Err(DumpDecodeError::Overrun),
            _ => {
                if flags & NLM_F_MULTIPART == 0 {
                    return Err(DumpDecodeError::DataMessageNotMultipart { offset });
                }
                let decoded =
                    decode_datagram_for(&bytes[offset..offset + length], subsystem.number())
                        .map_err(DumpDecodeError::Data)?;
                messages.extend(decoded.messages);
            }
        }
        offset += frame_length;
    }
    Ok(DumpDatagram {
        original_datagram: bytes.to_vec(),
        frame_ranges: ranges,
        messages,
        done,
    })
}

/// Decodes one or more concatenated nftables Netlink messages from test bytes.
/// The function is deliberately strict and does not connect to NETLINK_NETFILTER.
pub fn decode_datagram(bytes: &[u8]) -> Result<Snapshot, DecodeError> {
    decode_datagram_for(bytes, NFNL_SUBSYS_NFTABLES)
}

fn decode_datagram_for(bytes: &[u8], expected_subsystem: u8) -> Result<Snapshot, DecodeError> {
    if bytes.is_empty() {
        return Err(DecodeError::EmptyInput);
    }
    let mut offset = 0usize;
    let mut messages = Vec::new();
    let mut interrupted = false;

    while offset < bytes.len() {
        let remaining = bytes.len() - offset;
        if remaining < NLMSG_HEADER_LEN {
            return Err(DecodeError::TruncatedHeader { offset, remaining });
        }
        let length = u32::from_ne_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .expect("fixed header slice"),
        ) as usize;
        if length < NLMSG_HEADER_LEN + NFGEN_HEADER_LEN {
            return Err(DecodeError::InvalidMessageLength { offset, length });
        }
        if length > remaining {
            return Err(DecodeError::TruncatedMessage {
                offset,
                declared: length,
                remaining,
            });
        }
        let message_type = u16::from_ne_bytes(
            bytes[offset + 4..offset + 6]
                .try_into()
                .expect("fixed header slice"),
        );
        let flags = u16::from_ne_bytes(
            bytes[offset + 6..offset + 8]
                .try_into()
                .expect("fixed header slice"),
        );
        let sequence = u32::from_ne_bytes(
            bytes[offset + 8..offset + 12]
                .try_into()
                .expect("fixed header slice"),
        );
        let port_id = u32::from_ne_bytes(
            bytes[offset + 12..offset + 16]
                .try_into()
                .expect("fixed header slice"),
        );
        let subsystem = (message_type >> 8) as u8;
        if subsystem != expected_subsystem {
            return Err(DecodeError::WrongSubsystem { offset, subsystem });
        }

        let end = offset + length;
        let typed = NetfilterMessage::parse_with_param(
            &bytes[offset + NLMSG_HEADER_LEN..end],
            message_type,
        )
        .map_err(|error| DecodeError::InvalidNetfilterMessage {
            offset,
            detail: error.to_string(),
        })?;
        let projection = project(&typed);
        let order = messages.len();
        messages.push(DecodedMessage {
            order,
            original_frame: bytes[offset..end].to_vec(),
            wire: WireHeader {
                message_type,
                flags,
                sequence,
                port_id,
            },
            typed,
            projection,
        });
        interrupted |= flags & NLM_F_DUMP_INTR != 0;

        let aligned_length = length
            .checked_add(3)
            .ok_or(DecodeError::InvalidMessageLength { offset, length })?
            & !3;
        if aligned_length > remaining {
            if length == remaining {
                offset = bytes.len();
            } else {
                return Err(DecodeError::TruncatedPadding {
                    offset,
                    aligned: aligned_length,
                    remaining,
                });
            }
        } else {
            offset += aligned_length;
        }
    }

    if messages.is_empty() {
        return Err(DecodeError::NoMessages);
    }
    Ok(Snapshot {
        raw_datagram: bytes.to_vec(),
        messages,
        interrupted,
    })
}

fn project(message: &NetfilterMessage) -> RuleProjection {
    let family = format!("{:?}", message.header.family);
    let (operation, rule) = match &message.inner {
        NetfilterMessageInner::NfTables(NfTablesMessage::NewRule(rule)) => {
            ("new_rule".to_owned(), Some(rule))
        }
        NetfilterMessageInner::NfTables(NfTablesMessage::GetRule(rule)) => {
            ("get_rule".to_owned(), Some(rule))
        }
        NetfilterMessageInner::NfTables(NfTablesMessage::DeleteRule(rule)) => {
            ("delete_rule".to_owned(), Some(rule))
        }
        NetfilterMessageInner::NfTables(other) => (format!("{:?}", other.message_type()), None),
        other => (format!("{:?}", other), None),
    };

    let mut table = None;
    let mut chain = None;
    let mut handle = None;
    let mut expressions = Vec::new();
    let mut expression_details = Vec::new();
    let mut opaque = rule.is_none();
    if let Some(rule) = rule {
        project_rule(
            rule,
            &mut table,
            &mut chain,
            &mut handle,
            &mut expressions,
            &mut expression_details,
            &mut opaque,
        );
    }
    let reason = if opaque {
        "Объект содержит неизвестную/неподдерживаемую структуру; семантика сохранена в raw-байтах и редактирование запрещено.".to_owned()
    } else {
        "Apply не реализован в TASK-001; типизированный объект всё равно доступен только для чтения.".to_owned()
    };
    RuleProjection {
        operation,
        family,
        table,
        chain,
        handle,
        expressions,
        expression_details,
        opaque,
        editable: false,
        read_only_reason: reason,
    }
}

fn project_rule(
    rule: &RuleMessage,
    table: &mut Option<String>,
    chain: &mut Option<String>,
    handle: &mut Option<u64>,
    expressions: &mut Vec<String>,
    expression_details: &mut Vec<ExpressionProjection>,
    opaque: &mut bool,
) {
    for attribute in &rule.attributes {
        match attribute {
            RuleAttribute::Table(value) => *table = Some(value.clone()),
            RuleAttribute::Chain(value) => *chain = Some(value.clone()),
            RuleAttribute::Handle(value) => *handle = Some(*value),
            RuleAttribute::Expressions(items) => {
                for item in items {
                    match item {
                        ListAttribute::Element(attributes) => {
                            let mut name = None;
                            let mut data = Vec::new();
                            let mut names = 0usize;
                            let mut element_opaque = false;
                            for attribute in attributes {
                                match attribute {
                                    ExpressionAttribute::Name(value) => {
                                        names += 1;
                                        name = Some(value.clone());
                                    }
                                    ExpressionAttribute::Data(expression) => data.push(expression),
                                    ExpressionAttribute::Other(value) => {
                                        element_opaque = true;
                                        expression_details.push(ExpressionProjection {
                                            name: name
                                                .clone()
                                                .unwrap_or_else(|| "<unknown>".into()),
                                            attributes: vec![ExpressionAttributeProjection {
                                                kind: value.kind(),
                                                field: "unknown_expression_attribute".into(),
                                                value: None,
                                                recognized: false,
                                            }],
                                            decoded: false,
                                        });
                                    }
                                    ExpressionAttribute::Unspec => element_opaque = true,
                                    _ => element_opaque = true,
                                }
                            }
                            let name = name.unwrap_or_else(|| "<без имени>".into());
                            if names != 1 || data.is_empty() {
                                element_opaque = true;
                            }
                            for expression in data {
                                let projected = project_expression(name.clone(), expression);
                                if !projected.decoded {
                                    element_opaque = true;
                                }
                                expression_details.push(projected);
                                expressions.push(name.clone());
                            }
                            if element_opaque {
                                *opaque = true;
                            }
                        }
                        _ => *opaque = true,
                    }
                }
            }
            RuleAttribute::Other(_)
            | RuleAttribute::Compat(_)
            | RuleAttribute::Unspecified
            | RuleAttribute::Position(_)
            | RuleAttribute::UserData(_)
            | RuleAttribute::Id(_)
            | RuleAttribute::PositionId(_)
            | RuleAttribute::ChainId(_) => *opaque = true,
            _ => *opaque = true,
        }
    }
}

fn project_expression(name: String, expression: &Expressions) -> ExpressionProjection {
    let mut attributes = Vec::new();
    let bounded_name: String = name.chars().take(MAX_EXPRESSION_NAME_CHARS).collect();
    let mut projection_complete = bounded_name.len() == name.len();
    match expression {
        Expressions::Bitwise(values) => {
            for value in values {
                let (field, text, recognized) = match value {
                    Bitwise::Unspecified => ("unspecified", None, true),
                    Bitwise::SourceRegister(v) => {
                        ("source_register", Some(format_register(*v)), true)
                    }
                    Bitwise::DestinationRegister(v) => {
                        ("destination_register", Some(format_register(*v)), true)
                    }
                    Bitwise::Length(v) => ("length", Some(v.to_string()), true),
                    Bitwise::Mask(v) => data_projection("mask", v),
                    Bitwise::Xor(v) => data_projection("xor", v),
                    Bitwise::Op(v) => ("operation", Some(v.to_string()), true),
                    Bitwise::Data(v) => data_projection("data", v),
                    Bitwise::SourceRegister2(v) => {
                        ("source_register_2", Some(format_register(*v)), true)
                    }
                    Bitwise::Other(_) => ("unknown", None, false),
                    _ => ("unknown", None, false),
                };
                projection_complete &=
                    push_expr_attribute(&mut attributes, value.kind(), field, text, recognized);
            }
        }
        Expressions::Cmp(values) => {
            for value in values {
                let (field, text, recognized) = match value {
                    Cmp::Unspecified => ("unspecified", None, true),
                    Cmp::SourceRegister(v) => ("source_register", Some(format_register(*v)), true),
                    Cmp::Op(v) => (
                        "operator",
                        Some(format!("{v:?}")),
                        !matches!(v, Operator::Other(_)),
                    ),
                    Cmp::Data(v) => data_projection("data", v),
                    Cmp::Other(_) => ("unknown", None, false),
                    _ => ("unknown", None, false),
                };
                projection_complete &=
                    push_expr_attribute(&mut attributes, value.kind(), field, text, recognized);
            }
        }
        Expressions::Immediate(values) => {
            for value in values {
                if let Immediate::Data(DataAttribute::Verdict(items)) = value {
                    projection_complete &= project_verdict_attributes(items, &mut attributes);
                    continue;
                }
                let (field, text, recognized) = match value {
                    Immediate::Unspecified => ("unspecified", None, true),
                    Immediate::DestinationRegister(v) => {
                        ("destination_register", Some(format_register(*v)), true)
                    }
                    Immediate::Data(v) => data_projection("data", v),
                    Immediate::Other(_) => ("unknown", None, false),
                    _ => ("unknown", None, false),
                };
                projection_complete &=
                    push_expr_attribute(&mut attributes, value.kind(), field, text, recognized);
            }
        }
        Expressions::Lookup(values) => {
            for value in values {
                let (field, text, recognized) = match value {
                    Lookup::Unspecified => ("unspecified", None, true),
                    Lookup::Set(v) => {
                        let (value, complete) = bounded_text(v, 128);
                        ("set", Some(value), complete)
                    }
                    Lookup::SourceRegister(v) => {
                        ("source_register", Some(format_register(*v)), true)
                    }
                    Lookup::DestinationRegister(v) => {
                        ("destination_register", Some(format_register(*v)), true)
                    }
                    Lookup::SetId(v) => ("set_id", Some(v.to_string()), true),
                    Lookup::Flags(v) => ("flags", Some(format!("0x{v:x}")), true),
                    Lookup::Other(_) => ("unknown", None, false),
                    _ => ("unknown", None, false),
                };
                projection_complete &=
                    push_expr_attribute(&mut attributes, value.kind(), field, text, recognized);
            }
        }
        Expressions::Meta(values) => {
            for value in values {
                let (field, text, recognized) = match value {
                    Meta::Unspecified => ("unspecified", None, true),
                    Meta::DestinationRegister(v) => {
                        ("destination_register", Some(format_register(*v)), true)
                    }
                    Meta::Key(v) => (
                        "key",
                        Some(format!("{v:?}")),
                        !matches!(v, MetaKey::Other(_)),
                    ),
                    Meta::SourceRegister(v) => ("source_register", Some(format_register(*v)), true),
                    Meta::Other(_) => ("unknown", None, false),
                    _ => ("unknown", None, false),
                };
                projection_complete &=
                    push_expr_attribute(&mut attributes, value.kind(), field, text, recognized);
            }
        }
        Expressions::Payload(values) => {
            projection_complete &= project_payload_expression(values, &mut attributes);
        }
        Expressions::Unknown(values) => {
            projection_complete = false;
            for value in values {
                projection_complete &=
                    push_expr_attribute(&mut attributes, value.kind(), "unknown", None, false);
            }
        }
        Expressions::Other {
            expression_type,
            attributes: values,
        } => match (name.as_str(), expression_type.as_str()) {
            ("byteorder", "byteorder") => {
                projection_complete &= project_byteorder_expression(values, &mut attributes);
            }
            ("rt", "rt") => {
                projection_complete &= project_rt_expression(values, &mut attributes);
            }
            ("numgen", "numgen") => {
                projection_complete &= project_numgen_expression(values, &mut attributes);
            }
            ("hash", "hash") => {
                projection_complete &= project_hash_expression(values, &mut attributes);
            }
            ("synproxy", "synproxy") => {
                projection_complete &= project_synproxy_expression(values, &mut attributes);
            }
            ("tproxy", "tproxy") => {
                projection_complete &= project_tproxy_expression(values, &mut attributes);
            }
            ("socket", "socket") => {
                projection_complete &= project_socket_expression(values, &mut attributes);
            }
            ("dup", "dup") => {
                projection_complete &= project_dup_expression(values, &mut attributes);
            }
            ("fwd", "fwd") => {
                projection_complete &= project_fwd_expression(values, &mut attributes);
            }
            ("exthdr", "exthdr") => {
                projection_complete &= project_exthdr_expression(values, &mut attributes);
            }
            ("counter", "counter") => {
                projection_complete &= project_counter_expression(values, &mut attributes);
            }
            ("nat", "nat") => {
                projection_complete &= project_nat_expression(values, &mut attributes);
            }
            ("reject", "reject") => {
                projection_complete &= project_reject_expression(values, &mut attributes);
            }
            ("log", "log") => {
                projection_complete &= project_log_expression(values, &mut attributes);
            }
            ("queue", "queue") => {
                projection_complete &= project_queue_expression(values, &mut attributes);
            }
            ("ct", "ct") => {
                projection_complete &= project_conntrack_expression(values, &mut attributes);
            }
            ("objref", "objref") => {
                projection_complete &= project_object_reference_expression(values, &mut attributes);
            }
            ("fib", "fib") => {
                projection_complete &= project_fib_expression(values, &mut attributes);
            }
            ("limit", "limit") => {
                projection_complete &= project_limit_expression(values, &mut attributes);
            }
            ("quota", "quota") => {
                projection_complete &= project_quota_expression(values, &mut attributes);
            }
            ("notrack", "notrack") => {
                projection_complete &= project_notrack_expression(values, &mut attributes);
            }
            ("masq", "masq") => {
                projection_complete &=
                    project_nat_port_expression(values, &mut attributes, 1, 2, 3);
            }
            ("redir", "redir") => {
                projection_complete &=
                    project_nat_port_expression(values, &mut attributes, 3, 1, 2);
            }
            _ => {
                projection_complete = false;
                for value in values {
                    projection_complete &=
                        push_expr_attribute(&mut attributes, value.kind(), "unknown", None, false);
                }
            }
        },
        // Expressions is non-exhaustive. If a newer packet crate adds a typed
        // variant, do not accidentally publish an empty successful projection.
        _ => projection_complete = false,
    }
    ExpressionProjection {
        name: bounded_name,
        decoded: projection_complete && attributes.iter().all(|attribute| attribute.recognized),
        attributes,
    }
}

fn project_notrack_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    let mut complete = values.is_empty();
    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        complete &= push_expr_attribute(output, value.kind(), "unknown", None, false);
    }
    complete && values.len() <= MAX_EXPRESSION_ATTRIBUTES
}

fn project_verdict_attributes(
    values: &[VerdictAttribute],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen_code = false;
    let mut seen_chain = false;
    let mut seen_chain_id = false;
    let mut code = None;
    let mut has_chain_reference = false;
    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let (kind, field, text, valid) = match value {
            VerdictAttribute::Unspecified => (0, "unspecified", None, false),
            VerdictAttribute::Code(value) => {
                let duplicate = seen_code;
                seen_code = true;
                code = Some(*value);
                let (text, known) = verdict_name(*value);
                (1, "verdict", Some(text), known && !duplicate)
            }
            VerdictAttribute::Chain(value) => {
                let duplicate = seen_chain;
                seen_chain = true;
                has_chain_reference = true;
                let (value, bounded) = bounded_text(value, 255);
                let valid = !duplicate && bounded && !value.is_empty();
                (2, "chain", Some(value), valid)
            }
            VerdictAttribute::ChainId(value) => {
                let duplicate = seen_chain_id;
                seen_chain_id = true;
                has_chain_reference = true;
                (3, "chain_id", Some(value.to_string()), !duplicate)
            }
            VerdictAttribute::Other(value) => (value.kind(), "unknown", None, false),
            _ => (value.kind(), "unknown", None, false),
        };
        complete &= push_expr_attribute(output, kind, field, text, valid);
        complete &= valid;
    }
    complete &= seen_code;
    if matches!(code, Some(Verdict::Jump | Verdict::Goto)) && !has_chain_reference {
        complete = false;
    }
    complete
}

fn project_payload_expression(
    values: &[Payload],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 9];
    let mut base = None;
    let mut offset = None;
    let mut len = None;
    let mut dreg = None;
    let mut sreg = None;
    let mut checksum_type = None;
    let mut checksum_offset = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let kind = value.kind();
        let duplicate = seen
            .get_mut(kind as usize)
            .map(|present| {
                let duplicate = *present;
                *present = true;
                duplicate
            })
            .unwrap_or(true);
        let (field, text, valid) = match value {
            Payload::Unspecified => ("unspecified", None, false),
            Payload::DestinationRegister(register) => {
                dreg = Some(*register);
                (
                    "destination_register",
                    Some(format_register(*register)),
                    payload_register_id_supported(*register),
                )
            }
            Payload::SourceRegister(register) => {
                sreg = Some(*register);
                (
                    "source_register",
                    Some(format_register(*register)),
                    payload_register_id_supported(*register),
                )
            }
            Payload::Base(value) => {
                base = Some(*value);
                let (name, known) = payload_base_name(*value);
                ("base", Some(name), known)
            }
            Payload::Offset(value) => {
                offset = Some(*value);
                ("offset", Some(value.to_string()), *value <= u8::MAX as u32)
            }
            Payload::Len(value) => {
                len = Some(*value);
                (
                    "length",
                    Some(value.to_string()),
                    (1..=u8::MAX as u32).contains(value),
                )
            }
            Payload::CsumType(value) => {
                checksum_type = Some(*value);
                (
                    "checksum_type",
                    Some(format!("{value:?}")),
                    !matches!(
                        value,
                        netlink_packet_netfilter::nftables::ChecksumType::Other(_)
                    ),
                )
            }
            Payload::CsumOffset(value) => {
                checksum_offset = Some(*value);
                (
                    "checksum_offset",
                    Some(value.to_string()),
                    *value <= u8::MAX as u32,
                )
            }
            Payload::CsumFlags(flags) => (
                "checksum_flags",
                Some(format!("0x{:x}", flags.bits())),
                flags.bits() & !1 == 0,
            ),
            Payload::Other(_) => ("unknown", None, false),
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate;
        complete &= push_expr_attribute(output, kind, field, text, valid);
        complete &= valid;
    }

    let mode_valid = dreg.is_some() ^ sreg.is_some();
    complete &= mode_valid;
    if let Some(length) = len {
        if let Some(register) = dreg {
            let fits = payload_register_fits(register, length);
            complete &= fits;
            if !fits {
                if let Some(attribute) = output.iter_mut().find(|attribute| {
                    attribute.kind == 1 && attribute.field == "destination_register"
                }) {
                    attribute.recognized = false;
                }
            }
        }
        if let Some(register) = sreg {
            let fits = payload_register_fits(register, length);
            complete &= fits;
            if !fits {
                if let Some(attribute) = output
                    .iter_mut()
                    .find(|attribute| attribute.kind == 5 && attribute.field == "source_register")
                {
                    attribute.recognized = false;
                }
            }
        }
    } else {
        complete = false;
    }
    let checksum_fields_present = checksum_type.is_some()
        || checksum_offset.is_some()
        || values
            .iter()
            .any(|value| matches!(value, Payload::CsumFlags(_)));
    if dreg.is_some() && checksum_fields_present {
        complete = false;
        for attribute in output.iter_mut().filter(|attribute| {
            matches!(attribute.kind, 6..=8)
                && matches!(
                    attribute.field.as_str(),
                    "checksum_type" | "checksum_offset" | "checksum_flags"
                )
        }) {
            attribute.recognized = false;
        }
    }
    complete &= base.is_some() && offset.is_some();
    complete &= len.is_some_and(|value| (1..=u8::MAX as u32).contains(&value));
    complete &= offset.is_some_and(|value| value <= u8::MAX as u32);

    if matches!(
        checksum_type,
        Some(netlink_packet_netfilter::nftables::ChecksumType::Sctp)
    ) {
        complete &= base == Some(2) && checksum_offset == Some(8);
    }
    complete
}

fn payload_base_name(base: u32) -> (String, bool) {
    match base {
        0 => ("link_layer_header".into(), true),
        1 => ("network_header".into(), true),
        2 => ("transport_header".into(), true),
        3 => ("inner_header".into(), true),
        4 => ("tunnel_header".into(), true),
        value => (format!("unknown ({value})"), false),
    }
}

fn payload_register_fits(register: Register, len: u32) -> bool {
    let register: u32 = register.into();
    if !(1..=u8::MAX as u32).contains(&len) {
        return false;
    }
    match register {
        1..=4 => len <= 16,
        8..=23 => len <= 64 - (register - 8) * 4,
        _ => false,
    }
}

fn payload_register_id_supported(register: Register) -> bool {
    let register: u32 = register.into();
    (1..=4).contains(&register) || (8..=23).contains(&register)
}

fn verdict_name(verdict: Verdict) -> (String, bool) {
    match verdict {
        Verdict::Continue => ("continue".into(), true),
        Verdict::Break => ("break".into(), true),
        Verdict::Jump => ("jump".into(), true),
        Verdict::Goto => ("goto".into(), true),
        Verdict::Return => ("return".into(), true),
        Verdict::Other(code) => match code {
            0 => ("drop".into(), true),
            1 => ("accept".into(), true),
            2 => ("stolen".into(), true),
            3 => ("queue".into(), true),
            4 => ("repeat".into(), true),
            5 => ("stop".into(), true),
            other => (format!("unknown ({other})"), false),
        },
        other => {
            let code: u32 = other.into();
            (format!("unknown ({code})"), false)
        }
    }
}

fn project_counter_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // NFTA_COUNTER_BYTES and NFTA_COUNTER_PACKETS are native-endian NLA_U64.
    // The kernel can omit either value; absence stays visible as absence and
    // makes the expression projection incomplete.
    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen_bytes = false;
    let mut seen_packets = false;
    let mut seen_padding = false;
    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let (field, number, duplicate) = match kind {
            1 => {
                let duplicate = seen_bytes;
                seen_bytes = true;
                ("bytes", read_nla_u64(value), duplicate)
            }
            2 => {
                let duplicate = seen_packets;
                seen_packets = true;
                ("packets", read_nla_u64(value), duplicate)
            }
            3 => {
                let duplicate = seen_padding;
                seen_padding = true;
                let valid = raw_kind == 3 && value.value_len() == 0 && !duplicate;
                complete &= push_expr_attribute(output, raw_kind, "padding", None, valid);
                complete &= valid;
                continue;
            }
            _ => {
                complete &= push_expr_attribute(output, raw_kind, "unknown", None, false);
                continue;
            }
        };
        let valid = raw_kind == kind && number.is_some() && !duplicate;
        let text = number.map(|value| value.to_string());
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }
    complete &= seen_bytes && seen_packets;
    complete
}

fn project_nat_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // NAT fields identify the register data flow. They do not disclose the
    // packet address by themselves, so this deliberately does not infer a
    // translated address or claim full rule semantics.
    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 8];
    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (1..=7).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };
        let (field, text, valid) = match kind {
            1 => {
                let value = read_nla_u32(value);
                let text = value.map(|value| match value {
                    0 => "snat (0)".to_owned(),
                    1 => "dnat (1)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                let valid = value.is_some_and(|value| value <= 1);
                ("type", text, valid)
            }
            2 => {
                let value = read_nla_u32(value);
                let text = value.map(|value| match value {
                    2 => "ipv4 (2)".to_owned(),
                    10 => "ipv6 (10)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                let valid = value.is_some_and(|value| matches!(value, 2 | 10));
                ("family", text, valid)
            }
            3 => nat_register_attribute("address_register_min", value),
            4 => nat_register_attribute("address_register_max", value),
            5 => nat_register_attribute("protocol_register_min", value),
            6 => nat_register_attribute("protocol_register_max", value),
            7 => {
                let flags = read_nla_u32(value);
                let text = flags.map(|flags| format!("0x{flags:08x}"));
                ("flags", text, flags.is_some_and(|flags| flags & !0x7f == 0))
            }
            _ => ("unknown", None, false),
        };
        let valid = raw_kind == kind && !duplicate && valid;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }
    complete &= seen[1] && seen[2];
    complete
}

fn project_reject_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_reject uses a BE32 type and U8 ICMP code. ICMP and
    // ICMPX require a code; TCP RST does not dump one. Keep the code numeric:
    // its interpretation depends on the reject type and packet family.
    const REJECT_TYPE: u16 = 1;
    const REJECT_ICMP_CODE: u16 = 2;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen_type = false;
    let mut seen_code = false;
    let mut reject_type = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = match kind {
            REJECT_TYPE => {
                let duplicate = seen_type;
                seen_type = true;
                duplicate
            }
            REJECT_ICMP_CODE => {
                let duplicate = seen_code;
                seen_code = true;
                duplicate
            }
            _ => false,
        };

        let (field, text, valid) = match kind {
            REJECT_TYPE => {
                let value = read_nla_be_u32(value);
                let label = value.map(|value| match value {
                    0 => "icmp_unreachable",
                    1 => "tcp_reset",
                    2 => "icmpx_unreachable",
                    _ => "unknown",
                });
                let valid = value.is_some_and(|value| value <= 2);
                reject_type = value.filter(|value| *value <= 2);
                (
                    "reject_type",
                    label.map(|label| match value {
                        Some(code) => format!("{label} ({code})"),
                        None => label.to_owned(),
                    }),
                    raw_kind == (REJECT_TYPE | NLA_F_NET_BYTEORDER) && valid,
                )
            }
            REJECT_ICMP_CODE => {
                let number = read_nla_u8(value);
                (
                    "icmp_code",
                    number.map(|number| number.to_string()),
                    raw_kind == REJECT_ICMP_CODE && number.is_some(),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen_type && reject_type.is_some();
    match reject_type {
        Some(0 | 2) => complete &= seen_code,
        Some(1) => {
            if seen_code {
                complete = false;
                if let Some(attribute) = output
                    .iter_mut()
                    .rev()
                    .find(|attribute| attribute.kind & NLA_TYPE_MASK == REJECT_ICMP_CODE)
                {
                    attribute.recognized = false;
                }
            }
        }
        _ => complete = false,
    }
    complete
}

fn project_log_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_log_dump emits ULOG group/snaplen/qthreshold as BE16/BE32,
    // and LOG level/flags as BE32. Prefix is an NLA_STRING. A log expression
    // selects exactly one mode: group (NFLOG) or level (kernel LOG).
    const LOG_GROUP: u16 = 1;
    const LOG_PREFIX: u16 = 2;
    const LOG_SNAPLEN: u16 = 3;
    const LOG_QTHRESHOLD: u16 = 4;
    const LOG_LEVEL: u16 = 5;
    const LOG_FLAGS: u16 = 6;
    const NF_LOG_MASK: u32 = 0x2f;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 7];
    let mut has_group = false;
    let mut has_level = false;
    let mut has_snaplen = false;
    let mut has_qthreshold = false;
    let mut has_flags = false;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (LOG_GROUP..=LOG_FLAGS).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };

        let (field, text, valid) = match kind {
            LOG_GROUP => {
                has_group = true;
                let number = read_nla_be_u16(value);
                (
                    "group",
                    number.map(|number| number.to_string()),
                    raw_kind == (LOG_GROUP | NLA_F_NET_BYTEORDER) && number.is_some(),
                )
            }
            LOG_PREFIX => {
                let prefix = read_nla_string(value, 128);
                let valid = raw_kind == LOG_PREFIX && prefix.is_some();
                ("prefix", prefix, valid)
            }
            LOG_SNAPLEN => {
                has_snaplen = true;
                let number = read_nla_be_u32(value);
                (
                    "snaplen",
                    number.map(|number| number.to_string()),
                    raw_kind == (LOG_SNAPLEN | NLA_F_NET_BYTEORDER) && number.is_some(),
                )
            }
            LOG_QTHRESHOLD => {
                has_qthreshold = true;
                let number = read_nla_be_u16(value);
                (
                    "queue_threshold",
                    number.map(|number| number.to_string()),
                    raw_kind == (LOG_QTHRESHOLD | NLA_F_NET_BYTEORDER) && number.is_some(),
                )
            }
            LOG_LEVEL => {
                has_level = true;
                let number = read_nla_be_u32(value);
                let text = number.map(log_level_name);
                (
                    "level",
                    text,
                    raw_kind == (LOG_LEVEL | NLA_F_NET_BYTEORDER)
                        && number.is_some_and(|number| number <= 8),
                )
            }
            LOG_FLAGS => {
                has_flags = true;
                let flags = read_nla_be_u32(value);
                (
                    "flags",
                    flags.map(|flags| format!("0x{flags:08x}")),
                    raw_kind == (LOG_FLAGS | NLA_F_NET_BYTEORDER)
                        && flags.is_some_and(|flags| flags & !NF_LOG_MASK == 0),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    // The kernel dump serializes one of these modes. NFLOG accepts queue
    // fields but not LOG flags; LOG accepts level/flags but not queue fields.
    let mode_valid = has_group ^ has_level;
    let fields_valid = if has_group {
        !has_level && !has_flags
    } else if has_level {
        !has_group && !has_snaplen && !has_qthreshold
    } else {
        false
    };
    if !mode_valid || !fields_valid {
        complete = false;
        for attribute in output.iter_mut() {
            let kind = attribute.kind & NLA_TYPE_MASK;
            if (has_group && matches!(kind, LOG_LEVEL | LOG_FLAGS))
                || (has_level && matches!(kind, LOG_GROUP | LOG_SNAPLEN | LOG_QTHRESHOLD))
            {
                attribute.recognized = false;
            }
        }
    }
    complete
}

fn log_level_name(level: u32) -> String {
    let name = match level {
        0 => "emerg",
        1 => "alert",
        2 => "crit",
        3 => "err",
        4 => "warning",
        5 => "notice",
        6 => "info",
        7 => "debug",
        8 => "audit",
        _ => return format!("unknown ({level})"),
    };
    format!("{name} ({level})")
}

fn read_nla_string(value: &DefaultNla, maximum_bytes: usize) -> Option<String> {
    let length = value.value_len();
    if length == 0 || length > maximum_bytes {
        return None;
    }
    let mut bytes = vec![0; length];
    value.emit_value(&mut bytes);
    if bytes.last() != Some(&0) || bytes[..length - 1].contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(&bytes[..length - 1]).ok()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    Some(text.to_owned())
}

fn project_queue_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 dumps constant queue number/total and register-based queue
    // number as distinct layouts. All integer attributes use NLA_F_NET_BYTEORDER.
    const QUEUE_NUMBER: u16 = 1;
    const QUEUE_TOTAL: u16 = 2;
    const QUEUE_FLAGS: u16 = 3;
    const QUEUE_NUMBER_REGISTER: u16 = 4;
    const FLAG_BYPASS: u16 = 0x01;
    const FLAG_CPU_FANOUT: u16 = 0x02;
    const FLAG_MASK: u16 = FLAG_BYPASS | FLAG_CPU_FANOUT;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 6];
    let mut queue_number = None;
    let mut queue_total = None;
    let mut queue_flags = None;
    let mut has_number = false;
    let mut has_total = false;
    let mut has_flags = false;
    let mut has_register = false;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (QUEUE_NUMBER..=QUEUE_NUMBER_REGISTER).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };

        let (field, text, valid) = match kind {
            QUEUE_NUMBER => {
                has_number = true;
                queue_number = read_nla_be_u16(value);
                (
                    "queue_number",
                    queue_number.map(|number| number.to_string()),
                    raw_kind == (QUEUE_NUMBER | NLA_F_NET_BYTEORDER) && queue_number.is_some(),
                )
            }
            QUEUE_TOTAL => {
                has_total = true;
                queue_total = read_nla_be_u16(value);
                (
                    "queue_total",
                    queue_total.map(|total| total.to_string()),
                    raw_kind == (QUEUE_TOTAL | NLA_F_NET_BYTEORDER) && queue_total.is_some(),
                )
            }
            QUEUE_FLAGS => {
                has_flags = true;
                queue_flags = read_nla_be_u16(value);
                let valid_flags = queue_flags.is_some_and(|flags| flags & !FLAG_MASK == 0);
                (
                    "queue_flags",
                    queue_flags.map(queue_flags_text),
                    raw_kind == (QUEUE_FLAGS | NLA_F_NET_BYTEORDER) && valid_flags,
                )
            }
            QUEUE_NUMBER_REGISTER => {
                has_register = true;
                let register = read_nla_be_u32(value).map(Register::from);
                let valid_register =
                    register.is_some_and(|register| !matches!(register, Register::Other(_)));
                (
                    "queue_number_register",
                    register.map(format_register),
                    raw_kind == (QUEUE_NUMBER_REGISTER | NLA_F_NET_BYTEORDER) && valid_register,
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    let constant_mode = has_number && has_total && has_flags && !has_register;
    let register_mode = has_register && has_flags && !has_number && !has_total;
    let constant_range_valid = match (queue_number, queue_total) {
        (Some(number), Some(total)) if total > 0 => {
            u32::from(number) + u32::from(total) - 1 <= u32::from(u16::MAX)
        }
        _ => false,
    };
    let register_flags_valid =
        !has_register || queue_flags.is_some_and(|flags| flags & FLAG_CPU_FANOUT == 0);
    if !(constant_mode || register_mode)
        || (constant_mode && !constant_range_valid)
        || !register_flags_valid
    {
        complete = false;
        for attribute in output.iter_mut() {
            let kind = attribute.kind & NLA_TYPE_MASK;
            if (has_register && matches!(kind, QUEUE_NUMBER | QUEUE_TOTAL))
                || (has_number
                    && has_register
                    && matches!(kind, QUEUE_NUMBER | QUEUE_TOTAL | QUEUE_NUMBER_REGISTER))
                || (has_register && kind == QUEUE_FLAGS && !register_flags_valid)
                || (constant_mode
                    && !constant_range_valid
                    && matches!(kind, QUEUE_NUMBER | QUEUE_TOTAL))
            {
                attribute.recognized = false;
            }
        }
    }
    complete
}

fn queue_flags_text(flags: u16) -> String {
    let mut names = Vec::new();
    if flags & 0x01 != 0 {
        names.push("bypass");
    }
    if flags & 0x02 != 0 {
        names.push("cpu_fanout");
    }
    if names.is_empty() {
        format!("0x{flags:04x} (none)")
    } else {
        format!("0x{flags:04x} ({})", names.join(","))
    }
}

fn project_conntrack_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_ct_dump uses BE32 register/key IDs and U8 direction.
    const CT_DREG: u16 = 1;
    const CT_KEY: u16 = 2;
    const CT_DIRECTION: u16 = 3;
    const CT_SREG: u16 = 4;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 6];
    let mut key = None;
    let mut direction = None;
    let mut has_dreg = false;
    let mut has_sreg = false;
    let mut has_direction = false;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (CT_DREG..=CT_SREG).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };

        let (field, text, valid) = match kind {
            CT_DREG | CT_SREG => {
                let destination = kind == CT_DREG;
                has_dreg |= destination;
                has_sreg |= !destination;
                let register = read_nla_be_u32(value).map(Register::from);
                let valid_register =
                    register.is_some_and(|register| !matches!(register, Register::Other(_)));
                (
                    if destination {
                        "destination_register"
                    } else {
                        "source_register"
                    },
                    register.map(format_register),
                    raw_kind == (kind | NLA_F_NET_BYTEORDER) && valid_register,
                )
            }
            CT_KEY => {
                key = read_nla_be_u32(value);
                let name = key.and_then(conntrack_key_name);
                (
                    "key",
                    key.map(|number| {
                        name.map(|name| format!("{name} ({number})"))
                            .unwrap_or_else(|| format!("unknown ({number})"))
                    }),
                    raw_kind == (CT_KEY | NLA_F_NET_BYTEORDER) && name.is_some(),
                )
            }
            CT_DIRECTION => {
                has_direction = true;
                direction = read_nla_u8(value);
                let label = direction.and_then(|number| match number {
                    0 => Some("original"),
                    1 => Some("reply"),
                    _ => None,
                });
                (
                    "direction",
                    direction.map(|number| {
                        label
                            .map(|label| format!("{label} ({number})"))
                            .unwrap_or_else(|| format!("unknown ({number})"))
                    }),
                    raw_kind == CT_DIRECTION && label.is_some(),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    let mode_valid = has_dreg ^ has_sreg;
    let key_valid = key.is_some_and(|key| {
        if has_dreg {
            conntrack_get_key_supported(key)
        } else if has_sreg {
            conntrack_set_key_supported(key)
        } else {
            false
        }
    });
    let direction_requirement = key.map(|key| {
        if has_dreg {
            match key {
                8 | 9 | 11 | 12 | 19 | 20 | 21 | 22 => 1, // required
                7 | 10 | 14 | 15 | 16 | 17 => 0,          // optional
                _ => -1,                                  // forbidden
            }
        } else if has_sreg && key == 17 {
            0 // zone may carry a direction
        } else {
            -1
        }
    });
    let direction_valid = match direction_requirement {
        Some(1) => has_direction && direction.is_some_and(|value| value <= 1),
        Some(0) => !has_direction || direction.is_some_and(|value| value <= 1),
        Some(-1) => !has_direction,
        _ => false,
    };

    if !mode_valid || !key_valid || !direction_valid {
        complete = false;
        for attribute in output.iter_mut() {
            let kind = attribute.kind & NLA_TYPE_MASK;
            if kind == CT_KEY && (!mode_valid || !key_valid || !direction_valid)
                || kind == CT_DIRECTION && !direction_valid
                || has_dreg && has_sreg && matches!(kind, CT_DREG | CT_SREG)
            {
                attribute.recognized = false;
            }
        }
    }
    complete
}

fn conntrack_key_name(key: u32) -> Option<&'static str> {
    Some(match key {
        0 => "state",
        1 => "direction",
        2 => "status",
        3 => "mark",
        4 => "secmark",
        5 => "expiration",
        6 => "helper",
        7 => "l3protocol",
        8 => "src",
        9 => "dst",
        10 => "protocol",
        11 => "proto_src",
        12 => "proto_dst",
        13 => "labels",
        14 => "packets",
        15 => "bytes",
        16 => "average_packet",
        17 => "zone",
        18 => "eventmask",
        19 => "src_ip",
        20 => "dst_ip",
        21 => "src_ip6",
        22 => "dst_ip6",
        23 => "id",
        _ => return None,
    })
}

fn conntrack_get_key_supported(key: u32) -> bool {
    matches!(key, 0..=17 | 19..=23)
}

fn conntrack_set_key_supported(key: u32) -> bool {
    matches!(key, 3 | 4 | 13 | 17 | 18)
}

fn project_object_reference_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_objref_dump emits either IMM_TYPE + IMM_NAME or
    // SET_SREG + SET_NAME. SET_ID is a transaction selector and is not
    // emitted by the dump path, so keep it opaque if a response contains it.
    const IMM_TYPE: u16 = 1;
    const IMM_NAME: u16 = 2;
    const SET_SREG: u16 = 3;
    const SET_NAME: u16 = 4;
    const SET_ID: u16 = 5;
    const NFT_NAME_MAXLEN: usize = 256;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 6];
    let mut immediate_type = None;
    let mut immediate_name = None;
    let mut set_register = None;
    let mut set_name = None;
    let mut has_immediate_type = false;
    let mut has_immediate_name = false;
    let mut has_set_register = false;
    let mut has_set_name = false;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (IMM_TYPE..=SET_ID).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };

        let (field, text, valid) = match kind {
            IMM_TYPE => {
                has_immediate_type = true;
                immediate_type = read_nla_be_u32(value);
                let name = immediate_type.and_then(nft_object_type_name);
                (
                    "object_type",
                    immediate_type.map(|kind| {
                        name.map(|name| format!("{name} ({kind})"))
                            .unwrap_or_else(|| format!("unknown ({kind})"))
                    }),
                    raw_kind == (IMM_TYPE | NLA_F_NET_BYTEORDER) && name.is_some(),
                )
            }
            IMM_NAME => {
                has_immediate_name = true;
                immediate_name = read_nla_string(value, NFT_NAME_MAXLEN);
                (
                    "object_name",
                    immediate_name.clone(),
                    raw_kind == IMM_NAME
                        && immediate_name.as_ref().is_some_and(|name| !name.is_empty()),
                )
            }
            SET_SREG => {
                has_set_register = true;
                set_register = read_nla_be_u32(value).map(Register::from);
                let valid_register =
                    set_register.is_some_and(|register| !matches!(register, Register::Other(_)));
                (
                    "source_register",
                    set_register.map(format_register),
                    raw_kind == (SET_SREG | NLA_F_NET_BYTEORDER) && valid_register,
                )
            }
            SET_NAME => {
                has_set_name = true;
                set_name = read_nla_string(value, NFT_NAME_MAXLEN);
                (
                    "set_name",
                    set_name.clone(),
                    raw_kind == SET_NAME && set_name.as_ref().is_some_and(|name| !name.is_empty()),
                )
            }
            SET_ID => ("set_id", None, false),
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    let immediate_mode =
        has_immediate_type && has_immediate_name && !has_set_register && !has_set_name;
    let set_mode = has_set_register && has_set_name && !has_immediate_type && !has_immediate_name;
    if !immediate_mode && !set_mode {
        complete = false;
        for attribute in output.iter_mut() {
            match attribute.kind & NLA_TYPE_MASK {
                IMM_TYPE | IMM_NAME if has_immediate_type || has_immediate_name => {
                    attribute.recognized = false;
                }
                SET_SREG | SET_NAME if has_set_register || has_set_name => {
                    attribute.recognized = false;
                }
                _ => {}
            }
        }
    }
    if immediate_mode && (immediate_type.is_none() || immediate_name.is_none())
        || set_mode && (set_register.is_none() || set_name.is_none())
    {
        complete = false;
    }
    complete
}

fn nft_object_type_name(object_type: u32) -> Option<&'static str> {
    Some(match object_type {
        1 => "counter",
        2 => "quota",
        3 => "ct_helper",
        4 => "limit",
        5 => "connlimit",
        6 => "tunnel",
        7 => "ct_timeout",
        8 => "secmark",
        9 => "ct_expect",
        10 => "synproxy",
        _ => return None,
    })
}

fn project_fib_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_fib_dump emits a BE32 register ID, result enum, and flags.
    const DREG: u16 = 1;
    const RESULT: u16 = 2;
    const FLAGS: u16 = 3;
    const F_SADDR: u32 = 1 << 0;
    const F_DADDR: u32 = 1 << 1;
    const F_MARK: u32 = 1 << 2;
    const F_IIF: u32 = 1 << 3;
    const F_OIF: u32 = 1 << 4;
    const F_PRESENT: u32 = 1 << 5;
    const FLAG_MASK: u32 = F_SADDR | F_DADDR | F_MARK | F_IIF | F_OIF | F_PRESENT;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 4];
    let mut dreg = None;
    let mut result = None;
    let mut flags = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (DREG..=FLAGS).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };

        let (field, text, valid) = match kind {
            DREG => {
                dreg = read_nla_be_u32(value).map(Register::from);
                let valid_register =
                    dreg.is_some_and(|register| !matches!(register, Register::Other(_)));
                (
                    "destination_register",
                    dreg.map(format_register),
                    raw_kind == (DREG | NLA_F_NET_BYTEORDER) && valid_register,
                )
            }
            RESULT => {
                result = read_nla_be_u32(value);
                let label = result.and_then(fib_result_name);
                (
                    "result",
                    result.map(|number| {
                        label
                            .map(|label| format!("{label} ({number})"))
                            .unwrap_or_else(|| format!("unknown ({number})"))
                    }),
                    raw_kind == (RESULT | NLA_F_NET_BYTEORDER) && label.is_some(),
                )
            }
            FLAGS => {
                flags = read_nla_be_u32(value);
                (
                    "flags",
                    flags.map(fib_flags_text),
                    raw_kind == (FLAGS | NLA_F_NET_BYTEORDER)
                        && flags.is_some_and(|value| value & !FLAG_MASK == 0),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    let flags_valid = flags.is_some_and(|value| {
        value != 0
            && value & !FLAG_MASK == 0
            && (value & (F_SADDR | F_DADDR)) != (F_SADDR | F_DADDR)
            && value & (F_SADDR | F_DADDR) != 0
            && value & (F_IIF | F_OIF) != (F_IIF | F_OIF)
    });
    let result_valid = result.is_some_and(|value| (1..=3).contains(&value));
    let result_flags_valid = match result {
        Some(1 | 2) => flags.is_some_and(|value| value & F_OIF == 0),
        Some(3) => true,
        _ => false,
    };
    complete &= seen[DREG as usize] && seen[RESULT as usize] && seen[FLAGS as usize];
    complete &= dreg.is_some() && result_valid && flags_valid && result_flags_valid;

    if !result_valid || !result_flags_valid {
        mark_expression_attribute_unrecognized(output, RESULT);
    }
    if !flags_valid || !result_flags_valid {
        mark_expression_attribute_unrecognized(output, FLAGS);
    }
    complete
}

fn project_limit_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_limit_dump emits these BE scalars for both packet and
    // byte limits. RATE and UNIT are u64; BURST, TYPE, and FLAGS are u32.
    const RATE: u16 = 1;
    const UNIT: u16 = 2;
    const BURST: u16 = 3;
    const LIMIT_TYPE: u16 = 4;
    const FLAGS: u16 = 5;
    const PAD: u16 = 6;
    const FLAG_INVERT: u32 = 1;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 5];

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        if kind == PAD {
            let valid = raw_kind == PAD && value.value_len() == 0;
            complete &= push_expr_attribute(output, raw_kind, "padding", None, valid);
            complete &= valid;
            continue;
        }

        let duplicate = if (RATE..=FLAGS).contains(&kind) {
            let index = kind as usize - 1;
            let duplicate = seen[index];
            seen[index] = true;
            duplicate
        } else {
            false
        };
        let (field, text, valid) = match kind {
            RATE => {
                let number = read_nla_be_u64(value);
                let valid = number.is_some_and(|number| number != 0);
                ("rate", number.map(|number| number.to_string()), valid)
            }
            UNIT => {
                let number = read_nla_be_u64(value);
                let valid =
                    number.is_some_and(|number| number.checked_mul(1_000_000_000).is_some());
                (
                    "unit_seconds",
                    number.map(|number| number.to_string()),
                    valid,
                )
            }
            BURST => {
                let number = read_nla_be_u32(value);
                (
                    "burst",
                    number.map(|number| number.to_string()),
                    number.is_some(),
                )
            }
            LIMIT_TYPE => {
                let number = read_nla_be_u32(value);
                let text = number.map(|number| match number {
                    0 => "packets (0)".to_owned(),
                    1 => "bytes (1)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                ("limit_type", text, number.is_some_and(|number| number <= 1))
            }
            FLAGS => {
                let number = read_nla_be_u32(value);
                let text = number.map(|number| {
                    if number & FLAG_INVERT != 0 {
                        format!("0x{number:08x} (inverted)")
                    } else {
                        format!("0x{number:08x}")
                    }
                });
                (
                    "flags",
                    text,
                    number.is_some_and(|number| number & !FLAG_INVERT == 0),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = raw_kind == (kind | NLA_F_NET_BYTEORDER) && !duplicate && valid;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen.iter().all(|present| *present);
    complete
}

fn project_quota_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_quota_dump emits the configured byte limit, the
    // consumed counter, and flags. DEPLETED is runtime state, not an action.
    const BYTES: u16 = 1;
    const FLAGS: u16 = 2;
    const CONSUMED: u16 = 3;
    const PAD: u16 = 4;
    const FLAG_INVERT: u32 = 1;
    const FLAG_DEPLETED: u32 = 1 << 1;
    const MAX_QUOTA: u64 = i64::MAX as u64;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 4];
    let mut quota = None;
    let mut consumed = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        if kind == PAD {
            let valid = raw_kind == PAD && value.value_len() == 0;
            complete &= push_expr_attribute(output, raw_kind, "padding", None, valid);
            complete &= valid;
            continue;
        }

        let duplicate = if (BYTES..=CONSUMED).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };
        let (field, text, valid) = match kind {
            BYTES => {
                quota = read_nla_be_u64(value);
                (
                    "bytes",
                    quota.map(|number| number.to_string()),
                    quota.is_some_and(|number| number <= MAX_QUOTA),
                )
            }
            FLAGS => {
                let number = read_nla_be_u32(value);
                let text = number.map(|number| {
                    let mut names = Vec::new();
                    if number & FLAG_INVERT != 0 {
                        names.push("inverted");
                    }
                    if number & FLAG_DEPLETED != 0 {
                        names.push("depleted");
                    }
                    if names.is_empty() {
                        format!("0x{number:08x}")
                    } else {
                        format!("0x{number:08x} ({})", names.join(","))
                    }
                });
                (
                    "flags",
                    text,
                    number.is_some_and(|number| number & !(FLAG_INVERT | FLAG_DEPLETED) == 0),
                )
            }
            CONSUMED => {
                consumed = read_nla_be_u64(value);
                (
                    "consumed_bytes",
                    consumed.map(|number| number.to_string()),
                    consumed.is_some(),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = raw_kind == (kind | NLA_F_NET_BYTEORDER) && !duplicate && valid;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[BYTES as usize] && seen[FLAGS as usize] && seen[CONSUMED as usize];
    complete &= quota.is_some_and(|number| number <= MAX_QUOTA)
        && consumed
            .zip(quota)
            .is_some_and(|(used, limit)| used <= limit);
    complete
}

fn project_nat_port_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
    flags_kind: u16,
    min_kind: u16,
    max_kind: u16,
) -> bool {
    // Linux v6.12 nft_masq_dump/nft_redir_dump emit optional BE32 flags and
    // an optional pair of BE32 register identifiers. Register contents live
    // elsewhere in the rule's register dataflow; this is not a port number.
    const NAT_RANGE_FLAG_MASK: u32 = 0x7f;
    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen_flags = false;
    let mut seen_min = false;
    let mut seen_max = false;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let (field, text, valid, duplicate) = match kind {
            kind if kind == flags_kind => {
                let duplicate = seen_flags;
                seen_flags = true;
                let flags = read_nla_be_u32(value);
                (
                    "flags",
                    flags.map(nat_range_flags_text),
                    flags.is_some_and(|flags| flags & !NAT_RANGE_FLAG_MASK == 0),
                    duplicate,
                )
            }
            kind if kind == min_kind => {
                let duplicate = seen_min;
                seen_min = true;
                let register = read_nla_be_u32(value).map(Register::from);
                (
                    "protocol_register_min",
                    register.map(format_register),
                    register.is_some_and(|register| !matches!(register, Register::Other(_))),
                    duplicate,
                )
            }
            kind if kind == max_kind => {
                let duplicate = seen_max;
                seen_max = true;
                let register = read_nla_be_u32(value).map(Register::from);
                (
                    "protocol_register_max",
                    register.map(format_register),
                    register.is_some_and(|register| !matches!(register, Register::Other(_))),
                    duplicate,
                )
            }
            _ => ("unknown", None, false, false),
        };
        let valid = valid && !duplicate && raw_kind == (kind | NLA_F_NET_BYTEORDER);
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    let registers_are_paired = seen_min == seen_max;
    if !registers_are_paired {
        complete = false;
        for attribute in output.iter_mut() {
            if matches!(attribute.kind & NLA_TYPE_MASK, kind if kind == min_kind || kind == max_kind)
            {
                attribute.recognized = false;
            }
        }
    }
    complete
}

fn project_byteorder_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_byteorder_dump emits all five required fields as BE32.
    // Register IDs and lengths describe dataflow; they do not expose values.
    const SREG: u16 = 1;
    const DREG: u16 = 2;
    const OP: u16 = 3;
    const LEN: u16 = 4;
    const SIZE: u16 = 5;
    const MAX_KERNEL_U8: u32 = u8::MAX as u32;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 6];
    let mut source_register = None;
    let mut destination_register = None;
    let mut length = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (SREG..=SIZE).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };
        let (field, text, valid) = match kind {
            SREG => {
                source_register = read_nla_be_u32(value).map(Register::from);
                (
                    "source_register",
                    source_register.map(format_register),
                    source_register.is_some_and(|register| {
                        !matches!(register, Register::Verdict | Register::Other(_))
                    }),
                )
            }
            DREG => {
                destination_register = read_nla_be_u32(value).map(Register::from);
                (
                    "destination_register",
                    destination_register.map(format_register),
                    destination_register.is_some_and(|register| {
                        !matches!(register, Register::Verdict | Register::Other(_))
                    }),
                )
            }
            OP => {
                let operation = read_nla_be_u32(value);
                let text = operation.map(|number| match number {
                    0 => "ntoh (0)".to_owned(),
                    1 => "hton (1)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                (
                    "operation",
                    text,
                    operation.is_some_and(|number| number <= 1),
                )
            }
            LEN => {
                length = read_nla_be_u32(value);
                (
                    "length_bytes",
                    length.map(|number| number.to_string()),
                    length.is_some_and(|number| number > 0 && number <= MAX_KERNEL_U8),
                )
            }
            SIZE => {
                let size = read_nla_be_u32(value);
                (
                    "element_size_bytes",
                    size.map(|number| number.to_string()),
                    size.is_some_and(|number| matches!(number, 2 | 4 | 8)),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate && raw_kind == (kind | NLA_F_NET_BYTEORDER);
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[SREG as usize]
        && seen[DREG as usize]
        && seen[OP as usize]
        && seen[LEN as usize]
        && seen[SIZE as usize];

    if let Some(valid_length) = length.filter(|value| *value > 0 && *value <= MAX_KERNEL_U8) {
        for (kind, register) in [(SREG, source_register), (DREG, destination_register)] {
            if register
                .is_some_and(|register| !byteorder_register_window_is_valid(register, valid_length))
            {
                complete = false;
                mark_expression_attribute_unrecognized(output, kind);
            }
        }
    }

    complete
}

fn byteorder_register_window_is_valid(register: Register, length: u32) -> bool {
    const REGISTER_BANK_BYTES: u32 = 64;
    let register_id: u32 = register.into();
    let internal_index = match register_id {
        1..=4 => register_id * 4,
        8..=23 => register_id - 4,
        _ => return false,
    };
    internal_index * 4 + length <= REGISTER_BANK_BYTES
}

fn project_rt_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_rt_dump emits KEY and DREG as network-order U32.
    // The result is structural metadata only; register contents are unknown.
    const DREG: u16 = 1;
    const KEY: u16 = 2;
    const KEY_CLASSID: u32 = 0;
    const KEY_NEXTHOP4: u32 = 1;
    const KEY_NEXTHOP6: u32 = 2;
    const KEY_TCPMSS: u32 = 3;
    const KEY_XFRM: u32 = 4;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 3];
    let mut register = None;
    let mut key = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (DREG..=KEY).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };
        let (field, text, valid) = match kind {
            DREG => {
                register = read_nla_be_u32(value).map(Register::from);
                (
                    "destination_register",
                    register.map(format_register),
                    register.is_some_and(payload_register_id_supported),
                )
            }
            KEY => {
                key = read_nla_be_u32(value);
                let text = key.map(|number| match number {
                    KEY_CLASSID => "classid (0)".to_owned(),
                    KEY_NEXTHOP4 => "nexthop4 (1)".to_owned(),
                    KEY_NEXTHOP6 => "nexthop6 (2)".to_owned(),
                    KEY_TCPMSS => "tcpmss (3)".to_owned(),
                    KEY_XFRM => "xfrm (4)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                ("key", text, key.is_some_and(|number| number <= KEY_XFRM))
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate && raw_kind == (kind | NLA_F_NET_BYTEORDER);
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[DREG as usize] && seen[KEY as usize];
    let result_length = match key {
        Some(KEY_CLASSID | KEY_NEXTHOP4) => Some(4),
        Some(KEY_NEXTHOP6) => Some(16),
        Some(KEY_TCPMSS) => Some(2),
        Some(KEY_XFRM) => Some(1),
        _ => None,
    };
    let Some(result_length) = result_length else {
        return false;
    };
    let Some(register) = register else {
        return false;
    };
    let fits = payload_register_fits(register, result_length);
    complete &= fits;
    if !fits {
        mark_expression_attribute_unrecognized(output, DREG);
    }
    complete
}

fn project_numgen_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_ng_dump emits DREG, MODULUS, TYPE and OFFSET as BE32.
    // This is configuration metadata; it does not evaluate generated values.
    const DREG: u16 = 1;
    const MODULUS: u16 = 2;
    const TYPE: u16 = 3;
    const OFFSET: u16 = 4;
    const TYPE_INCREMENTAL: u32 = 0;
    const TYPE_RANDOM: u32 = 1;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 5];
    let mut register = None;
    let mut modulus = None;
    let mut offset = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (DREG..=OFFSET).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };
        let (field, text, valid) = match kind {
            DREG => {
                register = read_nla_be_u32(value).map(Register::from);
                (
                    "destination_register",
                    register.map(format_register),
                    register.is_some_and(payload_register_id_supported),
                )
            }
            MODULUS => {
                modulus = read_nla_be_u32(value);
                (
                    "modulus",
                    modulus.map(|number| number.to_string()),
                    modulus.is_some_and(|number| number != 0),
                )
            }
            TYPE => {
                let kind_value = read_nla_be_u32(value);
                let text = kind_value.map(|number| match number {
                    TYPE_INCREMENTAL => "incremental (0)".to_owned(),
                    TYPE_RANDOM => "random (1)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                (
                    "mode",
                    text,
                    kind_value.is_some_and(|number| number <= TYPE_RANDOM),
                )
            }
            OFFSET => {
                offset = read_nla_be_u32(value);
                (
                    "offset",
                    offset.map(|number| number.to_string()),
                    offset.is_some(),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate && raw_kind == (kind | NLA_F_NET_BYTEORDER);
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[DREG as usize]
        && seen[MODULUS as usize]
        && seen[TYPE as usize]
        && seen[OFFSET as usize];
    complete &= register.is_some_and(payload_register_id_supported);
    if let (Some(modulus), Some(offset)) = (modulus, offset) {
        let range_fits = modulus != 0 && offset.checked_add(modulus - 1).is_some();
        complete &= range_fits;
        if !range_fits {
            mark_expression_attribute_unrecognized(output, OFFSET);
        }
    } else {
        complete = false;
    }
    complete
}

fn project_hash_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_hash_dump emits scalar fields as BE32. Jenkins mode
    // consumes a source register; symmetric mode derives its input from skb.
    const SREG: u16 = 1;
    const DREG: u16 = 2;
    const LEN: u16 = 3;
    const MODULUS: u16 = 4;
    const SEED: u16 = 5;
    const OFFSET: u16 = 6;
    const TYPE: u16 = 7;
    const TYPE_JENKINS: u32 = 0;
    const TYPE_SYMMETRIC: u32 = 1;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 8];
    let mut source = None;
    let mut destination = None;
    let mut length = None;
    let mut modulus = None;
    let mut offset = None;
    let mut hash_type = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (SREG..=TYPE).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };
        let (field, text, valid) = match kind {
            SREG => {
                source = read_nla_be_u32(value).map(Register::from);
                (
                    "source_register",
                    source.map(format_register),
                    source.is_some_and(payload_register_id_supported),
                )
            }
            DREG => {
                destination = read_nla_be_u32(value).map(Register::from);
                (
                    "destination_register",
                    destination.map(format_register),
                    destination.is_some_and(payload_register_id_supported),
                )
            }
            LEN => {
                length = read_nla_be_u32(value);
                (
                    "length_bytes",
                    length.map(|number| number.to_string()),
                    length.is_some_and(|number| (1..=u8::MAX as u32).contains(&number)),
                )
            }
            MODULUS => {
                modulus = read_nla_be_u32(value);
                (
                    "modulus",
                    modulus.map(|number| number.to_string()),
                    modulus.is_some_and(|number| number != 0),
                )
            }
            SEED => {
                let seed = read_nla_be_u32(value);
                (
                    "seed",
                    seed.map(|number| number.to_string()),
                    seed.is_some(),
                )
            }
            OFFSET => {
                offset = read_nla_be_u32(value);
                (
                    "offset",
                    offset.map(|number| number.to_string()),
                    offset.is_some(),
                )
            }
            TYPE => {
                hash_type = read_nla_be_u32(value);
                let text = hash_type.map(|number| match number {
                    TYPE_JENKINS => "jenkins (0)".to_owned(),
                    TYPE_SYMMETRIC => "symmetric (1)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                (
                    "hash_type",
                    text,
                    hash_type.is_some_and(|number| number <= TYPE_SYMMETRIC),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate && raw_kind == (kind | NLA_F_NET_BYTEORDER);
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[DREG as usize] && seen[MODULUS as usize] && seen[TYPE as usize];
    let Some(destination) = destination else {
        return false;
    };
    let Some(modulus) = modulus else {
        return false;
    };
    let Some(hash_type) = hash_type else {
        return false;
    };

    let destination_fits = payload_register_fits(destination, 4);
    complete &= destination_fits;
    if !destination_fits {
        mark_expression_attribute_unrecognized(output, DREG);
    }

    match hash_type {
        TYPE_JENKINS => {
            complete &= seen[SREG as usize] && seen[LEN as usize];
            let Some(source) = source else {
                return false;
            };
            let Some(length) = length else {
                return false;
            };
            let source_fits = payload_register_fits(source, length);
            complete &= source_fits;
            if !source_fits {
                mark_expression_attribute_unrecognized(output, SREG);
            }
        }
        TYPE_SYMMETRIC => {
            for unexpected in [SREG, LEN, SEED] {
                if seen[unexpected as usize] {
                    complete = false;
                    mark_expression_attribute_unrecognized(output, unexpected);
                }
            }
        }
        _ => return false,
    }

    // Zero offset is omitted by the kernel dump. Use that kernel default only
    // for validation and keep the field absent in the published projection.
    let range_offset = offset.unwrap_or(0);
    let range_fits = modulus != 0 && range_offset.checked_add(modulus - 1).is_some();
    complete &= range_fits;
    if !range_fits {
        mark_expression_attribute_unrecognized(output, OFFSET);
        mark_expression_attribute_unrecognized(output, MODULUS);
    }
    complete
}

fn project_synproxy_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_synproxy_do_dump emits MSS and FLAGS in network order,
    // and WSCALE as a plain U8. The projection describes parameters only.
    const MSS: u16 = 1;
    const WSCALE: u16 = 2;
    const FLAGS: u16 = 3;
    const FLAG_MSS: u32 = 1 << 0;
    const FLAG_WSCALE: u32 = 1 << 1;
    const FLAG_SACK_PERM: u32 = 1 << 2;
    const FLAG_TIMESTAMP: u32 = 1 << 3;
    const FLAG_MASK: u32 = FLAG_MSS | FLAG_WSCALE | FLAG_SACK_PERM | FLAG_TIMESTAMP;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 4];

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (MSS..=FLAGS).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };
        let (field, text, valid, expected_kind) = match kind {
            MSS => {
                let parsed = read_nla_be_u16(value);
                (
                    "mss",
                    parsed.map(|number| number.to_string()),
                    parsed.is_some(),
                    kind | NLA_F_NET_BYTEORDER,
                )
            }
            WSCALE => {
                let parsed = read_nla_u8(value);
                (
                    "window_scale",
                    parsed.map(|number| number.to_string()),
                    parsed.is_some(),
                    kind,
                )
            }
            FLAGS => {
                let parsed = read_nla_be_u32(value);
                let text = parsed.map(|flags| {
                    let mut names = Vec::new();
                    for (bit, name) in [
                        (FLAG_MSS, "mss"),
                        (FLAG_WSCALE, "wscale"),
                        (FLAG_SACK_PERM, "sack_perm"),
                        (FLAG_TIMESTAMP, "timestamp"),
                    ] {
                        if flags & bit != 0 {
                            names.push(name);
                        }
                    }
                    format!("0x{flags:08x} ({})", names.join(","))
                });
                (
                    "flags",
                    text,
                    parsed.is_some_and(|flags| flags & !FLAG_MASK == 0),
                    kind | NLA_F_NET_BYTEORDER,
                )
            }
            _ => ("unknown", None, false, kind),
        };
        let valid = valid && !duplicate && raw_kind == expected_kind;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[MSS as usize] && seen[WSCALE as usize] && seen[FLAGS as usize];
    complete
}

fn project_tproxy_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_tproxy_dump emits FAMILY and the optional register IDs
    // as BE32. Address and port values stay in packet registers and are not
    // available to this inventory projection.
    const FAMILY: u16 = 1;
    const REG_ADDR: u16 = 2;
    const REG_PORT: u16 = 3;
    const NFPROTO_UNSPEC: u32 = 0;
    const NFPROTO_IPV4: u32 = 2;
    const NFPROTO_IPV6: u32 = 10;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 4];
    let mut family = None;
    let mut address_register = None;
    let mut port_register = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (FAMILY..=REG_PORT).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };

        let (field, text, valid) = match kind {
            FAMILY => {
                family = read_nla_be_u32(value);
                let text = family.map(|number| match number {
                    NFPROTO_UNSPEC => "unspec (0)".to_owned(),
                    NFPROTO_IPV4 => "ipv4 (2)".to_owned(),
                    NFPROTO_IPV6 => "ipv6 (10)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                (
                    "family",
                    text,
                    family.is_some_and(|number| {
                        matches!(number, NFPROTO_UNSPEC | NFPROTO_IPV4 | NFPROTO_IPV6)
                    }),
                )
            }
            REG_ADDR => {
                address_register = read_nla_be_u32(value).map(Register::from);
                (
                    "address_register",
                    address_register.map(format_register),
                    address_register.is_some_and(payload_register_id_supported),
                )
            }
            REG_PORT => {
                port_register = read_nla_be_u32(value).map(Register::from);
                (
                    "port_register",
                    port_register.map(format_register),
                    port_register.is_some_and(payload_register_id_supported),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate && raw_kind == (kind | NLA_F_NET_BYTEORDER);
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[FAMILY as usize]
        && family.is_some()
        && (seen[REG_ADDR as usize] || seen[REG_PORT as usize]);

    if family == Some(NFPROTO_UNSPEC) && address_register.is_some() {
        complete = false;
        mark_expression_attribute_unrecognized(output, REG_ADDR);
    }
    if let Some(register) = address_register {
        let address_len = match family {
            Some(NFPROTO_IPV4) => Some(4),
            Some(NFPROTO_IPV6) => Some(16),
            _ => None,
        };
        if !address_len.is_some_and(|len| payload_register_fits(register, len)) {
            complete = false;
            mark_expression_attribute_unrecognized(output, REG_ADDR);
        }
    }
    if port_register.is_some_and(|register| !payload_register_fits(register, 2)) {
        complete = false;
        mark_expression_attribute_unrecognized(output, REG_PORT);
    }

    complete
}

fn project_socket_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_socket_dump emits KEY, DREG and CGROUPV2 LEVEL as BE32.
    // The destination register is described, not evaluated.
    const KEY: u16 = 1;
    const DREG: u16 = 2;
    const LEVEL: u16 = 3;
    const SOCKET_TRANSPARENT: u32 = 0;
    const SOCKET_MARK: u32 = 1;
    const SOCKET_WILDCARD: u32 = 2;
    const SOCKET_CGROUPV2: u32 = 3;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 4];
    let mut key = None;
    let mut destination = None;
    let mut level = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (KEY..=LEVEL).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };

        let (field, text, valid) = match kind {
            KEY => {
                key = read_nla_be_u32(value);
                let text = key.map(|number| match number {
                    SOCKET_TRANSPARENT => "transparent (0)".to_owned(),
                    SOCKET_MARK => "mark (1)".to_owned(),
                    SOCKET_WILDCARD => "wildcard (2)".to_owned(),
                    SOCKET_CGROUPV2 => "cgroupv2 (3)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                (
                    "key",
                    text,
                    key.is_some_and(|number| number <= SOCKET_CGROUPV2),
                )
            }
            DREG => {
                destination = read_nla_be_u32(value).map(Register::from);
                (
                    "destination_register",
                    destination.map(format_register),
                    destination.is_some_and(payload_register_id_supported),
                )
            }
            LEVEL => {
                level = read_nla_be_u32(value);
                (
                    "cgroupv2_level",
                    level.map(|number| number.to_string()),
                    level.is_some_and(|number| number <= u8::MAX as u32),
                )
            }
            _ => ("unknown", None, false),
        };
        let valid = valid && !duplicate && raw_kind == (kind | NLA_F_NET_BYTEORDER);
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[KEY as usize] && seen[DREG as usize];
    let expected_register_len = match key {
        Some(SOCKET_TRANSPARENT | SOCKET_WILDCARD) => Some(1),
        Some(SOCKET_MARK) => Some(4),
        Some(SOCKET_CGROUPV2) => Some(8),
        _ => None,
    };
    if !expected_register_len
        .is_some_and(|len| destination.is_some_and(|register| payload_register_fits(register, len)))
    {
        complete = false;
        if seen[DREG as usize] {
            mark_expression_attribute_unrecognized(output, DREG);
        }
    }

    let is_cgroupv2 = key == Some(SOCKET_CGROUPV2);
    if is_cgroupv2 != seen[LEVEL as usize] || (is_cgroupv2 && level.is_none()) {
        complete = false;
        if seen[LEVEL as usize] {
            mark_expression_attribute_unrecognized(output, LEVEL);
        }
    }

    complete
}

fn project_dup_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 dumps address/device source registers as BE32. The outer
    // ruleset family is not passed to this expression projector, so an
    // address register must fit the largest supported IPv6 address window.
    const SREG_ADDR: u16 = 1;
    const SREG_DEV: u16 = 2;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 3];

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (SREG_ADDR..=SREG_DEV).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };

        let (field, register, length) = match kind {
            SREG_ADDR => (
                "address_register",
                read_nla_be_u32(value).map(Register::from),
                16,
            ),
            SREG_DEV => (
                "device_register",
                read_nla_be_u32(value).map(Register::from),
                4,
            ),
            _ => {
                complete &= push_expr_attribute(output, raw_kind, "unknown", None, false);
                continue;
            }
        };

        let valid = register.is_some_and(|register| payload_register_fits(register, length))
            && !duplicate
            && raw_kind == (kind | NLA_F_NET_BYTEORDER);
        complete &= push_expr_attribute(
            output,
            raw_kind,
            field,
            register.map(format_register),
            valid,
        );
        complete &= valid;
    }

    complete &= seen[SREG_ADDR as usize] || seen[SREG_DEV as usize];
    complete
}

fn project_fwd_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 dumps FWD source-register IDs and NFPROTO as BE32. A
    // device-only record selects netdev forwarding; neighbor forwarding uses
    // the device, address and IPv4/IPv6 protocol together.
    const SREG_DEV: u16 = 1;
    const SREG_ADDR: u16 = 2;
    const NFPROTO: u16 = 3;
    const NFPROTO_IPV4: u32 = 2;
    const NFPROTO_IPV6: u32 = 10;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 4];
    let mut device_register = None;
    let mut address_register = None;
    let mut protocol = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (SREG_DEV..=NFPROTO).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };

        let (field, text, valid) = match kind {
            SREG_DEV => {
                device_register = read_nla_be_u32(value).map(Register::from);
                (
                    "device_register",
                    device_register.map(format_register),
                    device_register.is_some_and(|register| payload_register_fits(register, 4)),
                )
            }
            SREG_ADDR => {
                address_register = read_nla_be_u32(value).map(Register::from);
                (
                    "address_register",
                    address_register.map(format_register),
                    address_register.is_some_and(payload_register_id_supported),
                )
            }
            NFPROTO => {
                protocol = read_nla_be_u32(value);
                let text = protocol.map(|number| match number {
                    NFPROTO_IPV4 => "ipv4 (2)".to_owned(),
                    NFPROTO_IPV6 => "ipv6 (10)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                (
                    "family",
                    text,
                    protocol.is_some_and(|number| matches!(number, NFPROTO_IPV4 | NFPROTO_IPV6)),
                )
            }
            _ => ("unknown", None, false),
        };

        let valid = valid && !duplicate && raw_kind == (kind | NLA_F_NET_BYTEORDER);
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[SREG_DEV as usize] && device_register.is_some();
    if seen[SREG_ADDR as usize] || seen[NFPROTO as usize] {
        complete &= seen[SREG_ADDR as usize]
            && address_register.is_some()
            && seen[NFPROTO as usize]
            && protocol.is_some()
            && seen[SREG_DEV as usize];

        let address_len = match protocol {
            Some(NFPROTO_IPV4) => Some(4),
            Some(NFPROTO_IPV6) => Some(16),
            _ => None,
        };
        if address_register.is_some_and(|register| {
            !address_len.is_some_and(|length| payload_register_fits(register, length))
        }) {
            complete = false;
            mark_expression_attribute_unrecognized(output, SREG_ADDR);
        }
        if !seen[SREG_ADDR as usize] && seen[NFPROTO as usize] {
            complete = false;
            mark_expression_attribute_unrecognized(output, NFPROTO);
        }
        if seen[SREG_ADDR as usize] && !seen[NFPROTO as usize] {
            complete = false;
            mark_expression_attribute_unrecognized(output, SREG_ADDR);
        }
    }

    complete
}

fn project_exthdr_expression(
    values: &[DefaultNla],
    output: &mut Vec<ExpressionAttributeProjection>,
) -> bool {
    // Linux v6.12 nft_exthdr_dump_common emits TYPE as U8 and OFFSET/LEN/
    // FLAGS/OP as network-order U32. Register IDs are BE32. Preserve these
    // as structure only; never read packet bytes or infer rule behavior.
    const DREG: u16 = 1;
    const TYPE: u16 = 2;
    const OFFSET: u16 = 3;
    const LEN: u16 = 4;
    const FLAGS: u16 = 5;
    const OP: u16 = 6;
    const SREG: u16 = 7;
    const FLAG_PRESENT: u32 = 1;
    const OP_IPV6: u32 = 0;
    const OP_TCP_OPTIONS: u32 = 1;
    const OP_IPV4: u32 = 2;
    const OP_SCTP: u32 = 3;
    const OP_DCCP: u32 = 4;

    let mut complete = values.len() <= MAX_EXPRESSION_ATTRIBUTES;
    let mut seen = [false; 8];
    let mut destination = None;
    let mut source = None;
    let mut header_type = None;
    let mut offset = None;
    let mut length = None;
    let mut flags = None;
    let mut operation = None;

    for value in values.iter().take(MAX_EXPRESSION_ATTRIBUTES) {
        let raw_kind = value.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        let duplicate = if (DREG..=SREG).contains(&kind) {
            let duplicate = seen[kind as usize];
            seen[kind as usize] = true;
            duplicate
        } else {
            false
        };
        let (field, text, valid) = match kind {
            DREG | SREG => {
                let register = read_nla_be_u32(value).map(Register::from);
                if kind == DREG {
                    destination = register;
                } else {
                    source = register;
                }
                let field = if kind == DREG {
                    "destination_register"
                } else {
                    "source_register"
                };
                (
                    field,
                    register.map(format_register),
                    register.is_some_and(payload_register_id_supported),
                )
            }
            TYPE => {
                header_type = read_nla_u8(value);
                (
                    "header_type",
                    header_type.map(|number| number.to_string()),
                    header_type.is_some(),
                )
            }
            OFFSET => {
                offset = read_nla_be_u32(value);
                (
                    "offset",
                    offset.map(|number| number.to_string()),
                    offset.is_some_and(|number| number <= u8::MAX as u32),
                )
            }
            LEN => {
                length = read_nla_be_u32(value);
                (
                    "length",
                    length.map(|number| number.to_string()),
                    length.is_some_and(|number| number <= u8::MAX as u32),
                )
            }
            FLAGS => {
                flags = read_nla_be_u32(value);
                let text = flags.map(|number| {
                    if number & FLAG_PRESENT != 0 {
                        format!("0x{number:08x} (present)")
                    } else {
                        format!("0x{number:08x}")
                    }
                });
                (
                    "flags",
                    text,
                    flags.is_some_and(|number| number & !FLAG_PRESENT == 0),
                )
            }
            OP => {
                operation = read_nla_be_u32(value);
                let text = operation.map(|number| match number {
                    OP_IPV6 => "ipv6 (0)".to_owned(),
                    OP_TCP_OPTIONS => "tcp_options (1)".to_owned(),
                    OP_IPV4 => "ipv4 (2)".to_owned(),
                    OP_SCTP => "sctp (3)".to_owned(),
                    OP_DCCP => "dccp (4)".to_owned(),
                    other => format!("unknown ({other})"),
                });
                (
                    "operation",
                    text,
                    operation.is_some_and(|number| number <= OP_DCCP),
                )
            }
            _ => ("unknown", None, false),
        };

        let expected_kind = if kind == TYPE {
            kind
        } else {
            kind | NLA_F_NET_BYTEORDER
        };
        let valid = valid && !duplicate && raw_kind == expected_kind;
        complete &= push_expr_attribute(output, raw_kind, field, text, valid);
        complete &= valid;
    }

    complete &= seen[TYPE as usize]
        && seen[OFFSET as usize]
        && seen[LEN as usize]
        && seen[FLAGS as usize]
        && seen[OP as usize];

    let Some(op) = operation else {
        return false;
    };
    let is_tcp_option = op == OP_TCP_OPTIONS;
    let is_tcp_set = is_tcp_option && source.is_some() && destination.is_none();
    let is_tcp_strip = is_tcp_option && source.is_none() && destination.is_none();
    let register_mode_valid =
        (destination.is_some() && source.is_none()) || is_tcp_set || is_tcp_strip;
    complete &= register_mode_valid;
    if !register_mode_valid {
        if destination.is_some() {
            mark_expression_attribute_unrecognized(output, DREG);
        }
        if source.is_some() {
            mark_expression_attribute_unrecognized(output, SREG);
        }
    }

    let ipv4_type_supported = header_type.is_some_and(|number| {
        matches!(number, 7 | 131 | 137 | 148) // RR, LSRR, SSRR, Router Alert
    });
    if op == OP_IPV4 && !ipv4_type_supported {
        complete = false;
        mark_expression_attribute_unrecognized(output, TYPE);
    }

    if let Some(number) = flags {
        if op == OP_DCCP && number & FLAG_PRESENT == 0 {
            complete = false;
            mark_expression_attribute_unrecognized(output, FLAGS);
        }
        if is_tcp_set && number != 0 {
            complete = false;
            mark_expression_attribute_unrecognized(output, FLAGS);
        }
        // The strip dumper serializes its zero-initialized common fields even
        // though the expression initializer rejects those fields on input.
        if is_tcp_strip && (number != 0 || offset != Some(0) || length != Some(0)) {
            complete = false;
            for kind in [OFFSET, LEN, FLAGS] {
                mark_expression_attribute_unrecognized(output, kind);
            }
        }
    }

    if is_tcp_set {
        let valid = offset.is_some_and(|number| (2..=u8::MAX as u32).contains(&number))
            && length.is_some_and(|number| matches!(number, 2 | 4));
        complete &= valid;
        if !valid {
            mark_expression_attribute_unrecognized(output, OFFSET);
            mark_expression_attribute_unrecognized(output, LEN);
        }
    } else if !is_tcp_strip {
        let valid_length = length.is_some_and(|number| (1..=u8::MAX as u32).contains(&number));
        complete &= valid_length;
        if !valid_length {
            mark_expression_attribute_unrecognized(output, LEN);
        }
        if let (Some(register), Some(number)) = (destination, length) {
            let fits = payload_register_fits(register, number);
            complete &= fits;
            if !fits {
                mark_expression_attribute_unrecognized(output, DREG);
            }
        }
    }

    if is_tcp_set {
        if let (Some(register), Some(number)) = (source, length) {
            let fits = payload_register_fits(register, number);
            complete &= fits;
            if !fits {
                mark_expression_attribute_unrecognized(output, SREG);
            }
        }
    }

    complete
}

fn nat_range_flags_text(flags: u32) -> String {
    let mut names = Vec::new();
    for (bit, name) in [
        (1 << 0, "map_ips"),
        (1 << 1, "protocol_specified"),
        (1 << 2, "protocol_random"),
        (1 << 3, "persistent"),
        (1 << 4, "protocol_random_fully"),
        (1 << 5, "protocol_offset"),
        (1 << 6, "netmap"),
    ] {
        if flags & bit != 0 {
            names.push(name);
        }
    }
    if names.is_empty() {
        format!("0x{flags:08x}")
    } else {
        format!("0x{flags:08x} ({})", names.join(","))
    }
}

fn fib_result_name(result: u32) -> Option<&'static str> {
    Some(match result {
        1 => "oif",
        2 => "oifname",
        3 => "addrtype",
        _ => return None,
    })
}

fn fib_flags_text(flags: u32) -> String {
    let mut names = Vec::new();
    for (bit, name) in [
        (1 << 0, "saddr"),
        (1 << 1, "daddr"),
        (1 << 2, "mark"),
        (1 << 3, "iif"),
        (1 << 4, "oif"),
        (1 << 5, "present"),
    ] {
        if flags & bit != 0 {
            names.push(name);
        }
    }
    let unknown = flags & !0x3f;
    if unknown != 0 {
        names.push("unknown_bits");
    }
    format!("0x{flags:08x} ({})", names.join(","))
}

fn mark_expression_attribute_unrecognized(output: &mut [ExpressionAttributeProjection], kind: u16) {
    if let Some(attribute) = output
        .iter_mut()
        .rev()
        .find(|attribute| attribute.kind & NLA_TYPE_MASK == kind)
    {
        attribute.recognized = false;
    }
}

fn read_nla_be_u32(value: &DefaultNla) -> Option<u32> {
    if value.value_len() != 4 {
        return None;
    }
    let mut bytes = [0; 4];
    value.emit_value(&mut bytes);
    Some(u32::from_be_bytes(bytes))
}

fn read_nla_be_u64(value: &DefaultNla) -> Option<u64> {
    if value.value_len() != 8 {
        return None;
    }
    let mut bytes = [0; 8];
    value.emit_value(&mut bytes);
    Some(u64::from_be_bytes(bytes))
}

fn read_nla_be_u16(value: &DefaultNla) -> Option<u16> {
    if value.value_len() != 2 {
        return None;
    }
    let mut bytes = [0; 2];
    value.emit_value(&mut bytes);
    Some(u16::from_be_bytes(bytes))
}

fn read_nla_u8(value: &DefaultNla) -> Option<u8> {
    if value.value_len() != 1 {
        return None;
    }
    let mut byte = [0; 1];
    value.emit_value(&mut byte);
    Some(byte[0])
}

fn nat_register_attribute(
    field: &'static str,
    value: &DefaultNla,
) -> (&'static str, Option<String>, bool) {
    let register = read_nla_u32(value).map(Register::from);
    let text = register.map(format_register);
    let valid = register.is_some_and(|register| !matches!(register, Register::Other(_)));
    (field, text, valid)
}

fn read_nla_u32(value: &DefaultNla) -> Option<u32> {
    if value.value_len() != 4 {
        return None;
    }
    let mut bytes = [0; 4];
    value.emit_value(&mut bytes);
    Some(u32::from_ne_bytes(bytes))
}

fn read_nla_u64(value: &DefaultNla) -> Option<u64> {
    if value.value_len() != 8 {
        return None;
    }
    let mut bytes = [0; 8];
    value.emit_value(&mut bytes);
    Some(u64::from_ne_bytes(bytes))
}

fn format_register(register: Register) -> String {
    let id: u32 = register.into();
    format!("{register:?} ({id})")
}

fn data_projection(
    field: &'static str,
    data: &DataAttribute,
) -> (&'static str, Option<String>, bool) {
    match data {
        DataAttribute::Unspec => (field, Some("unspecified".into()), true),
        DataAttribute::Value(bytes) => {
            let shown = bytes
                .iter()
                .take(32)
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let text = if bytes.len() > 32 {
                format!("hex:{shown}…;len={}", bytes.len())
            } else {
                format!("hex:{shown}")
            };
            (field, Some(text), bytes.len() <= 32)
        }
        DataAttribute::Verdict(attributes) => (
            field,
            Some(format!("verdict_attributes={}", attributes.len())),
            false,
        ),
        DataAttribute::Other(_) => (field, None, false),
        _ => (field, None, false),
    }
}

fn push_expr_attribute(
    attributes: &mut Vec<ExpressionAttributeProjection>,
    kind: u16,
    field: &str,
    value: Option<String>,
    recognized: bool,
) -> bool {
    if attributes.len() >= MAX_EXPRESSION_ATTRIBUTES {
        return false;
    }
    attributes.push(ExpressionAttributeProjection {
        kind,
        field: field.to_owned(),
        value,
        recognized,
    });
    true
}

fn bounded_text(value: &str, maximum: usize) -> (String, bool) {
    let bounded: String = value.chars().take(maximum).collect();
    let complete = bounded.len() == value.len();
    (bounded, complete)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_core::{DefaultNla, Emitable};

    const KNOWN: &[u8] = include_bytes!("../fixtures/known_rule.bin");
    const UNKNOWN_EXPRESSION: &[u8] = include_bytes!("../fixtures/unknown_expression.bin");
    const UNKNOWN_ATTRIBUTE: &[u8] = include_bytes!("../fixtures/unknown_attribute.bin");
    const TRUNCATED: &[u8] = include_bytes!("../fixtures/truncated_message.bin");

    fn done_message(sequence: u32, status: i32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(20);
        bytes.extend_from_slice(&20_u32.to_ne_bytes());
        bytes.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        bytes.extend_from_slice(&0_u16.to_ne_bytes());
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&0_u32.to_ne_bytes());
        bytes.extend_from_slice(&status.to_ne_bytes());
        bytes
    }

    fn prepare_multipart(mut frame: Vec<u8>, sequence: u32) -> Vec<u8> {
        frame[6..8].copy_from_slice(&NLM_F_MULTIPART.to_ne_bytes());
        frame[8..12].copy_from_slice(&sequence.to_ne_bytes());
        frame
    }

    #[test]
    fn known_rule_retains_raw_bytes_order_and_wide_handle() {
        let snapshot = decode_datagram(KNOWN).unwrap();
        assert_eq!(snapshot.raw_datagram, KNOWN);
        assert_eq!(snapshot.messages.len(), 1);
        let message = &snapshot.messages[0];
        assert_eq!(message.order, 0);
        assert_eq!(message.original_frame, KNOWN);
        assert_eq!(message.projection.handle, Some(4_294_967_297));
        assert_eq!(message.projection.table.as_deref(), Some("demo"));
        assert_eq!(message.projection.chain.as_deref(), Some("input"));
        assert_eq!(message.projection.expressions, ["meta"]);
        assert_eq!(message.projection.expression_details.len(), 1);
        assert_eq!(message.projection.expression_details[0].name, "meta");
        assert!(message.projection.expression_details[0].decoded);
        assert!(
            !message.projection.expression_details[0]
                .attributes
                .is_empty()
        );
        assert!(!message.projection.opaque);
        assert!(!message.projection.editable);
    }

    #[test]
    fn typed_expression_projection_is_bounded_and_keeps_duplicates_in_order() {
        let expression = Expressions::Cmp(vec![
            Cmp::Op(Operator::Equal),
            Cmp::Op(Operator::NotEqual),
            Cmp::Data(DataAttribute::Value(vec![0x41; 40])),
        ]);
        let projection = project_expression("cmp".into(), &expression);

        assert_eq!(projection.attributes.len(), 3);
        assert_eq!(projection.attributes[0].value.as_deref(), Some("Equal"));
        assert_eq!(projection.attributes[1].value.as_deref(), Some("NotEqual"));
        assert_eq!(projection.attributes[0].kind, projection.attributes[1].kind);
        assert!(projection.attributes[0].recognized);
        assert!(projection.attributes[1].recognized);
        assert!(!projection.attributes[2].recognized);
        assert!(
            projection.attributes[2]
                .value
                .as_deref()
                .is_some_and(|value| value.len() < 80 && value.ends_with("len=40"))
        );
        assert!(!projection.decoded);
    }

    #[test]
    fn notrack_is_decoded_only_with_its_empty_kernel_attribute_list() {
        let expression = Expressions::Other {
            expression_type: "notrack".into(),
            attributes: vec![],
        };
        let notrack = project_expression("notrack".into(), &expression);
        assert!(notrack.decoded);
        assert!(notrack.attributes.is_empty());

        let unexpected = Expressions::Other {
            expression_type: "notrack".into(),
            attributes: vec![DefaultNla::new(9, vec![0xaa])],
        };
        let partial = project_expression("notrack".into(), &unexpected);
        assert!(!partial.decoded);
        assert_eq!(partial.attributes.len(), 1);
        assert_eq!(partial.attributes[0].kind, 9);
        assert_eq!(partial.attributes[0].field, "unknown");
        assert!(!partial.attributes[0].recognized);

        let unknown_empty = Expressions::Other {
            expression_type: "future-expression".into(),
            attributes: vec![],
        };
        assert!(!project_expression("future-expression".into(), &unknown_empty).decoded);
        assert!(!project_expression("unknown".into(), &Expressions::Unknown(vec![])).decoded);
    }

    #[test]
    fn typed_meta_payload_and_lookup_attributes_are_projected_without_wire_values() {
        let meta = project_expression(
            "meta".into(),
            &Expressions::Meta(vec![Meta::Key(MetaKey::Iifname)]),
        );
        assert!(meta.decoded);
        assert_eq!(meta.attributes[0].field, "key");
        assert_eq!(meta.attributes[0].value.as_deref(), Some("Iifname"));

        let lookup = project_expression(
            "lookup".into(),
            &Expressions::Lookup(vec![Lookup::Set("trusted".into())]),
        );
        assert!(lookup.decoded);
        assert_eq!(lookup.attributes[0].value.as_deref(), Some("trusted"));

        let payload = project_expression(
            "payload".into(),
            &Expressions::Payload(vec![
                Payload::DestinationRegister(Register::Reg32_00),
                Payload::Base(1),
                Payload::Offset(12),
                Payload::Len(2),
            ]),
        );
        assert!(payload.decoded);
        assert_eq!(payload.attributes.len(), 4);
        assert_eq!(payload.attributes[2].value.as_deref(), Some("12"));
        assert_eq!(
            payload.attributes[1].value.as_deref(),
            Some("network_header")
        );
    }

    #[test]
    fn payload_projection_validates_register_windows_modes_and_checksum_selectors() {
        let valid_sctp = project_expression(
            "payload".into(),
            &Expressions::Payload(vec![
                Payload::SourceRegister(Register::Reg1),
                Payload::Base(2),
                Payload::Offset(0),
                Payload::Len(12),
                Payload::CsumType(netlink_packet_netfilter::nftables::ChecksumType::Sctp),
                Payload::CsumOffset(8),
                Payload::CsumFlags(
                    netlink_packet_netfilter::nftables::ChecksumFlags::L4PseudoHeader,
                ),
            ]),
        );
        assert!(valid_sctp.decoded);

        let last_reg32_window = project_expression(
            "payload".into(),
            &Expressions::Payload(vec![
                Payload::DestinationRegister(Register::Reg32_15),
                Payload::Base(1),
                Payload::Offset(0),
                Payload::Len(4),
            ]),
        );
        assert!(last_reg32_window.decoded);

        for invalid in [
            vec![
                Payload::DestinationRegister(Register::Reg32_15),
                Payload::Base(1),
                Payload::Offset(0),
                Payload::Len(5),
            ],
            vec![
                Payload::DestinationRegister(Register::Verdict),
                Payload::Base(1),
                Payload::Offset(0),
                Payload::Len(4),
            ],
            vec![
                Payload::DestinationRegister(Register::Reg1),
                Payload::SourceRegister(Register::Reg2),
                Payload::Base(1),
                Payload::Offset(0),
                Payload::Len(4),
            ],
            vec![
                Payload::SourceRegister(Register::Reg1),
                Payload::Base(1),
                Payload::Offset(0),
                Payload::Len(4),
                Payload::CsumType(netlink_packet_netfilter::nftables::ChecksumType::Sctp),
                Payload::CsumOffset(0),
            ],
            vec![
                Payload::DestinationRegister(Register::Reg1),
                Payload::Base(9),
                Payload::Offset(0),
                Payload::Len(4),
            ],
        ] {
            assert!(
                !project_expression("payload".into(), &Expressions::Payload(invalid)).decoded,
                "invalid payload projection must remain opaque/partial"
            );
        }
    }

    #[test]
    fn counter_expression_keeps_wide_native_values_and_requires_complete_pair() {
        let expression = Expressions::Other {
            expression_type: "counter".into(),
            attributes: vec![
                DefaultNla::new(1, 0x1_0000_0001_u64.to_ne_bytes().to_vec()),
                DefaultNla::new(2, 0x2_0000_0002_u64.to_ne_bytes().to_vec()),
            ],
        };
        let projection = project_expression("counter".into(), &expression);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "bytes");
        assert_eq!(
            projection.attributes[0].value.as_deref(),
            Some("4294967297")
        );
        assert_eq!(projection.attributes[1].field, "packets");
        assert_eq!(
            projection.attributes[1].value.as_deref(),
            Some("8589934594")
        );

        let incomplete = project_expression(
            "counter".into(),
            &Expressions::Other {
                expression_type: "counter".into(),
                attributes: vec![DefaultNla::new(1, 0_u64.to_ne_bytes().to_vec())],
            },
        );
        assert!(!incomplete.decoded);
        assert_eq!(incomplete.attributes.len(), 1);
        assert_eq!(incomplete.attributes[0].value.as_deref(), Some("0"));
    }

    #[test]
    fn nat_expression_projects_register_syntax_and_rejects_unknown_or_duplicate_fields() {
        let expression = Expressions::Other {
            expression_type: "nat".into(),
            attributes: vec![
                DefaultNla::new(1, 0_u32.to_ne_bytes().to_vec()),
                DefaultNla::new(2, 2_u32.to_ne_bytes().to_vec()),
                DefaultNla::new(3, 1_u32.to_ne_bytes().to_vec()),
                DefaultNla::new(5, 2_u32.to_ne_bytes().to_vec()),
                DefaultNla::new(7, 3_u32.to_ne_bytes().to_vec()),
            ],
        };
        let projection = project_expression("nat".into(), &expression);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "type");
        assert_eq!(projection.attributes[0].value.as_deref(), Some("snat (0)"));
        assert_eq!(projection.attributes[1].value.as_deref(), Some("ipv4 (2)"));
        assert_eq!(projection.attributes[2].value.as_deref(), Some("Reg1 (1)"));
        assert_eq!(
            projection.attributes[4].value.as_deref(),
            Some("0x00000003")
        );

        let duplicate_and_unknown = project_expression(
            "nat".into(),
            &Expressions::Other {
                expression_type: "nat".into(),
                attributes: vec![
                    DefaultNla::new(1, 1_u32.to_ne_bytes().to_vec()),
                    DefaultNla::new(1, 0_u32.to_ne_bytes().to_vec()),
                    DefaultNla::new(2, 10_u32.to_ne_bytes().to_vec()),
                    DefaultNla::new(99, vec![0xde, 0xad]),
                ],
            },
        );
        assert!(!duplicate_and_unknown.decoded);
        assert_eq!(duplicate_and_unknown.attributes.len(), 4);
        assert!(!duplicate_and_unknown.attributes[1].recognized);
        assert_eq!(duplicate_and_unknown.attributes[3].field, "unknown");
        assert_eq!(duplicate_and_unknown.attributes[3].value, None);
    }

    #[test]
    fn reject_expression_projects_kernel_types_codes_and_network_order() {
        let expression = Expressions::Other {
            expression_type: "reject".into(),
            attributes: vec![
                DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 2_u32.to_be_bytes().to_vec()),
                DefaultNla::new(2, vec![3]),
            ],
        };
        let projection = project_expression("reject".into(), &expression);
        assert!(projection.decoded);
        assert_eq!(projection.attributes.len(), 2);
        assert_eq!(projection.attributes[0].field, "reject_type");
        assert_eq!(
            projection.attributes[0].value.as_deref(),
            Some("icmpx_unreachable (2)")
        );
        assert_eq!(projection.attributes[1].field, "icmp_code");
        assert_eq!(projection.attributes[1].value.as_deref(), Some("3"));

        let tcp_reset = project_expression(
            "reject".into(),
            &Expressions::Other {
                expression_type: "reject".into(),
                attributes: vec![DefaultNla::new(
                    1 | NLA_F_NET_BYTEORDER,
                    1_u32.to_be_bytes().to_vec(),
                )],
            },
        );
        assert!(tcp_reset.decoded);
        assert_eq!(
            tcp_reset.attributes[0].value.as_deref(),
            Some("tcp_reset (1)")
        );

        let icmp = project_expression(
            "reject".into(),
            &Expressions::Other {
                expression_type: "reject".into(),
                attributes: vec![
                    DefaultNla::new(2, vec![13]),
                    DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 0_u32.to_be_bytes().to_vec()),
                ],
            },
        );
        assert!(icmp.decoded);
        assert_eq!(icmp.attributes[0].field, "icmp_code");
        assert_eq!(icmp.attributes[1].field, "reject_type");

        let mut wire = vec![0; expression.buffer_len()];
        expression.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("reject".into())).unwrap();
        assert_eq!(project_expression("reject".into(), &parsed), projection);
    }

    #[test]
    fn reject_expression_unknown_duplicate_and_malformed_fields_stay_partial() {
        let valid_type = || DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 0_u32.to_be_bytes().to_vec());
        let project = |attributes| {
            project_expression(
                "reject".into(),
                &Expressions::Other {
                    expression_type: "reject".into(),
                    attributes,
                },
            )
        };

        let missing_code = project(vec![valid_type()]);
        assert!(!missing_code.decoded);

        let unknown_type = project(vec![DefaultNla::new(
            1 | NLA_F_NET_BYTEORDER,
            77_u32.to_be_bytes().to_vec(),
        )]);
        assert!(!unknown_type.decoded);
        assert_eq!(
            unknown_type.attributes[0].value.as_deref(),
            Some("unknown (77)")
        );

        let missing_byte_order = project(vec![DefaultNla::new(1, 0_u32.to_ne_bytes().to_vec())]);
        assert!(!missing_byte_order.decoded);
        assert!(!missing_byte_order.attributes[0].recognized);

        let malformed_width = project(vec![DefaultNla::new(1 | NLA_F_NET_BYTEORDER, vec![0; 3])]);
        assert!(!malformed_width.decoded);
        assert_eq!(malformed_width.attributes[0].value, None);

        let malformed_code = project(vec![valid_type(), DefaultNla::new(2, vec![3, 4])]);
        assert!(!malformed_code.decoded);
        assert!(!malformed_code.attributes[1].recognized);

        let duplicate = project(vec![
            valid_type(),
            DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 2_u32.to_be_bytes().to_vec()),
            DefaultNla::new(2, vec![0]),
        ]);
        assert!(!duplicate.decoded);
        assert!(!duplicate.attributes[1].recognized);

        let unknown = project(vec![
            valid_type(),
            DefaultNla::new(2, vec![0]),
            DefaultNla::new(99, vec![0xde, 0xad]),
        ]);
        assert!(!unknown.decoded);
        assert_eq!(unknown.attributes[2].field, "unknown");
        assert_eq!(unknown.attributes[2].value, None);

        let unexpected_tcp_code = project(vec![
            DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 1_u32.to_be_bytes().to_vec()),
            DefaultNla::new(2, vec![0]),
        ]);
        assert!(!unexpected_tcp_code.decoded);
        assert!(!unexpected_tcp_code.attributes[1].recognized);
    }

    #[test]
    fn log_expression_projects_syslog_and_nflog_modes_in_source_order() {
        let syslog = Expressions::Other {
            expression_type: "log".into(),
            attributes: vec![
                DefaultNla::new(2, b"LSG fixture: \0".to_vec()),
                DefaultNla::new(5 | NLA_F_NET_BYTEORDER, 6_u32.to_be_bytes().to_vec()),
                DefaultNla::new(6 | NLA_F_NET_BYTEORDER, 0x25_u32.to_be_bytes().to_vec()),
            ],
        };
        let projection = project_expression("log".into(), &syslog);
        assert!(projection.decoded);
        assert_eq!(
            projection
                .attributes
                .iter()
                .map(|attribute| attribute.field.as_str())
                .collect::<Vec<_>>(),
            ["prefix", "level", "flags"]
        );
        assert_eq!(
            projection.attributes[0].value.as_deref(),
            Some("LSG fixture: ")
        );
        assert_eq!(projection.attributes[1].value.as_deref(), Some("info (6)"));
        assert_eq!(
            projection.attributes[2].value.as_deref(),
            Some("0x00000025")
        );

        let nflog = Expressions::Other {
            expression_type: "log".into(),
            attributes: vec![
                DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 0x1234_u16.to_be_bytes().to_vec()),
                DefaultNla::new(3 | NLA_F_NET_BYTEORDER, 4096_u32.to_be_bytes().to_vec()),
                DefaultNla::new(4 | NLA_F_NET_BYTEORDER, 64_u16.to_be_bytes().to_vec()),
            ],
        };
        let projection = project_expression("log".into(), &nflog);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].value.as_deref(), Some("4660"));
        assert_eq!(projection.attributes[1].value.as_deref(), Some("4096"));
        assert_eq!(projection.attributes[2].value.as_deref(), Some("64"));

        let mut wire = vec![0; syslog.buffer_len()];
        syslog.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("log".into())).unwrap();
        assert_eq!(
            project_expression("log".into(), &parsed),
            projection_for_log_source_order()
        );
    }

    fn projection_for_log_source_order() -> ExpressionProjection {
        project_expression(
            "log".into(),
            &Expressions::Other {
                expression_type: "log".into(),
                attributes: vec![
                    DefaultNla::new(2, b"LSG fixture: \0".to_vec()),
                    DefaultNla::new(5 | NLA_F_NET_BYTEORDER, 6_u32.to_be_bytes().to_vec()),
                    DefaultNla::new(6 | NLA_F_NET_BYTEORDER, 0x25_u32.to_be_bytes().to_vec()),
                ],
            },
        )
    }

    #[test]
    fn log_expression_rejects_unknown_duplicate_malformed_and_conflicting_fields() {
        let project = |attributes| {
            project_expression(
                "log".into(),
                &Expressions::Other {
                    expression_type: "log".into(),
                    attributes,
                },
            )
        };
        let level = || DefaultNla::new(5 | NLA_F_NET_BYTEORDER, 4_u32.to_be_bytes().to_vec());

        let duplicate = project(vec![level(), level()]);
        assert!(!duplicate.decoded);
        assert!(!duplicate.attributes[1].recognized);

        let unknown = project(vec![level(), DefaultNla::new(99, vec![0xaa])]);
        assert!(!unknown.decoded);
        assert_eq!(unknown.attributes[1].field, "unknown");
        assert_eq!(unknown.attributes[1].value, None);

        let wrong_byte_order = project(vec![DefaultNla::new(5, 4_u32.to_ne_bytes().to_vec())]);
        assert!(!wrong_byte_order.decoded);
        assert!(!wrong_byte_order.attributes[0].recognized);

        let unknown_level = project(vec![DefaultNla::new(
            5 | NLA_F_NET_BYTEORDER,
            99_u32.to_be_bytes().to_vec(),
        )]);
        assert!(!unknown_level.decoded);
        assert_eq!(
            unknown_level.attributes[0].value.as_deref(),
            Some("unknown (99)")
        );

        let unsupported_flags = project(vec![
            level(),
            DefaultNla::new(6 | NLA_F_NET_BYTEORDER, 0x10_u32.to_be_bytes().to_vec()),
        ]);
        assert!(!unsupported_flags.decoded);
        assert!(!unsupported_flags.attributes[1].recognized);

        let malformed_prefix = project(vec![DefaultNla::new(2, b"missing nul".to_vec()), level()]);
        assert!(!malformed_prefix.decoded);
        assert!(!malformed_prefix.attributes[0].recognized);

        for prefix in [
            b"embedded\0nul\0".to_vec(),
            vec![b'a'; 128],
            vec![0xff, 0],
            b"control\n\0".to_vec(),
        ] {
            let invalid_prefix = project(vec![DefaultNla::new(2, prefix), level()]);
            assert!(!invalid_prefix.decoded);
            assert!(!invalid_prefix.attributes[0].recognized);
            assert_eq!(invalid_prefix.attributes[0].value, None);
        }

        let malformed_group = project(vec![DefaultNla::new(1 | NLA_F_NET_BYTEORDER, vec![1])]);
        assert!(!malformed_group.decoded);
        assert!(!malformed_group.attributes[0].recognized);

        let group_with_log_flags = project(vec![
            DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 1_u16.to_be_bytes().to_vec()),
            DefaultNla::new(6 | NLA_F_NET_BYTEORDER, 1_u32.to_be_bytes().to_vec()),
        ]);
        assert!(!group_with_log_flags.decoded);
        assert!(!group_with_log_flags.attributes[1].recognized);

        let conflicting_modes = project(vec![
            DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 1_u16.to_be_bytes().to_vec()),
            level(),
        ]);
        assert!(!conflicting_modes.decoded);
        assert!(
            conflicting_modes
                .attributes
                .iter()
                .all(|attribute| !attribute.recognized)
        );

        let queue_field_in_syslog = project(vec![
            level(),
            DefaultNla::new(4 | NLA_F_NET_BYTEORDER, 1_u16.to_be_bytes().to_vec()),
        ]);
        assert!(!queue_field_in_syslog.decoded);
        assert!(!queue_field_in_syslog.attributes[1].recognized);

        let missing_mode = project(vec![]);
        assert!(!missing_mode.decoded);
    }

    #[test]
    fn queue_expression_projects_constant_and_register_modes_in_order() {
        let constant = Expressions::Other {
            expression_type: "queue".into(),
            attributes: vec![
                DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 42_u16.to_be_bytes().to_vec()),
                DefaultNla::new(2 | NLA_F_NET_BYTEORDER, 3_u16.to_be_bytes().to_vec()),
                DefaultNla::new(3 | NLA_F_NET_BYTEORDER, 1_u16.to_be_bytes().to_vec()),
            ],
        };
        let projection = project_expression("queue".into(), &constant);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "queue_number");
        assert_eq!(projection.attributes[0].value.as_deref(), Some("42"));
        assert_eq!(projection.attributes[1].value.as_deref(), Some("3"));
        assert_eq!(
            projection.attributes[2].value.as_deref(),
            Some("0x0001 (bypass)")
        );

        let register = Expressions::Other {
            expression_type: "queue".into(),
            attributes: vec![
                DefaultNla::new(4 | NLA_F_NET_BYTEORDER, 1_u32.to_be_bytes().to_vec()),
                DefaultNla::new(3 | NLA_F_NET_BYTEORDER, 0_u16.to_be_bytes().to_vec()),
            ],
        };
        let projection = project_expression("queue".into(), &register);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "queue_number_register");
        assert_eq!(projection.attributes[0].value.as_deref(), Some("Reg1 (1)"));
        assert_eq!(
            projection.attributes[1].value.as_deref(),
            Some("0x0000 (none)")
        );

        let mut wire = vec![0; constant.buffer_len()];
        constant.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("queue".into())).unwrap();
        assert!(project_expression("queue".into(), &parsed).decoded);
    }

    #[test]
    fn queue_expression_rejects_unknown_duplicate_malformed_and_invalid_modes() {
        let project = |attributes| {
            project_expression(
                "queue".into(),
                &Expressions::Other {
                    expression_type: "queue".into(),
                    attributes,
                },
            )
        };
        let be16 = |kind: u16, value: u16| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let duplicate = project(vec![
            be16(1, 4_u16),
            be16(1, 5_u16),
            be16(2, 1_u16),
            be16(3, 0_u16),
        ]);
        assert!(!duplicate.decoded);
        assert!(!duplicate.attributes[1].recognized);

        let unknown = project(vec![
            be16(1, 4_u16),
            be16(2, 1_u16),
            be16(3, 0_u16),
            DefaultNla::new(99, vec![1]),
        ]);
        assert!(!unknown.decoded);
        assert!(!unknown.attributes[3].recognized);

        let wrong_byte_order = project(vec![
            DefaultNla::new(1, 4_u16.to_ne_bytes().to_vec()),
            be16(2, 1_u16),
            be16(3, 0_u16),
        ]);
        assert!(!wrong_byte_order.decoded);
        assert!(!wrong_byte_order.attributes[0].recognized);

        let invalid_total = project(vec![be16(1, u16::MAX), be16(2, 2_u16), be16(3, 0_u16)]);
        assert!(!invalid_total.decoded);
        assert!(!invalid_total.attributes[0].recognized);
        assert!(!invalid_total.attributes[1].recognized);

        let zero_total = project(vec![be16(1, 0_u16), be16(2, 0_u16), be16(3, 0_u16)]);
        assert!(!zero_total.decoded);

        let register_with_cpu_fanout = project(vec![
            DefaultNla::new(4 | NLA_F_NET_BYTEORDER, 1_u32.to_be_bytes().to_vec()),
            be16(3, 2_u16),
        ]);
        assert!(!register_with_cpu_fanout.decoded);
        assert!(!register_with_cpu_fanout.attributes[1].recognized);

        let unsupported_flags = project(vec![be16(1, 4_u16), be16(2, 1_u16), be16(3, 4_u16)]);
        assert!(!unsupported_flags.decoded);
        assert!(!unsupported_flags.attributes[2].recognized);

        let malformed_register = project(vec![
            DefaultNla::new(4 | NLA_F_NET_BYTEORDER, vec![0, 0, 0]),
            be16(3, 0_u16),
        ]);
        assert!(!malformed_register.decoded);
        assert!(!malformed_register.attributes[0].recognized);

        let unknown_register = project(vec![
            DefaultNla::new(4 | NLA_F_NET_BYTEORDER, 99_u32.to_be_bytes().to_vec()),
            be16(3, 0_u16),
        ]);
        assert!(!unknown_register.decoded);
        assert!(!unknown_register.attributes[0].recognized);

        let both_modes = project(vec![
            be16(1, 4_u16),
            be16(2, 1_u16),
            be16(3, 0_u16),
            DefaultNla::new(4 | NLA_F_NET_BYTEORDER, 1_u32.to_be_bytes().to_vec()),
        ]);
        assert!(!both_modes.decoded);
        assert!(!both_modes.attributes[0].recognized);
        assert!(!both_modes.attributes[1].recognized);
        assert!(both_modes.attributes[2].recognized);
        assert!(!both_modes.attributes[3].recognized);

        let missing_flags = project(vec![be16(1, 4_u16), be16(2, 1_u16)]);
        assert!(!missing_flags.decoded);
    }

    #[test]
    fn conntrack_expression_projects_get_set_keys_and_directional_registers() {
        let get = Expressions::Other {
            expression_type: "ct".into(),
            attributes: vec![
                DefaultNla::new(2 | NLA_F_NET_BYTEORDER, 21_u32.to_be_bytes().to_vec()),
                DefaultNla::new(3, vec![1]),
                DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 2_u32.to_be_bytes().to_vec()),
            ],
        };
        let projection = project_expression("ct".into(), &get);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "key");
        assert_eq!(
            projection.attributes[0].value.as_deref(),
            Some("src_ip6 (21)")
        );
        assert_eq!(projection.attributes[1].value.as_deref(), Some("reply (1)"));
        assert_eq!(projection.attributes[2].field, "destination_register");
        assert_eq!(projection.attributes[2].value.as_deref(), Some("Reg2 (2)"));

        let set_mark = Expressions::Other {
            expression_type: "ct".into(),
            attributes: vec![
                DefaultNla::new(4 | NLA_F_NET_BYTEORDER, 1_u32.to_be_bytes().to_vec()),
                DefaultNla::new(2 | NLA_F_NET_BYTEORDER, 3_u32.to_be_bytes().to_vec()),
            ],
        };
        let projection = project_expression("ct".into(), &set_mark);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "source_register");
        assert_eq!(projection.attributes[1].value.as_deref(), Some("mark (3)"));

        let set_zone = Expressions::Other {
            expression_type: "ct".into(),
            attributes: vec![
                DefaultNla::new(2 | NLA_F_NET_BYTEORDER, 17_u32.to_be_bytes().to_vec()),
                DefaultNla::new(3, vec![0]),
                DefaultNla::new(4 | NLA_F_NET_BYTEORDER, 1_u32.to_be_bytes().to_vec()),
            ],
        };
        assert!(project_expression("ct".into(), &set_zone).decoded);

        let mut wire = vec![0; get.buffer_len()];
        get.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("ct".into())).unwrap();
        assert_eq!(
            project_expression("ct".into(), &parsed),
            project_expression("ct".into(), &get)
        );
    }

    #[test]
    fn conntrack_expression_rejects_unknown_duplicate_malformed_and_incompatible_fields() {
        let project = |attributes| {
            project_expression(
                "ct".into(),
                &Expressions::Other {
                    expression_type: "ct".into(),
                    attributes,
                },
            )
        };
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let valid_get = || vec![be32(1, 1), be32(2, 0)];

        let unknown_key = project(vec![be32(1, 1), be32(2, 99)]);
        assert!(!unknown_key.decoded);
        assert_eq!(
            unknown_key.attributes[1].value.as_deref(),
            Some("unknown (99)")
        );
        assert!(!unknown_key.attributes[1].recognized);

        let unsupported_get_key = project(vec![be32(1, 1), be32(2, 18)]);
        assert!(!unsupported_get_key.decoded);
        assert_eq!(
            unsupported_get_key.attributes[1].value.as_deref(),
            Some("eventmask (18)")
        );

        let missing_required_direction = project(vec![be32(1, 1), be32(2, 19)]);
        assert!(!missing_required_direction.decoded);
        assert!(!missing_required_direction.attributes[1].recognized);

        let forbidden_direction =
            project(vec![be32(1, 1), be32(2, 0), DefaultNla::new(3, vec![0])]);
        assert!(!forbidden_direction.decoded);
        assert!(!forbidden_direction.attributes[1].recognized);
        assert!(!forbidden_direction.attributes[2].recognized);

        let invalid_direction = project(vec![be32(1, 1), be32(2, 8), DefaultNla::new(3, vec![2])]);
        assert!(!invalid_direction.decoded);
        assert!(!invalid_direction.attributes[2].recognized);

        let duplicate_key = project(vec![be32(1, 1), be32(2, 0), be32(2, 1)]);
        assert!(!duplicate_key.decoded);
        assert!(!duplicate_key.attributes[2].recognized);

        let malformed_register = project(vec![
            DefaultNla::new(1 | NLA_F_NET_BYTEORDER, vec![0, 0, 0]),
            be32(2, 0),
        ]);
        assert!(!malformed_register.decoded);
        assert!(!malformed_register.attributes[0].recognized);

        let both_register_modes = project(vec![be32(1, 1), be32(2, 0), be32(4, 2)]);
        assert!(!both_register_modes.decoded);
        assert!(!both_register_modes.attributes[0].recognized);
        assert!(!both_register_modes.attributes[2].recognized);

        let invalid_set_key = project(vec![be32(4, 1), be32(2, 5)]);
        assert!(!invalid_set_key.decoded);

        let missing_key = project(vec![be32(1, 1)]);
        assert!(!missing_key.decoded);
        let missing_register = project(vec![be32(2, 0)]);
        assert!(!missing_register.decoded);

        assert!(project(valid_get()).decoded);
    }

    #[test]
    fn object_reference_expression_projects_immediate_and_set_modes() {
        let immediate = Expressions::Other {
            expression_type: "objref".into(),
            attributes: vec![
                DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 1_u32.to_be_bytes().to_vec()),
                DefaultNla::new(2, b"counter_main\0".to_vec()),
            ],
        };
        let projection = project_expression("objref".into(), &immediate);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "object_type");
        assert_eq!(
            projection.attributes[0].value.as_deref(),
            Some("counter (1)")
        );
        assert_eq!(projection.attributes[1].field, "object_name");
        assert_eq!(
            projection.attributes[1].value.as_deref(),
            Some("counter_main")
        );

        let mut wire = vec![0; immediate.buffer_len()];
        immediate.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("objref".into())).unwrap();
        assert_eq!(project_expression("objref".into(), &parsed), projection);

        let object_map = Expressions::Other {
            expression_type: "objref".into(),
            attributes: vec![
                DefaultNla::new(3 | NLA_F_NET_BYTEORDER, 8_u32.to_be_bytes().to_vec()),
                DefaultNla::new(4, b"object_map\0".to_vec()),
            ],
        };
        let projection = project_expression("objref".into(), &object_map);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "source_register");
        assert_eq!(projection.attributes[1].field, "set_name");
        assert_eq!(
            projection.attributes[1].value.as_deref(),
            Some("object_map")
        );
    }

    #[test]
    fn object_reference_expression_rejects_unknown_duplicate_malformed_and_mixed_fields() {
        let project = |attributes| {
            project_expression(
                "objref".into(),
                &Expressions::Other {
                    expression_type: "objref".into(),
                    attributes,
                },
            )
        };
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let name = || DefaultNla::new(2, b"counter_main\0".to_vec());

        let unknown_type = project(vec![be32(1, 99), name()]);
        assert!(!unknown_type.decoded);
        assert_eq!(
            unknown_type.attributes[0].value.as_deref(),
            Some("unknown (99)")
        );
        assert!(!unknown_type.attributes[0].recognized);

        let duplicate_name = project(vec![be32(1, 1), name(), name()]);
        assert!(!duplicate_name.decoded);
        assert!(!duplicate_name.attributes[2].recognized);

        let missing_type = project(vec![name()]);
        assert!(!missing_type.decoded);
        assert!(!missing_type.attributes[0].recognized);

        let malformed_name = project(vec![
            be32(1, 1),
            DefaultNla::new(2, b"unterminated".to_vec()),
        ]);
        assert!(!malformed_name.decoded);
        assert!(!malformed_name.attributes[1].recognized);

        let wrong_type_byte_order = project(vec![
            DefaultNla::new(1, 1_u32.to_ne_bytes().to_vec()),
            name(),
        ]);
        assert!(!wrong_type_byte_order.decoded);
        assert!(!wrong_type_byte_order.attributes[0].recognized);

        let unknown_attribute = project(vec![be32(1, 1), name(), DefaultNla::new(99, vec![1])]);
        assert!(!unknown_attribute.decoded);
        assert!(!unknown_attribute.attributes[2].recognized);

        let transaction_set_id = project(vec![
            be32(3, 1),
            DefaultNla::new(4, b"object_map\0".to_vec()),
            DefaultNla::new(5, 7_u32.to_ne_bytes().to_vec()),
        ]);
        assert!(!transaction_set_id.decoded);
        assert!(!transaction_set_id.attributes[2].recognized);

        let mixed_modes = project(vec![
            be32(1, 1),
            name(),
            be32(3, 1),
            DefaultNla::new(4, b"object_map\0".to_vec()),
        ]);
        assert!(!mixed_modes.decoded);
        assert!(
            mixed_modes
                .attributes
                .iter()
                .all(|attribute| !attribute.recognized)
        );
    }

    #[test]
    fn fib_expression_projects_register_result_and_lookup_flags() {
        let expression = Expressions::Other {
            expression_type: "fib".into(),
            attributes: vec![
                DefaultNla::new(1 | NLA_F_NET_BYTEORDER, 1_u32.to_be_bytes().to_vec()),
                DefaultNla::new(2 | NLA_F_NET_BYTEORDER, 2_u32.to_be_bytes().to_vec()),
                DefaultNla::new(3 | NLA_F_NET_BYTEORDER, 6_u32.to_be_bytes().to_vec()),
            ],
        };
        let projection = project_expression("fib".into(), &expression);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "destination_register");
        assert_eq!(projection.attributes[0].value.as_deref(), Some("Reg1 (1)"));
        assert_eq!(projection.attributes[1].field, "result");
        assert_eq!(
            projection.attributes[1].value.as_deref(),
            Some("oifname (2)")
        );
        assert_eq!(projection.attributes[2].field, "flags");
        assert_eq!(
            projection.attributes[2].value.as_deref(),
            Some("0x00000006 (daddr,mark)")
        );

        let mut wire = vec![0; expression.buffer_len()];
        expression.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("fib".into())).unwrap();
        assert_eq!(project_expression("fib".into(), &parsed), projection);
    }

    #[test]
    fn fib_expression_rejects_unknown_duplicate_invalid_and_malformed_fields() {
        let project = |attributes| {
            project_expression(
                "fib".into(),
                &Expressions::Other {
                    expression_type: "fib".into(),
                    attributes,
                },
            )
        };
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let valid = |result: u32, flags: u32| vec![be32(1, 1), be32(2, result), be32(3, flags)];

        let unknown_result = project(valid(99, 2));
        assert!(!unknown_result.decoded);
        assert_eq!(
            unknown_result.attributes[1].value.as_deref(),
            Some("unknown (99)")
        );
        assert!(!unknown_result.attributes[1].recognized);

        let unknown_attribute = project(vec![
            be32(1, 1),
            be32(2, 2),
            be32(3, 2),
            DefaultNla::new(99, vec![1]),
        ]);
        assert!(!unknown_attribute.decoded);
        assert!(!unknown_attribute.attributes[3].recognized);

        let duplicate_flags = project(vec![be32(1, 1), be32(2, 2), be32(3, 2), be32(3, 4)]);
        assert!(!duplicate_flags.decoded);
        assert!(!duplicate_flags.attributes[3].recognized);

        let wrong_byte_order = project(vec![
            be32(1, 1),
            be32(2, 2),
            DefaultNla::new(3, 2_u32.to_ne_bytes().to_vec()),
        ]);
        assert!(!wrong_byte_order.decoded);
        assert!(!wrong_byte_order.attributes[2].recognized);

        let malformed_register = project(vec![
            DefaultNla::new(1 | NLA_F_NET_BYTEORDER, vec![0, 0, 0]),
            be32(2, 2),
            be32(3, 2),
        ]);
        assert!(!malformed_register.decoded);
        assert!(!malformed_register.attributes[0].recognized);

        for flags in [0, 4, 3, 26, 0x42] {
            let invalid_flags = project(valid(2, flags));
            assert!(!invalid_flags.decoded, "flags {flags:#x} must be rejected");
            assert!(!invalid_flags.attributes[2].recognized);
        }

        let result_conflict = project(valid(1, 2 | 16));
        assert!(!result_conflict.decoded);
        assert!(!result_conflict.attributes[1].recognized);
        assert!(!result_conflict.attributes[2].recognized);

        let missing = project(vec![be32(1, 1), be32(2, 2)]);
        assert!(!missing.decoded);
    }

    #[test]
    fn limit_and_quota_expressions_preserve_kernel_fields_order_padding_and_wide_values() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let be64 = |kind: u16, value: u64| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let limit = Expressions::Other {
            expression_type: "limit".into(),
            attributes: vec![
                DefaultNla::new(6, vec![]),
                be64(1, 4_294_967_297),
                DefaultNla::new(6, vec![]),
                be64(2, 60),
                be32(3, 5),
                be32(4, 1),
                be32(5, 1),
            ],
        };
        let projection = project_expression("limit".into(), &limit);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[1].field, "rate");
        assert_eq!(
            projection.attributes[1].value.as_deref(),
            Some("4294967297")
        );
        assert_eq!(projection.attributes[3].field, "unit_seconds");
        assert_eq!(projection.attributes[4].value.as_deref(), Some("5"));
        assert_eq!(projection.attributes[5].value.as_deref(), Some("bytes (1)"));
        assert_eq!(
            projection.attributes[6].value.as_deref(),
            Some("0x00000001 (inverted)")
        );
        let mut wire = vec![0; limit.buffer_len()];
        limit.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("limit".into())).unwrap();
        assert_eq!(project_expression("limit".into(), &parsed), projection);

        let quota = Expressions::Other {
            expression_type: "quota".into(),
            attributes: vec![
                DefaultNla::new(4, vec![]),
                be64(1, 8_589_934_594),
                DefaultNla::new(4, vec![]),
                be64(3, 4_294_967_297),
                be32(2, 3),
            ],
        };
        let projection = project_expression("quota".into(), &quota);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[1].field, "bytes");
        assert_eq!(
            projection.attributes[1].value.as_deref(),
            Some("8589934594")
        );
        assert_eq!(projection.attributes[3].field, "consumed_bytes");
        assert_eq!(
            projection.attributes[3].value.as_deref(),
            Some("4294967297")
        );
        assert_eq!(
            projection.attributes[4].value.as_deref(),
            Some("0x00000003 (inverted,depleted)")
        );
        let mut wire = vec![0; quota.buffer_len()];
        quota.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("quota".into())).unwrap();
        assert_eq!(project_expression("quota".into(), &parsed), projection);
    }

    #[test]
    fn limit_and_quota_reject_unknown_duplicate_malformed_and_inconsistent_fields() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let be64 = |kind: u16, value: u64| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project_limit = |attributes| {
            project_expression(
                "limit".into(),
                &Expressions::Other {
                    expression_type: "limit".into(),
                    attributes,
                },
            )
        };
        let valid_limit = || {
            vec![
                be64(1, 100),
                be64(2, 60),
                be32(3, 5),
                be32(4, 0),
                be32(5, 0),
            ]
        };

        let mut duplicate = valid_limit();
        duplicate.push(be32(5, 0));
        assert!(!project_limit(duplicate).decoded);
        assert!(
            !project_limit(vec![
                DefaultNla::new(1, 100_u64.to_be_bytes().to_vec()),
                be64(2, 60),
                be32(3, 5),
                be32(4, 0),
                be32(5, 0),
            ])
            .decoded
        );
        assert!(
            !project_limit(vec![
                be64(1, 0),
                be64(2, 60),
                be32(3, 5),
                be32(4, 0),
                be32(5, 0)
            ])
            .decoded
        );
        assert!(
            !project_limit(vec![
                be64(1, 100),
                be64(2, u64::MAX),
                be32(3, 5),
                be32(4, 0),
                be32(5, 0)
            ])
            .decoded
        );
        assert!(
            !project_limit(vec![
                be64(1, 100),
                be64(2, 60),
                be32(3, 5),
                be32(4, 2),
                be32(5, 0)
            ])
            .decoded
        );
        assert!(
            !project_limit(vec![
                be64(1, 100),
                be64(2, 60),
                be32(3, 5),
                be32(4, 0),
                be32(5, 2)
            ])
            .decoded
        );
        let mut unknown = valid_limit();
        unknown.push(DefaultNla::new(99, vec![1]));
        assert!(!project_limit(unknown).decoded);
        assert!(
            !project_limit(vec![
                DefaultNla::new(6, vec![1]),
                be64(1, 100),
                be64(2, 60),
                be32(3, 5),
                be32(4, 0),
                be32(5, 0)
            ])
            .decoded
        );

        let project_quota = |attributes| {
            project_expression(
                "quota".into(),
                &Expressions::Other {
                    expression_type: "quota".into(),
                    attributes,
                },
            )
        };
        let valid_quota = || vec![be64(1, 100), be32(2, 0), be64(3, 90)];
        let mut duplicate = valid_quota();
        duplicate.push(be64(1, 100));
        assert!(!project_quota(duplicate).decoded);
        assert!(!project_quota(vec![be64(1, 100), be32(2, 4), be64(3, 90)]).decoded);
        assert!(!project_quota(vec![be64(1, 100), be32(2, 0), be64(3, 101)]).decoded);
        assert!(!project_quota(vec![be64(1, i64::MAX as u64 + 1), be32(2, 0), be64(3, 0)]).decoded);
        let mut unknown = valid_quota();
        unknown.push(DefaultNla::new(99, vec![1]));
        assert!(!project_quota(unknown).decoded);
        assert!(!project_quota(vec![be64(1, 100), be32(2, 0)]).decoded);
    }

    #[test]
    fn masq_and_redir_preserve_kernel_nla_layout_and_optional_fields() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let masq = Expressions::Other {
            expression_type: "masq".into(),
            attributes: vec![be32(1, 0x43), be32(2, 1), be32(3, 2)],
        };
        let projection = project_expression("masq".into(), &masq);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "flags");
        assert_eq!(
            projection.attributes[0].value.as_deref(),
            Some("0x00000043 (map_ips,protocol_specified,netmap)")
        );
        assert_eq!(projection.attributes[1].field, "protocol_register_min");
        assert_eq!(projection.attributes[2].field, "protocol_register_max");
        let mut wire = vec![0; masq.buffer_len()];
        masq.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("masq".into())).unwrap();
        assert_eq!(project_expression("masq".into(), &parsed), projection);

        // Linux omits zero-valued flags on dump. An absent flags field stays
        // absent in the projection; the decoder does not synthesize a value.
        let redir = Expressions::Other {
            expression_type: "redir".into(),
            attributes: vec![be32(1, 2), be32(2, 1)],
        };
        let projection = project_expression("redir".into(), &redir);
        assert!(projection.decoded);
        assert_eq!(projection.attributes.len(), 2);
        assert_eq!(projection.attributes[0].kind, 1 | NLA_F_NET_BYTEORDER);
        assert_eq!(projection.attributes[0].field, "protocol_register_min");

        let empty_masq = Expressions::Other {
            expression_type: "masq".into(),
            attributes: vec![],
        };
        assert!(project_expression("masq".into(), &empty_masq).decoded);
    }

    #[test]
    fn masq_and_redir_reject_unknown_duplicate_malformed_and_unpaired_fields() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |name: &str, attributes| {
            project_expression(
                name.into(),
                &Expressions::Other {
                    expression_type: name.into(),
                    attributes,
                },
            )
        };

        assert!(!project("masq", vec![be32(1, 0x80)]).decoded);
        assert!(!project("masq", vec![be32(1, 1), be32(1, 1)]).decoded);
        assert!(!project("masq", vec![be32(2, 1)]).decoded);
        assert!(!project("redir", vec![be32(1, 1)]).decoded);
        assert!(!project("redir", vec![be32(1, 1), be32(2, 2), be32(3, 0x80)]).decoded);
        assert!(
            !project(
                "redir",
                vec![DefaultNla::new(3, 0_u32.to_be_bytes().to_vec())]
            )
            .decoded
        );
        assert!(
            !project(
                "masq",
                vec![be32(2, 1), be32(3, 2), DefaultNla::new(99, vec![0xaa])]
            )
            .decoded
        );
        assert!(!project("masq", vec![be32(2, 1), be32(2, 2), be32(3, 3)]).decoded);
        assert!(!project("redir", vec![be32(1, u32::MAX), be32(2, 1)]).decoded);
    }

    #[test]
    fn byteorder_expression_preserves_required_fields_and_kernel_register_windows() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let expression = Expressions::Other {
            expression_type: "byteorder".into(),
            attributes: vec![be32(5, 8), be32(1, 8), be32(4, 3), be32(3, 1), be32(2, 9)],
        };
        let projection = project_expression("byteorder".into(), &expression);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].field, "element_size_bytes");
        assert_eq!(projection.attributes[1].field, "source_register");
        assert_eq!(projection.attributes[2].field, "length_bytes");
        assert_eq!(projection.attributes[3].value.as_deref(), Some("hton (1)"));
        assert_eq!(projection.attributes[4].field, "destination_register");
        assert_eq!(projection.attributes[2].value.as_deref(), Some("3"));

        // Linux v6.12 accepts lengths that are not a multiple of element size;
        // the projection reports both wire values without normalizing them.
        let mut wire = vec![0; expression.buffer_len()];
        expression.emit(&mut wire);
        let parsed = Expressions::parse_with_param(&wire, Some("byteorder".into())).unwrap();
        assert_eq!(project_expression("byteorder".into(), &parsed), projection);

        let edge_register_window = Expressions::Other {
            expression_type: "byteorder".into(),
            attributes: vec![be32(1, 1), be32(2, 1), be32(3, 0), be32(4, 48), be32(5, 8)],
        };
        assert!(project_expression("byteorder".into(), &edge_register_window).decoded);

        for size in [2, 4, 8] {
            let supported_size = Expressions::Other {
                expression_type: "byteorder".into(),
                attributes: vec![
                    be32(1, 8),
                    be32(2, 9),
                    be32(3, 0),
                    be32(4, 4),
                    be32(5, size),
                ],
            };
            assert!(project_expression("byteorder".into(), &supported_size).decoded);
        }
    }

    #[test]
    fn byteorder_expression_rejects_unknown_duplicate_malformed_and_invalid_ranges() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "byteorder".into(),
                &Expressions::Other {
                    expression_type: "byteorder".into(),
                    attributes,
                },
            )
        };
        let valid = || vec![be32(1, 8), be32(2, 9), be32(3, 0), be32(4, 4), be32(5, 4)];

        assert!(!project(vec![be32(1, 8), be32(2, 9), be32(3, 0), be32(4, 4)]).decoded);
        let mut duplicate = valid();
        duplicate.push(be32(3, 1));
        assert!(!project(duplicate).decoded);
        let mut unknown = valid();
        unknown.push(DefaultNla::new(99, vec![1]));
        assert!(!project(unknown).decoded);
        assert!(
            !project(vec![
                DefaultNla::new(1, 8_u32.to_be_bytes().to_vec()),
                be32(2, 9),
                be32(3, 0),
                be32(4, 4),
                be32(5, 4),
            ])
            .decoded
        );
        for (op, len, size, sreg, dreg) in [
            (2, 4, 4, 8, 9),
            (0, 0, 4, 8, 9),
            (0, 256, 4, 8, 9),
            (0, 4, 1, 8, 9),
            (0, 4, 3, 8, 9),
            (0, 4, 16, 8, 9),
            (0, 49, 2, 1, 9),
            (0, 4, 4, 0, 9),
            (0, 4, 4, 24, 9),
            (0, 4, 4, 8, 23),
        ] {
            assert!(
                !project(vec![
                    be32(1, sreg),
                    be32(2, dreg),
                    be32(3, op),
                    be32(4, len),
                    be32(5, size),
                ])
                .decoded,
                "invalid byteorder values op={op} len={len} size={size} sreg={sreg} dreg={dreg}"
            );
        }
    }

    #[test]
    fn typed_counter_expression_parser_preserves_field_order_and_flags_as_opaque() {
        let values = [
            DefaultNla::new(1, 9_u64.to_ne_bytes().to_vec()),
            DefaultNla::new(2, 4_u64.to_ne_bytes().to_vec()),
        ];
        let mut wire = Vec::new();
        for value in &values {
            let start = wire.len();
            wire.resize(start + value.buffer_len(), 0);
            value.emit(&mut wire[start..]);
        }
        let decoded = Expressions::parse_with_param(&wire, Some("counter".into())).unwrap();
        let projection = project_expression("counter".into(), &decoded);
        assert!(projection.decoded);
        assert_eq!(projection.attributes[0].value.as_deref(), Some("9"));
        assert_eq!(projection.attributes[1].value.as_deref(), Some("4"));

        let flagged = project_expression(
            "counter".into(),
            &Expressions::Other {
                expression_type: "counter".into(),
                attributes: vec![
                    DefaultNla::new(1 | 0x4000, 1_u64.to_ne_bytes().to_vec()),
                    DefaultNla::new(2, 1_u64.to_ne_bytes().to_vec()),
                ],
            },
        );
        assert!(!flagged.decoded);
        assert!(!flagged.attributes[0].recognized);
    }

    #[test]
    fn malformed_numeric_widths_unknown_enums_and_projection_overflow_stay_incomplete() {
        let malformed_counter = project_expression(
            "counter".into(),
            &Expressions::Other {
                expression_type: "counter".into(),
                attributes: vec![
                    DefaultNla::new(1, vec![1; 7]),
                    DefaultNla::new(2, 0_u64.to_ne_bytes().to_vec()),
                ],
            },
        );
        assert!(!malformed_counter.decoded);
        assert_eq!(malformed_counter.attributes[0].value, None);
        assert!(!malformed_counter.attributes[0].recognized);

        let malformed_nat = project_expression(
            "nat".into(),
            &Expressions::Other {
                expression_type: "nat".into(),
                attributes: vec![
                    DefaultNla::new(1, 9_u32.to_ne_bytes().to_vec()),
                    DefaultNla::new(2, 2_u32.to_ne_bytes().to_vec()),
                    DefaultNla::new(3, vec![1, 2, 3]),
                ],
            },
        );
        assert!(!malformed_nat.decoded);
        assert_eq!(
            malformed_nat.attributes[0].value.as_deref(),
            Some("unknown (9)")
        );
        assert_eq!(malformed_nat.attributes[2].value, None);
        assert!(!malformed_nat.attributes[2].recognized);

        let too_many = project_expression(
            "counter".into(),
            &Expressions::Other {
                expression_type: "counter".into(),
                attributes: (0..MAX_EXPRESSION_ATTRIBUTES + 1)
                    .map(|_| DefaultNla::new(99, vec![]))
                    .collect(),
            },
        );
        assert!(!too_many.decoded);
        assert_eq!(too_many.attributes.len(), MAX_EXPRESSION_ATTRIBUTES);
    }

    #[test]
    fn immediate_verdict_keeps_action_and_chain_references_in_wire_order() {
        let expression =
            Expressions::Immediate(vec![Immediate::Data(DataAttribute::Verdict(vec![
                VerdictAttribute::Code(Verdict::Jump),
                VerdictAttribute::Chain("accepted".into()),
                VerdictAttribute::ChainId(u32::MAX),
            ]))]);
        let mut wire = vec![0; expression.buffer_len()];
        expression.emit(&mut wire);
        let decoded = Expressions::parse_with_param(&wire, Some("immediate".into())).unwrap();
        let projection = project_expression("immediate".into(), &decoded);

        assert!(projection.decoded);
        assert_eq!(projection.attributes.len(), 3);
        assert_eq!(projection.attributes[0].field, "verdict");
        assert_eq!(projection.attributes[0].value.as_deref(), Some("jump"));
        assert_eq!(projection.attributes[1].field, "chain");
        assert_eq!(projection.attributes[1].value.as_deref(), Some("accepted"));
        assert_eq!(projection.attributes[2].field, "chain_id");
        assert_eq!(
            projection.attributes[2].value.as_deref(),
            Some("4294967295")
        );
    }

    #[test]
    fn immediate_verdict_maps_standard_kernel_codes_and_keeps_unknowns_partial() {
        for (verdict, expected) in [
            (Verdict::Other(0), "drop"),
            (Verdict::Other(1), "accept"),
            (Verdict::Other(2), "stolen"),
            (Verdict::Other(3), "queue"),
            (Verdict::Other(4), "repeat"),
            (Verdict::Other(5), "stop"),
            (Verdict::Continue, "continue"),
            (Verdict::Break, "break"),
            (Verdict::Return, "return"),
        ] {
            let (name, known) = verdict_name(verdict);
            assert!(known);
            assert_eq!(name, expected);
        }

        let missing_target = project_expression(
            "immediate".into(),
            &Expressions::Immediate(vec![Immediate::Data(DataAttribute::Verdict(vec![
                VerdictAttribute::Code(Verdict::Goto),
            ]))]),
        );
        assert!(!missing_target.decoded);

        let duplicate_and_unknown = project_expression(
            "immediate".into(),
            &Expressions::Immediate(vec![Immediate::Data(DataAttribute::Verdict(vec![
                VerdictAttribute::Code(Verdict::Jump),
                VerdictAttribute::Code(Verdict::Return),
                VerdictAttribute::Chain("safe".into()),
                VerdictAttribute::Other(DefaultNla::new(99, vec![0xaa])),
            ]))]),
        );
        assert!(!duplicate_and_unknown.decoded);
        assert_eq!(duplicate_and_unknown.attributes.len(), 4);
        assert!(!duplicate_and_unknown.attributes[1].recognized);
        assert!(!duplicate_and_unknown.attributes[3].recognized);
        assert_eq!(duplicate_and_unknown.attributes[3].value, None);

        let unknown_code = project_expression(
            "immediate".into(),
            &Expressions::Immediate(vec![Immediate::Data(DataAttribute::Verdict(vec![
                VerdictAttribute::Code(Verdict::Other(77)),
            ]))]),
        );
        assert!(!unknown_code.decoded);
        assert_eq!(
            unknown_code.attributes[0].value.as_deref(),
            Some("unknown (77)")
        );

        let too_many = project_expression(
            "immediate".into(),
            &Expressions::Immediate(vec![Immediate::Data(DataAttribute::Verdict(
                (0..MAX_EXPRESSION_ATTRIBUTES + 1)
                    .map(|_| VerdictAttribute::Other(DefaultNla::new(99, vec![])))
                    .collect(),
            ))]),
        );
        assert!(!too_many.decoded);
        assert_eq!(too_many.attributes.len(), MAX_EXPRESSION_ATTRIBUTES);
    }

    #[test]
    fn expression_projection_caps_fields_and_marks_truncation() {
        let oversized = Expressions::Cmp(vec![Cmp::Unspecified; MAX_EXPRESSION_ATTRIBUTES + 3]);
        let projection = project_expression("cmp".into(), &oversized);
        assert_eq!(projection.attributes.len(), MAX_EXPRESSION_ATTRIBUTES);
        assert!(!projection.decoded);

        let long_name = "x".repeat(MAX_EXPRESSION_NAME_CHARS + 1);
        let projection = project_expression(long_name, &Expressions::Lookup(vec![]));
        assert_eq!(projection.name.chars().count(), MAX_EXPRESSION_NAME_CHARS);
        assert!(!projection.decoded);
    }

    #[test]
    fn concatenated_input_order_is_not_normalized() {
        let mut datagram = KNOWN.to_vec();
        datagram.extend_from_slice(UNKNOWN_EXPRESSION);
        let snapshot = decode_datagram(&datagram).unwrap();
        assert_eq!(snapshot.raw_datagram, datagram);
        assert_eq!(
            snapshot
                .messages
                .iter()
                .map(|m| m.order)
                .collect::<Vec<_>>(),
            [0, 1]
        );
        assert_eq!(snapshot.messages[0].original_frame, KNOWN);
        assert_eq!(snapshot.messages[1].original_frame, UNKNOWN_EXPRESSION);
    }

    #[test]
    fn unknown_expression_is_preserved_and_read_only() {
        let snapshot = decode_datagram(UNKNOWN_EXPRESSION).unwrap();
        let projection = &snapshot.messages[0].projection;
        assert_eq!(projection.expressions, ["x_lsg_demo"]);
        assert_eq!(projection.expression_details.len(), 1);
        assert_eq!(projection.expression_details[0].name, "x_lsg_demo");
        assert!(!projection.expression_details[0].decoded);
        assert!(
            projection.expression_details[0]
                .attributes
                .iter()
                .all(|attribute| attribute.value.is_none() && !attribute.recognized)
        );
        assert!(projection.opaque);
        assert!(!projection.editable);
        assert_eq!(snapshot.messages[0].original_frame, UNKNOWN_EXPRESSION);
    }

    #[test]
    fn unknown_rule_attribute_is_preserved_and_read_only() {
        let snapshot = decode_datagram(UNKNOWN_ATTRIBUTE).unwrap();
        assert!(snapshot.messages[0].projection.opaque);
        assert!(!snapshot.messages[0].projection.editable);
        assert_eq!(snapshot.messages[0].original_frame, UNKNOWN_ATTRIBUTE);
    }

    #[test]
    fn truncated_message_returns_error_instead_of_empty_snapshot() {
        let result = decode_datagram(TRUNCATED);
        assert!(matches!(result, Err(DecodeError::TruncatedMessage { .. })));
    }

    #[test]
    fn malformed_short_attribute_fails_without_panicking() {
        let mut damaged = KNOWN.to_vec();
        let end = damaged.len();
        damaged[end - 8..end - 6].copy_from_slice(&2u16.to_ne_bytes());
        assert!(decode_datagram(&damaged).is_err());
    }

    #[test]
    fn empty_input_is_not_reported_as_an_empty_configuration() {
        assert_eq!(decode_datagram(&[]).unwrap_err(), DecodeError::EmptyInput);
    }

    #[test]
    fn inventory_requests_are_strictly_read_only_dumps() {
        let allowed: [(InventoryDump, u8); 6] = [
            (InventoryDump::Tables, 1),
            (InventoryDump::Chains, 4),
            (InventoryDump::Rules, 7),
            (InventoryDump::Sets, 10),
            (InventoryDump::Objects, 19),
            (InventoryDump::Flowtables, 23),
        ];
        for (dump, operation) in allowed {
            let bytes = build_inventory_request(dump, 17);
            let length = u32::from_ne_bytes(bytes[0..4].try_into().unwrap()) as usize;
            let message_type = u16::from_ne_bytes(bytes[4..6].try_into().unwrap());
            let flags = u16::from_ne_bytes(bytes[6..8].try_into().unwrap());
            let sequence = u32::from_ne_bytes(bytes[8..12].try_into().unwrap());
            assert_eq!(length, bytes.len());
            assert_eq!(message_type, u16::from(operation) | (10_u16 << 8));
            assert_eq!(flags, NLM_F_REQUEST | NLM_F_DUMP);
            assert_eq!(sequence, 17);
            assert_eq!(bytes[16], 0, "inventory family is fixed to NFPROTO_UNSPEC");
        }
        let set_elements = build_set_elements_request(18, "filter", "allowed").unwrap();
        assert_eq!(
            u16::from_ne_bytes(set_elements[4..6].try_into().unwrap()),
            13 | (10_u16 << 8)
        );
        assert_eq!(
            u16::from_ne_bytes(set_elements[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_DUMP
        );
        assert!(build_set_elements_request(18, "bad\nname", "allowed").is_err());
    }

    #[test]
    fn conntrack_request_is_fixed_get_dump_for_selected_family() {
        let request = build_conntrack_request(NetfilterProtoFamily::IPv6, 0x1020_3040);
        assert_eq!(
            u16::from_ne_bytes(request[4..6].try_into().unwrap()),
            (1 << 8) | 1
        );
        assert_eq!(
            u16::from_ne_bytes(request[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_DUMP
        );
        assert_eq!(
            u32::from_ne_bytes(request[8..12].try_into().unwrap()),
            0x1020_3040
        );
        assert_eq!(request[16], u8::from(NetfilterProtoFamily::IPv6));
    }

    #[test]
    fn rt_expression_projects_known_keys_and_validates_result_register_windows() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let names = [
            "classid (0)",
            "nexthop4 (1)",
            "nexthop6 (2)",
            "tcpmss (3)",
            "xfrm (4)",
        ];

        for (key, expected_name) in names.into_iter().enumerate() {
            let register = if key == 2 { 8 } else { 1 };
            let projection = project_expression(
                "rt".into(),
                &Expressions::Other {
                    expression_type: "rt".into(),
                    attributes: vec![be32(2, key as u32), be32(1, register)],
                },
            );
            assert!(projection.decoded, "{projection:?}");
            assert_eq!(projection.attributes[0].field, "key");
            assert_eq!(
                projection.attributes[0].value.as_deref(),
                Some(expected_name)
            );
            assert_eq!(projection.attributes[1].field, "destination_register");
        }

        // The last 32-bit register fits a 32-bit result, but not an IPv6
        // address. This does not infer the route or the value written there.
        let edge_ipv4 = project_expression(
            "rt".into(),
            &Expressions::Other {
                expression_type: "rt".into(),
                attributes: vec![be32(1, 23), be32(2, 1)],
            },
        );
        assert!(edge_ipv4.decoded, "{edge_ipv4:?}");

        let overflow_ipv6 = project_expression(
            "rt".into(),
            &Expressions::Other {
                expression_type: "rt".into(),
                attributes: vec![be32(1, 23), be32(2, 2)],
            },
        );
        assert!(!overflow_ipv6.decoded);
        assert!(!overflow_ipv6.attributes[0].recognized);
    }

    #[test]
    fn rt_expression_rejects_unknown_duplicate_malformed_and_missing_fields() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "rt".into(),
                &Expressions::Other {
                    expression_type: "rt".into(),
                    attributes,
                },
            )
        };
        let valid = || vec![be32(1, 1), be32(2, 2)];

        assert!(!project(vec![be32(2, 2)]).decoded);

        let mut duplicate = valid();
        duplicate.push(be32(2, 1));
        assert!(!project(duplicate).decoded);

        let mut unknown = valid();
        unknown.push(DefaultNla::new(99, vec![0xaa]));
        let unknown = project(unknown);
        assert!(!unknown.decoded);
        assert_eq!(unknown.attributes.last().unwrap().value, None);
        assert!(!unknown.attributes.last().unwrap().recognized);

        assert!(
            !project(vec![
                DefaultNla::new(1, 1_u32.to_be_bytes().to_vec()),
                be32(2, 2),
            ])
            .decoded
        );
        assert!(!project(vec![be32(1, 1), DefaultNla::new(2, vec![0, 0])]).decoded);
        let unknown_key = project(vec![be32(1, 1), be32(2, 99)]);
        assert!(!unknown_key.decoded);
        assert_eq!(
            unknown_key.attributes[1].value.as_deref(),
            Some("unknown (99)")
        );
    }

    #[test]
    fn numgen_expression_projects_dump_fields_and_checks_u32_range() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        for (mode, name) in [(0, "incremental (0)"), (1, "random (1)")] {
            let projection = project_expression(
                "numgen".into(),
                &Expressions::Other {
                    expression_type: "numgen".into(),
                    // Keep a non-kernel fixture order to verify source-order preservation.
                    attributes: vec![be32(3, mode), be32(1, 23), be32(4, 10), be32(2, 5)],
                },
            );
            assert!(projection.decoded, "{projection:?}");
            assert_eq!(projection.attributes[0].field, "mode");
            assert_eq!(projection.attributes[0].value.as_deref(), Some(name));
            assert_eq!(projection.attributes[1].field, "destination_register");
            assert_eq!(projection.attributes[2].field, "offset");
            assert_eq!(projection.attributes[3].field, "modulus");
        }

        let overflow = project_expression(
            "numgen".into(),
            &Expressions::Other {
                expression_type: "numgen".into(),
                attributes: vec![be32(1, 1), be32(2, 2), be32(3, 0), be32(4, u32::MAX)],
            },
        );
        assert!(!overflow.decoded);
        assert!(!overflow.attributes[3].recognized);
    }

    #[test]
    fn numgen_expression_rejects_missing_zero_unknown_duplicate_and_malformed_fields() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "numgen".into(),
                &Expressions::Other {
                    expression_type: "numgen".into(),
                    attributes,
                },
            )
        };
        let valid = || vec![be32(1, 1), be32(2, 5), be32(3, 1), be32(4, 0)];

        assert!(!project(valid()[..3].to_vec()).decoded);
        assert!(!project(vec![be32(1, 1), be32(2, 0), be32(3, 1), be32(4, 0)]).decoded);
        assert!(!project(vec![be32(1, 1), be32(2, 1), be32(3, 2), be32(4, 0)]).decoded);

        let mut duplicate = valid();
        duplicate.push(be32(2, 7));
        assert!(!project(duplicate).decoded);

        let mut unknown = valid();
        unknown.push(DefaultNla::new(99, vec![0xaa]));
        assert!(!project(unknown).decoded);

        assert!(
            !project(vec![
                DefaultNla::new(1, 1_u32.to_be_bytes().to_vec()),
                be32(2, 5),
                be32(3, 1),
                be32(4, 0),
            ])
            .decoded
        );
    }

    #[test]
    fn hash_expression_projects_jenkins_and_symmetric_dump_modes() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };

        // A missing Jenkins seed means the kernel generated one; a zero offset
        // is omitted by dump. Neither absence is replaced in the projection.
        let jenkins = project_expression(
            "hash".into(),
            &Expressions::Other {
                expression_type: "hash".into(),
                attributes: vec![
                    be32(1, 23),
                    be32(2, 23),
                    be32(3, 4),
                    be32(4, 32),
                    be32(7, 0),
                ],
            },
        );
        assert!(jenkins.decoded, "{jenkins:?}");
        assert_eq!(jenkins.attributes[0].field, "source_register");
        assert_eq!(jenkins.attributes[2].field, "length_bytes");
        assert_eq!(
            jenkins.attributes.last().unwrap().value.as_deref(),
            Some("jenkins (0)")
        );

        let symmetric = project_expression(
            "hash".into(),
            &Expressions::Other {
                expression_type: "hash".into(),
                attributes: vec![be32(2, 1), be32(4, 256), be32(7, 1)],
            },
        );
        assert!(symmetric.decoded, "{symmetric:?}");
        assert_eq!(symmetric.attributes.len(), 3);
        assert_eq!(
            symmetric.attributes[2].value.as_deref(),
            Some("symmetric (1)")
        );

        let explicit_seed_and_offset = project_expression(
            "hash".into(),
            &Expressions::Other {
                expression_type: "hash".into(),
                attributes: vec![
                    be32(1, 1),
                    be32(2, 8),
                    be32(3, 16),
                    be32(4, 32),
                    be32(5, 0x1020_3040),
                    be32(6, 5),
                    be32(7, 0),
                ],
            },
        );
        assert!(
            explicit_seed_and_offset.decoded,
            "{explicit_seed_and_offset:?}"
        );
        assert_eq!(explicit_seed_and_offset.attributes[4].field, "seed");
        assert_eq!(explicit_seed_and_offset.attributes[5].field, "offset");
    }

    #[test]
    fn hash_expression_rejects_invalid_mode_ranges_attributes_and_register_windows() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "hash".into(),
                &Expressions::Other {
                    expression_type: "hash".into(),
                    attributes,
                },
            )
        };
        let jenkins = || vec![be32(1, 1), be32(2, 8), be32(3, 4), be32(4, 5), be32(7, 0)];

        let mut overflow = jenkins();
        overflow[3] = be32(4, 2);
        overflow.push(be32(6, u32::MAX));
        let overflow = project(overflow);
        assert!(!overflow.decoded);
        assert!(!overflow.attributes[3].recognized);
        assert!(!overflow.attributes[5].recognized);

        assert!(!project(vec![be32(2, 1), be32(4, 1), be32(7, 0)]).decoded);
        assert!(
            !project(vec![
                be32(1, 1),
                be32(2, 1),
                be32(3, 0),
                be32(4, 1),
                be32(7, 0)
            ])
            .decoded
        );
        assert!(
            !project(vec![
                be32(1, 1),
                be32(2, 1),
                be32(3, 1),
                be32(4, 0),
                be32(7, 0)
            ])
            .decoded
        );
        assert!(
            !project(vec![
                be32(1, 1),
                be32(2, 1),
                be32(3, 1),
                be32(4, 1),
                be32(7, 99)
            ])
            .decoded
        );

        let mut duplicate = jenkins();
        duplicate.push(be32(4, 10));
        assert!(!project(duplicate).decoded);

        let mut unknown = jenkins();
        unknown.push(DefaultNla::new(99, vec![0xaa]));
        assert!(!project(unknown).decoded);

        let unexpected = project(vec![be32(1, 1), be32(2, 1), be32(4, 1), be32(7, 1)]);
        assert!(!unexpected.decoded);
        assert!(!unexpected.attributes[0].recognized);

        let mut malformed = jenkins();
        malformed[0] = DefaultNla::new(1, 1_u32.to_be_bytes().to_vec());
        assert!(!project(malformed).decoded);
    }

    #[test]
    fn synproxy_expression_projects_dump_fields_and_known_flags() {
        let be16 = |kind: u16, value: u16| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        for flags in [0, 0x0f] {
            let projection = project_expression(
                "synproxy".into(),
                &Expressions::Other {
                    expression_type: "synproxy".into(),
                    attributes: vec![be16(1, 1460), DefaultNla::new(2, vec![7]), be32(3, flags)],
                },
            );
            assert!(projection.decoded, "{projection:?}");
            assert_eq!(projection.attributes[0].field, "mss");
            assert_eq!(projection.attributes[0].value.as_deref(), Some("1460"));
            assert_eq!(projection.attributes[1].field, "window_scale");
            assert_eq!(projection.attributes[2].field, "flags");
        }
        let enabled = project_expression(
            "synproxy".into(),
            &Expressions::Other {
                expression_type: "synproxy".into(),
                attributes: vec![be16(1, 1460), DefaultNla::new(2, vec![7]), be32(3, 0x0f)],
            },
        );
        assert_eq!(
            enabled.attributes[2].value.as_deref(),
            Some("0x0000000f (mss,wscale,sack_perm,timestamp)")
        );
    }

    #[test]
    fn synproxy_expression_rejects_unknown_duplicate_malformed_and_missing_fields() {
        let be16 = |kind: u16, value: u16| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "synproxy".into(),
                &Expressions::Other {
                    expression_type: "synproxy".into(),
                    attributes,
                },
            )
        };
        let valid = || vec![be16(1, 1460), DefaultNla::new(2, vec![7]), be32(3, 0x0f)];

        assert!(!project(valid()[..2].to_vec()).decoded);
        assert!(
            !project(vec![
                be16(1, 1460),
                DefaultNla::new(2, vec![7]),
                be32(3, 0x10)
            ])
            .decoded
        );

        let mut duplicate = valid();
        duplicate.push(be16(1, 1400));
        assert!(!project(duplicate).decoded);

        let mut unknown = valid();
        unknown.push(DefaultNla::new(99, vec![0xaa]));
        assert!(!project(unknown).decoded);

        let mut bad_mss_flags = valid();
        bad_mss_flags[0] = DefaultNla::new(1, 1460_u16.to_be_bytes().to_vec());
        assert!(!project(bad_mss_flags).decoded);

        let mut bad_wscale_width = valid();
        bad_wscale_width[1] = DefaultNla::new(2, vec![1, 2]);
        assert!(!project(bad_wscale_width).decoded);
    }

    #[test]
    fn tproxy_expression_projects_ipv4_ipv6_and_unspecified_port_modes() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "tproxy".into(),
                &Expressions::Other {
                    expression_type: "tproxy".into(),
                    attributes,
                },
            )
        };

        let ipv4 = project(vec![be32(1, 2), be32(2, 8), be32(3, 12)]);
        assert!(ipv4.decoded, "{ipv4:?}");
        assert_eq!(ipv4.attributes[0].field, "family");
        assert_eq!(ipv4.attributes[0].value.as_deref(), Some("ipv4 (2)"));
        assert_eq!(ipv4.attributes[1].field, "address_register");
        assert_eq!(ipv4.attributes[2].field, "port_register");

        let ipv6 = project(vec![be32(1, 10), be32(2, 8), be32(3, 12)]);
        assert!(ipv6.decoded, "{ipv6:?}");
        assert_eq!(ipv6.attributes[0].value.as_deref(), Some("ipv6 (10)"));

        let unspecified_port_only = project(vec![be32(1, 0), be32(3, 1)]);
        assert!(unspecified_port_only.decoded, "{unspecified_port_only:?}");
        assert_eq!(
            unspecified_port_only.attributes[0].value.as_deref(),
            Some("unspec (0)")
        );
    }

    #[test]
    fn tproxy_expression_rejects_invalid_families_registers_and_attributes() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "tproxy".into(),
                &Expressions::Other {
                    expression_type: "tproxy".into(),
                    attributes,
                },
            )
        };
        let valid = || vec![be32(1, 2), be32(2, 8), be32(3, 12)];

        assert!(!project(vec![be32(1, 2)]).decoded);
        assert!(!project(vec![be32(2, 8)]).decoded);
        assert!(!project(vec![be32(1, 42), be32(3, 12)]).decoded);
        assert!(!project(vec![be32(1, 0), be32(2, 8)]).decoded);

        let mut duplicate = valid();
        duplicate.push(be32(1, 2));
        assert!(!project(duplicate).decoded);

        let mut unknown = valid();
        unknown.push(DefaultNla::new(99, vec![0xaa]));
        assert!(!project(unknown).decoded);

        let mut bad_byteorder = valid();
        bad_byteorder[0] = DefaultNla::new(1, 2_u32.to_be_bytes().to_vec());
        assert!(!project(bad_byteorder).decoded);

        let mut malformed_width = valid();
        malformed_width[2] = DefaultNla::new(3 | NLA_F_NET_BYTEORDER, vec![0, 1]);
        assert!(!project(malformed_width).decoded);

        let invalid_ipv6_address_window = project(vec![be32(1, 10), be32(2, 21), be32(3, 12)]);
        assert!(!invalid_ipv6_address_window.decoded);
        assert!(!invalid_ipv6_address_window.attributes[1].recognized);

        let invalid_port_window = project(vec![be32(1, 2), be32(2, 8), be32(3, 24)]);
        assert!(!invalid_port_window.decoded);
        assert!(!invalid_port_window.attributes[2].recognized);
    }

    #[test]
    fn socket_expression_projects_supported_keys_and_cgroup_level() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "socket".into(),
                &Expressions::Other {
                    expression_type: "socket".into(),
                    attributes,
                },
            )
        };

        for (key, register, name) in [
            (0, 23, "transparent (0)"),
            (1, 23, "mark (1)"),
            (2, 8, "wildcard (2)"),
        ] {
            let projection = project(vec![be32(1, key), be32(2, register)]);
            assert!(projection.decoded, "{projection:?}");
            assert_eq!(projection.attributes[0].value.as_deref(), Some(name));
            assert_eq!(projection.attributes[1].field, "destination_register");
        }

        let cgroupv2 = project(vec![be32(1, 3), be32(2, 22), be32(3, 255)]);
        assert!(cgroupv2.decoded, "{cgroupv2:?}");
        assert_eq!(
            cgroupv2.attributes[0].value.as_deref(),
            Some("cgroupv2 (3)")
        );
        assert_eq!(cgroupv2.attributes[2].field, "cgroupv2_level");
        assert_eq!(cgroupv2.attributes[2].value.as_deref(), Some("255"));
    }

    #[test]
    fn socket_expression_rejects_incompatible_keys_levels_and_registers() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "socket".into(),
                &Expressions::Other {
                    expression_type: "socket".into(),
                    attributes,
                },
            )
        };
        let valid = || vec![be32(1, 1), be32(2, 8)];

        assert!(!project(vec![be32(1, 1)]).decoded);
        assert!(!project(vec![be32(2, 8)]).decoded);
        assert!(!project(vec![be32(1, 99), be32(2, 8)]).decoded);
        assert!(!project(vec![be32(1, 3), be32(2, 8)]).decoded);
        assert!(!project(vec![be32(1, 1), be32(2, 8), be32(3, 1)]).decoded);
        assert!(!project(vec![be32(1, 3), be32(2, 8), be32(3, 256)]).decoded);

        let bad_cgroup_register = project(vec![be32(1, 3), be32(2, 23), be32(3, 0)]);
        assert!(!bad_cgroup_register.decoded);
        assert!(!bad_cgroup_register.attributes[1].recognized);

        let mut duplicate = valid();
        duplicate.push(be32(1, 1));
        assert!(!project(duplicate).decoded);

        let mut unknown = valid();
        unknown.push(DefaultNla::new(99, vec![0xaa]));
        assert!(!project(unknown).decoded);

        let mut bad_byteorder = valid();
        bad_byteorder[0] = DefaultNla::new(1, 1_u32.to_be_bytes().to_vec());
        assert!(!project(bad_byteorder).decoded);

        let mut malformed_width = valid();
        malformed_width[1] = DefaultNla::new(2 | NLA_F_NET_BYTEORDER, vec![0, 1]);
        assert!(!project(malformed_width).decoded);
    }

    #[test]
    fn dup_expression_projects_address_and_optional_device_registers() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "dup".into(),
                &Expressions::Other {
                    expression_type: "dup".into(),
                    attributes,
                },
            )
        };

        let address_only = project(vec![be32(1, 8)]);
        assert!(address_only.decoded, "{address_only:?}");
        assert_eq!(address_only.attributes[0].field, "address_register");

        let address_and_device = project(vec![be32(1, 8), be32(2, 23)]);
        assert!(address_and_device.decoded, "{address_and_device:?}");
        assert_eq!(address_and_device.attributes[1].field, "device_register");

        // Netdev family uses only the output-device register. Since the rule
        // family is not available here, device-only is accepted structurally.
        let device_only = project(vec![be32(2, 23)]);
        assert!(device_only.decoded, "{device_only:?}");
    }

    #[test]
    fn dup_expression_rejects_missing_duplicate_unknown_and_invalid_registers() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "dup".into(),
                &Expressions::Other {
                    expression_type: "dup".into(),
                    attributes,
                },
            )
        };

        assert!(!project(vec![]).decoded);

        let duplicate = vec![be32(2, 8), be32(2, 12)];
        assert!(!project(duplicate).decoded);

        let unknown = vec![be32(2, 8), DefaultNla::new(99, vec![0xaa])];
        assert!(!project(unknown).decoded);

        let mut bad_byteorder = vec![be32(2, 8)];
        bad_byteorder[0] = DefaultNla::new(2, 8_u32.to_be_bytes().to_vec());
        assert!(!project(bad_byteorder).decoded);

        let mut malformed_width = vec![be32(2, 8)];
        malformed_width[0] = DefaultNla::new(2 | NLA_F_NET_BYTEORDER, vec![0, 8]);
        assert!(!project(malformed_width).decoded);

        let ipv6_window_too_small = project(vec![be32(1, 21)]);
        assert!(!ipv6_window_too_small.decoded);
        assert!(!ipv6_window_too_small.attributes[0].recognized);

        let device_register_invalid = project(vec![be32(2, 24)]);
        assert!(!device_register_invalid.decoded);
        assert!(!device_register_invalid.attributes[0].recognized);
    }

    #[test]
    fn fwd_expression_projects_netdev_and_ipv4_ipv6_neighbor_registers() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "fwd".into(),
                &Expressions::Other {
                    expression_type: "fwd".into(),
                    attributes,
                },
            )
        };

        let netdev = project(vec![be32(1, 12)]);
        assert!(netdev.decoded, "{netdev:?}");
        assert_eq!(netdev.attributes[0].field, "device_register");

        let ipv4 = project(vec![be32(1, 12), be32(2, 8), be32(3, 2)]);
        assert!(ipv4.decoded, "{ipv4:?}");
        assert_eq!(ipv4.attributes[2].value.as_deref(), Some("ipv4 (2)"));

        let ipv6 = project(vec![be32(2, 8), be32(3, 10), be32(1, 12)]);
        assert!(ipv6.decoded, "{ipv6:?}");
        assert_eq!(ipv6.attributes[1].value.as_deref(), Some("ipv6 (10)"));
        assert_eq!(ipv6.attributes[0].field, "address_register");
    }

    #[test]
    fn fwd_expression_rejects_incomplete_duplicate_unknown_and_malformed_modes() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "fwd".into(),
                &Expressions::Other {
                    expression_type: "fwd".into(),
                    attributes,
                },
            )
        };

        assert!(!project(vec![]).decoded);
        assert!(!project(vec![be32(2, 8), be32(3, 2)]).decoded);
        assert!(!project(vec![be32(1, 12), be32(2, 8)]).decoded);
        assert!(!project(vec![be32(1, 12), be32(3, 2)]).decoded);
        assert!(!project(vec![be32(1, 12), be32(2, 8), be32(3, 7)]).decoded);
        assert!(!project(vec![be32(1, 12), be32(2, 21), be32(3, 10)]).decoded);
        assert!(!project(vec![be32(1, 24)]).decoded);

        let duplicate = project(vec![be32(1, 12), be32(1, 16)]);
        assert!(!duplicate.decoded);
        assert!(!duplicate.attributes[1].recognized);

        let unknown = project(vec![be32(1, 12), DefaultNla::new(99, vec![0xaa])]);
        assert!(!unknown.decoded);

        let mut wrong_order = vec![be32(1, 12)];
        wrong_order[0] = DefaultNla::new(1, 12_u32.to_be_bytes().to_vec());
        assert!(!project(wrong_order).decoded);

        let mut malformed_width = vec![be32(1, 12)];
        malformed_width[0] = DefaultNla::new(1 | NLA_F_NET_BYTEORDER, vec![0, 12]);
        assert!(!project(malformed_width).decoded);
    }

    #[test]
    fn exthdr_expression_projects_ipv4_ipv6_tcp_sctp_dccp_and_strip_modes() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let project = |attributes| {
            project_expression(
                "exthdr".into(),
                &Expressions::Other {
                    expression_type: "exthdr".into(),
                    attributes,
                },
            )
        };

        let ipv6 = project(vec![
            be32(1, 1),
            DefaultNla::new(2, vec![43]),
            be32(3, 0),
            be32(4, 4),
            be32(5, 0),
            be32(6, 0),
        ]);
        assert!(ipv6.decoded, "{ipv6:?}");
        assert_eq!(ipv6.attributes[1].field, "header_type");
        assert_eq!(ipv6.attributes[1].value.as_deref(), Some("43"));
        assert_eq!(ipv6.attributes[5].value.as_deref(), Some("ipv6 (0)"));

        let tcp_presence = project(vec![
            be32(1, 8),
            DefaultNla::new(2, vec![2]),
            be32(3, 2),
            be32(4, 4),
            be32(5, 1),
            be32(6, 1),
        ]);
        assert!(tcp_presence.decoded, "{tcp_presence:?}");
        assert_eq!(
            tcp_presence.attributes[4].value.as_deref(),
            Some("0x00000001 (present)")
        );
        assert_eq!(
            tcp_presence.attributes[5].value.as_deref(),
            Some("tcp_options (1)")
        );

        let ipv4 = project(vec![
            be32(1, 1),
            DefaultNla::new(2, vec![148]),
            be32(3, 0),
            be32(4, 4),
            be32(5, 0),
            be32(6, 2),
        ]);
        assert!(ipv4.decoded, "{ipv4:?}");

        for operation in [3_u32, 4] {
            let selector = project(vec![
                be32(1, 1),
                DefaultNla::new(2, vec![7]),
                be32(3, 0),
                be32(4, 1),
                be32(5, 1),
                be32(6, operation),
            ]);
            assert!(selector.decoded, "{selector:?}");
        }

        let tcp_set = project(vec![
            be32(7, 8),
            DefaultNla::new(2, vec![8]),
            be32(3, 2),
            be32(4, 2),
            be32(5, 0),
            be32(6, 1),
        ]);
        assert!(tcp_set.decoded, "{tcp_set:?}");
        assert_eq!(tcp_set.attributes[0].field, "source_register");

        // Linux v6.12's strip dump emits common fields with zero values even
        // though those fields are not accepted in the expression initializer.
        let tcp_strip = project(vec![
            DefaultNla::new(2, vec![8]),
            be32(3, 0),
            be32(4, 0),
            be32(5, 0),
            be32(6, 1),
        ]);
        assert!(tcp_strip.decoded, "{tcp_strip:?}");
    }

    #[test]
    fn exthdr_expression_rejects_malformed_duplicate_unknown_and_incompatible_fields() {
        let be32 = |kind: u16, value: u32| {
            DefaultNla::new(kind | NLA_F_NET_BYTEORDER, value.to_be_bytes().to_vec())
        };
        let valid_ipv6 = || {
            vec![
                be32(1, 1),
                DefaultNla::new(2, vec![43]),
                be32(3, 0),
                be32(4, 4),
                be32(5, 0),
                be32(6, 0),
            ]
        };
        let project = |attributes| {
            project_expression(
                "exthdr".into(),
                &Expressions::Other {
                    expression_type: "exthdr".into(),
                    attributes,
                },
            )
        };

        let mut duplicate = valid_ipv6();
        duplicate.push(be32(1, 2));
        let duplicate = project(duplicate);
        assert!(!duplicate.decoded);
        assert!(!duplicate.attributes.last().unwrap().recognized);

        let unknown = project({
            let mut attributes = valid_ipv6();
            attributes.push(DefaultNla::new(99, vec![1, 2, 3]));
            attributes
        });
        assert!(!unknown.decoded);
        assert!(!unknown.attributes.last().unwrap().recognized);
        assert_eq!(unknown.attributes.last().unwrap().value, None);

        let wrong_byte_order = project({
            let mut attributes = valid_ipv6();
            attributes[2] = DefaultNla::new(3, 0_u32.to_be_bytes().to_vec());
            attributes
        });
        assert!(!wrong_byte_order.decoded);
        assert!(!wrong_byte_order.attributes[2].recognized);

        let malformed_width = project({
            let mut attributes = valid_ipv6();
            attributes[1] = DefaultNla::new(2, vec![0, 43]);
            attributes
        });
        assert!(!malformed_width.decoded);
        assert!(!malformed_width.attributes[1].recognized);

        for invalid_length in [0_u32, 256] {
            let invalid = project({
                let mut attributes = valid_ipv6();
                attributes[3] = be32(4, invalid_length);
                attributes
            });
            assert!(!invalid.decoded);
            assert!(!invalid.attributes[3].recognized);
        }

        let unknown_operation = project({
            let mut attributes = valid_ipv6();
            attributes[5] = be32(6, 99);
            attributes
        });
        assert!(!unknown_operation.decoded);
        assert!(!unknown_operation.attributes[5].recognized);

        let ipv4_unknown_option = project({
            let mut attributes = valid_ipv6();
            attributes[1] = DefaultNla::new(2, vec![1]);
            attributes[5] = be32(6, 2);
            attributes
        });
        assert!(!ipv4_unknown_option.decoded);
        assert!(!ipv4_unknown_option.attributes[1].recognized);

        let unsupported_flags = project({
            let mut attributes = valid_ipv6();
            attributes[4] = be32(5, 2);
            attributes
        });
        assert!(!unsupported_flags.decoded);
        assert!(!unsupported_flags.attributes[4].recognized);

        let tcp_set_bad_length = project(vec![
            be32(7, 8),
            DefaultNla::new(2, vec![8]),
            be32(3, 1),
            be32(4, 3),
            be32(5, 0),
            be32(6, 1),
        ]);
        assert!(!tcp_set_bad_length.decoded);
        assert!(!tcp_set_bad_length.attributes[2].recognized);
        assert!(!tcp_set_bad_length.attributes[3].recognized);

        let dccp_missing_present = project({
            let mut attributes = valid_ipv6();
            attributes[5] = be32(6, 4);
            attributes
        });
        assert!(!dccp_missing_present.decoded);
        assert!(!dccp_missing_present.attributes[4].recognized);

        let register_overflow = project({
            let mut attributes = valid_ipv6();
            attributes[0] = be32(1, 23);
            attributes[3] = be32(4, 8);
            attributes
        });
        assert!(!register_overflow.decoded);
        assert!(!register_overflow.attributes[0].recognized);

        let both_register_modes = project({
            let mut attributes = valid_ipv6();
            attributes.push(be32(7, 8));
            attributes
        });
        assert!(!both_register_modes.decoded);
        assert!(!both_register_modes.attributes[0].recognized);
        assert!(!both_register_modes.attributes.last().unwrap().recognized);

        let flags_kind = 5 | NLA_F_NET_BYTEORDER;
        let missing_required = project(
            valid_ipv6()
                .into_iter()
                .filter(|value| value.kind() != flags_kind)
                .collect(),
        );
        assert!(!missing_required.decoded);
    }

    #[test]
    fn conntrack_dump_accepts_empty_completed_dump_but_rejects_wrong_subsystem() {
        let done = done_message(77, 0);
        let decoded = decode_dump_datagram_for(&done, 77, DumpSubsystem::Conntrack).unwrap();
        assert!(decoded.done);
        assert!(decoded.messages.is_empty());

        let error = decode_dump_datagram_for(
            &prepare_multipart(KNOWN.to_vec(), 77),
            77,
            DumpSubsystem::Conntrack,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            DumpDecodeError::Data(DecodeError::WrongSubsystem { subsystem: 10, .. })
        ));
    }

    #[test]
    fn dump_decoder_requires_valid_done_and_preserves_full_datagram() {
        let data = prepare_multipart(KNOWN.to_vec(), 41);
        let mut bytes = data.clone();
        bytes.extend_from_slice(&done_message(41, 0));
        let decoded = decode_dump_datagram(&bytes, 41).unwrap();
        assert!(decoded.done);
        assert_eq!(decoded.original_datagram, bytes);
        assert_eq!(decoded.frame_ranges.len(), 2);
        assert_eq!(decoded.messages.len(), 1);
        assert_eq!(decoded.messages[0].original_frame, data);

        let without_done = decode_dump_datagram(&data, 41).unwrap();
        assert!(!without_done.done);
        assert_eq!(without_done.messages.len(), 1);
    }

    #[test]
    fn dump_decoder_rejects_errors_interrupts_sequence_and_bad_framing() {
        let data = prepare_multipart(KNOWN.to_vec(), 41);
        assert_eq!(
            decode_dump_datagram(&data, 42).unwrap_err(),
            DumpDecodeError::SequenceMismatch { offset: 0 }
        );
        let mut interrupted = data.clone();
        interrupted[6..8].copy_from_slice(&(NLM_F_MULTIPART | NLM_F_DUMP_INTR).to_ne_bytes());
        assert_eq!(
            decode_dump_datagram(&interrupted, 41).unwrap_err(),
            DumpDecodeError::Interrupted
        );
        assert_eq!(
            decode_dump_datagram(&done_message(41, -1), 41).unwrap_err(),
            DumpDecodeError::KernelError(-1)
        );
        let mut overrun = vec![0_u8; 16];
        overrun[0..4].copy_from_slice(&16_u32.to_ne_bytes());
        overrun[4..6].copy_from_slice(&NLMSG_OVERRUN.to_ne_bytes());
        overrun[8..12].copy_from_slice(&41_u32.to_ne_bytes());
        assert_eq!(
            decode_dump_datagram(&overrun, 41).unwrap_err(),
            DumpDecodeError::Overrun
        );
        assert!(decode_dump_datagram(&data[..data.len() - 1], 41).is_err());
    }
}
