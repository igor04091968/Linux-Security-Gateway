//! Offline-only decoder for synthetic Netfilter messages.
//!
//! This crate never opens a socket and never applies kernel state. Raw wire
//! bytes are retained independently of the typed projection. Any parse error
//! invalidates the whole datagram; it is never converted into an empty ruleset.

use netlink_packet_core::ParseableParametrized;
use netlink_packet_netfilter::{
    NetfilterMessage, NetfilterMessageInner,
    nftables::{
        Bitwise, Cmp, ExpressionAttribute, Expressions, Immediate, ListAttribute, Lookup, Meta,
        NfTablesMessage, Payload, RuleAttribute, RuleMessage,
    },
};

const NLMSG_HEADER_LEN: usize = 16;
const NFGEN_HEADER_LEN: usize = 4;
const NFNL_SUBSYS_NFTABLES: u8 = 10;
const NLM_F_DUMP_INTR: u16 = 0x10;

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
    pub opaque: bool,
    pub editable: bool,
    pub read_only_reason: String,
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

/// Decodes one or more concatenated nftables Netlink messages from test bytes.
/// The function is deliberately strict and does not connect to NETLINK_NETFILTER.
pub fn decode_datagram(bytes: &[u8]) -> Result<Snapshot, DecodeError> {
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
        if subsystem != NFNL_SUBSYS_NFTABLES {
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
    let mut opaque = rule.is_none();
    if let Some(rule) = rule {
        project_rule(
            rule,
            &mut table,
            &mut chain,
            &mut handle,
            &mut expressions,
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
                            for attribute in attributes {
                                match attribute {
                                    ExpressionAttribute::Name(value) => name = Some(value.clone()),
                                    ExpressionAttribute::Data(expression) => {
                                        expressions.push(
                                            name.clone()
                                                .unwrap_or_else(|| "<без имени>".to_owned()),
                                        );
                                        if expression_is_opaque(expression) {
                                            *opaque = true;
                                        }
                                    }
                                    ExpressionAttribute::Other(_) => *opaque = true,
                                    ExpressionAttribute::Unspec => *opaque = true,
                                    _ => *opaque = true,
                                }
                            }
                            if name.is_none() {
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

fn expression_is_opaque(expression: &Expressions) -> bool {
    match expression {
        Expressions::Bitwise(values) => values.iter().any(|v| matches!(v, Bitwise::Other(_))),
        Expressions::Cmp(values) => values.iter().any(|v| matches!(v, Cmp::Other(_))),
        Expressions::Immediate(values) => values.iter().any(|v| matches!(v, Immediate::Other(_))),
        Expressions::Lookup(values) => values.iter().any(|v| matches!(v, Lookup::Other(_))),
        Expressions::Meta(values) => values.iter().any(|v| matches!(v, Meta::Other(_))),
        Expressions::Payload(values) => values.iter().any(|v| matches!(v, Payload::Other(_))),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KNOWN: &[u8] = include_bytes!("../fixtures/known_rule.bin");
    const UNKNOWN_EXPRESSION: &[u8] = include_bytes!("../fixtures/unknown_expression.bin");
    const UNKNOWN_ATTRIBUTE: &[u8] = include_bytes!("../fixtures/unknown_attribute.bin");
    const TRUNCATED: &[u8] = include_bytes!("../fixtures/truncated_message.bin");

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
        assert!(!message.projection.opaque);
        assert!(!message.projection.editable);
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
}
