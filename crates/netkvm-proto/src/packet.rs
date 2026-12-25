//! Low-overhead binary wire protocol for netkvm.
//!
//! Every frame has a fixed 4-byte header:
//!
//! ```text
//! +-------+----------+-------------------+
//! | magic | msg_type | payload_len (BE)  |
//! | u8    | u8       | u16               |
//! +-------+----------+-------------------+
//! ```
//!
//! `magic` is always [`MAGIC`] (`0x4B`, ASCII 'K'). Payloads are capped at
//! [`MAX_PAYLOAD_LEN`] bytes so a malicious or corrupted peer cannot make a
//! 512 MB Raspberry Pi allocate an unbounded buffer before validation.

use std::fmt;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Magic byte at the start of every frame.
pub const MAGIC: u8 = 0x4B;
/// Length of the fixed frame header in bytes.
pub const HEADER_LEN: usize = 4;
/// Maximum allowed payload size in bytes (4 KiB).
pub const MAX_PAYLOAD_LEN: usize = 4096;
/// Maximum total frame size including the header.
pub const MAX_FRAME_LEN: usize = HEADER_LEN + MAX_PAYLOAD_LEN;

const MSG_KEY: u8 = 0x01;
const MSG_MOUSE_MOVE: u8 = 0x02;
const MSG_MOUSE_BUTTON: u8 = 0x03;
const MSG_MOUSE_WHEEL: u8 = 0x04;
const MSG_RELEASE_ALL: u8 = 0x05;
const MSG_LED_STATE: u8 = 0x06;
const MSG_HEARTBEAT: u8 = 0x07;
const MSG_HEARTBEAT_ACK: u8 = 0x08;
const MSG_CLIENT_HELLO: u8 = 0x09;

/// Errors produced while encoding, decoding or framing protocol packets.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid frame magic: 0x{0:02X}")]
    InvalidMagic(u8),
    #[error("payload too large: {0} bytes (max {MAX_PAYLOAD_LEN})")]
    PayloadTooLarge(usize),
    #[error("truncated frame header: got {actual} of {HEADER_LEN} bytes")]
    TruncatedHeader { actual: usize },
    #[error("truncated frame payload: expected {expected} bytes, got {actual}")]
    TruncatedPayload { expected: usize, actual: usize },
    #[error("trailing bytes after frame: expected {expected} bytes, got {actual}")]
    TrailingBytes { expected: usize, actual: usize },
    #[error("unknown message type: 0x{0:02X}")]
    UnknownMessageType(u8),
    #[error("malformed payload: {0}")]
    MalformedPayload(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Mouse buttons understood by the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum MouseButton {
    Left = 0,
    Right = 1,
    Middle = 2,
    Side = 3,
    Extra = 4,
}

impl MouseButton {
    fn to_u8(self) -> u8 {
        self as u8
    }

    fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0 => Ok(Self::Left),
            1 => Ok(Self::Right),
            2 => Ok(Self::Middle),
            3 => Ok(Self::Side),
            4 => Ok(Self::Extra),
            other => Err(ProtocolError::MalformedPayload(format!(
                "invalid mouse button {other}"
            ))),
        }
    }
}

/// Client operating system / platform identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Platform {
    Windows = 0,
    Linux = 1,
    MacOs = 2,
    Android = 3,
    Ios = 4,
    Other = 255,
}

impl Platform {
    fn to_u8(self) -> u8 {
        self as u8
    }

    fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0 => Ok(Self::Windows),
            1 => Ok(Self::Linux),
            2 => Ok(Self::MacOs),
            3 => Ok(Self::Android),
            4 => Ok(Self::Ios),
            255 => Ok(Self::Other),
            other => Err(ProtocolError::MalformedPayload(format!(
                "invalid platform {other}"
            ))),
        }
    }
}

/// A single protocol event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventPacket {
    Key {
        /// USB HID usage ID on Keyboard/Keypad page 0x07.
        hid_usage: u16,
        pressed: bool,
    },
    MouseMove {
        dx: i16,
        dy: i16,
    },
    MouseButton {
        button: MouseButton,
        pressed: bool,
    },
    MouseWheel {
        dx: i16,
        dy: i16,
        high_res: bool,
    },
    ReleaseAll,
    LedState {
        caps: bool,
        num: bool,
        scroll: bool,
    },
    Heartbeat {
        seq: u32,
    },
    HeartbeatAck {
        seq: u32,
    },
    ClientHello {
        client_name: String,
        platform: Platform,
        protocol_version: u8,
    },
}

impl EventPacket {
    /// Message type byte for this packet.
    pub fn msg_type(&self) -> u8 {
        match self {
            Self::Key { .. } => MSG_KEY,
            Self::MouseMove { .. } => MSG_MOUSE_MOVE,
            Self::MouseButton { .. } => MSG_MOUSE_BUTTON,
            Self::MouseWheel { .. } => MSG_MOUSE_WHEEL,
            Self::ReleaseAll => MSG_RELEASE_ALL,
            Self::LedState { .. } => MSG_LED_STATE,
            Self::Heartbeat { .. } => MSG_HEARTBEAT,
            Self::HeartbeatAck { .. } => MSG_HEARTBEAT_ACK,
            Self::ClientHello { .. } => MSG_CLIENT_HELLO,
        }
    }

    /// Serialize only the payload (without header).
    pub fn encode_payload(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut payload = Vec::new();
        match self {
            Self::Key { hid_usage, pressed } => {
                payload.extend_from_slice(&hid_usage.to_be_bytes());
                payload.push(bool_to_u8(*pressed));
            }
            Self::MouseMove { dx, dy } => {
                payload.extend_from_slice(&dx.to_be_bytes());
                payload.extend_from_slice(&dy.to_be_bytes());
            }
            Self::MouseButton { button, pressed } => {
                payload.push(button.to_u8());
                payload.push(bool_to_u8(*pressed));
            }
            Self::MouseWheel { dx, dy, high_res } => {
                payload.extend_from_slice(&dx.to_be_bytes());
                payload.extend_from_slice(&dy.to_be_bytes());
                payload.push(bool_to_u8(*high_res));
            }
            Self::ReleaseAll => {}
            Self::LedState { caps, num, scroll } => {
                let mut flags = 0u8;
                if *caps {
                    flags |= 0b001;
                }
                if *num {
                    flags |= 0b010;
                }
                if *scroll {
                    flags |= 0b100;
                }
                payload.push(flags);
            }
            Self::Heartbeat { seq } | Self::HeartbeatAck { seq } => {
                payload.extend_from_slice(&seq.to_be_bytes());
            }
            Self::ClientHello {
                client_name,
                platform,
                protocol_version,
            } => {
                let name = client_name.as_bytes();
                if name.len() > u16::MAX as usize {
                    return Err(ProtocolError::PayloadTooLarge(name.len()));
                }
                let total = 4 + name.len();
                if total > MAX_PAYLOAD_LEN {
                    return Err(ProtocolError::PayloadTooLarge(total));
                }
                payload.push(*protocol_version);
                payload.push(platform.to_u8());
                payload.extend_from_slice(&(name.len() as u16).to_be_bytes());
                payload.extend_from_slice(name);
            }
        }
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge(payload.len()));
        }
        Ok(payload)
    }

    /// Encode a complete frame into `buf` (appending to any existing bytes).
    pub fn encode_into(&self, buf: &mut Vec<u8>) -> Result<(), ProtocolError> {
        let payload = self.encode_payload()?;
        buf.push(MAGIC);
        buf.push(self.msg_type());
        buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        buf.extend_from_slice(&payload);
        Ok(())
    }

    /// Encode a complete frame into a newly allocated buffer.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut buf = Vec::new();
        self.encode_into(&mut buf)?;
        Ok(buf)
    }

    /// Decode exactly one complete frame from `frame`.
    ///
    /// Extra trailing bytes, truncated headers/payloads, bad magic and
    /// oversized payloads are all rejected explicitly.
    pub fn decode(frame: &[u8]) -> Result<Self, ProtocolError> {
        if frame.len() < HEADER_LEN {
            return Err(ProtocolError::TruncatedHeader {
                actual: frame.len(),
            });
        }
        let header: [u8; HEADER_LEN] = [frame[0], frame[1], frame[2], frame[3]];
        let (msg_type, payload_len) = parse_header(&header)?;
        let expected = HEADER_LEN + payload_len as usize;
        if frame.len() < expected {
            return Err(ProtocolError::TruncatedPayload {
                expected: payload_len as usize,
                actual: frame.len() - HEADER_LEN,
            });
        }
        if frame.len() > expected {
            return Err(ProtocolError::TrailingBytes {
                expected,
                actual: frame.len(),
            });
        }
        Self::decode_payload(msg_type, &frame[HEADER_LEN..expected])
    }

    /// Decode a frame whose header has already been validated.
    fn decode_payload(msg_type: u8, payload: &[u8]) -> Result<Self, ProtocolError> {
        match msg_type {
            MSG_KEY => {
                expect_len(payload, 3)?;
                let hid_usage = u16::from_be_bytes([payload[0], payload[1]]);
                let pressed = u8_to_bool(payload[2])?;
                Ok(Self::Key { hid_usage, pressed })
            }
            MSG_MOUSE_MOVE => {
                expect_len(payload, 4)?;
                let dx = i16::from_be_bytes([payload[0], payload[1]]);
                let dy = i16::from_be_bytes([payload[2], payload[3]]);
                Ok(Self::MouseMove { dx, dy })
            }
            MSG_MOUSE_BUTTON => {
                expect_len(payload, 2)?;
                let button = MouseButton::from_u8(payload[0])?;
                let pressed = u8_to_bool(payload[1])?;
                Ok(Self::MouseButton { button, pressed })
            }
            MSG_MOUSE_WHEEL => {
                expect_len(payload, 5)?;
                let dx = i16::from_be_bytes([payload[0], payload[1]]);
                let dy = i16::from_be_bytes([payload[2], payload[3]]);
                let high_res = u8_to_bool(payload[4])?;
                Ok(Self::MouseWheel { dx, dy, high_res })
            }
            MSG_RELEASE_ALL => {
                expect_len(payload, 0)?;
                Ok(Self::ReleaseAll)
            }
            MSG_LED_STATE => {
                expect_len(payload, 1)?;
                let flags = payload[0];
                if flags & !0b111 != 0 {
                    return Err(ProtocolError::MalformedPayload(format!(
                        "invalid LED flags 0x{flags:02X}"
                    )));
                }
                Ok(Self::LedState {
                    caps: flags & 0b001 != 0,
                    num: flags & 0b010 != 0,
                    scroll: flags & 0b100 != 0,
                })
            }
            MSG_HEARTBEAT => {
                expect_len(payload, 4)?;
                let seq = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Ok(Self::Heartbeat { seq })
            }
            MSG_HEARTBEAT_ACK => {
                expect_len(payload, 4)?;
                let seq = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Ok(Self::HeartbeatAck { seq })
            }
            MSG_CLIENT_HELLO => {
                if payload.len() < 4 {
                    return Err(ProtocolError::MalformedPayload(
                        "ClientHello payload shorter than 4 bytes".into(),
                    ));
                }
                let protocol_version = payload[0];
                let platform = Platform::from_u8(payload[1])?;
                let name_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
                if payload.len() != 4 + name_len {
                    return Err(ProtocolError::MalformedPayload(format!(
                        "ClientHello name length {name_len} does not match payload length {}",
                        payload.len()
                    )));
                }
                let client_name = std::str::from_utf8(&payload[4..])
                    .map_err(|e| {
                        ProtocolError::MalformedPayload(format!("invalid UTF-8 client name: {e}"))
                    })?
                    .to_owned();
                Ok(Self::ClientHello {
                    client_name,
                    platform,
                    protocol_version,
                })
            }
            other => Err(ProtocolError::UnknownMessageType(other)),
        }
    }
}

impl fmt::Display for EventPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

fn parse_header(header: &[u8; HEADER_LEN]) -> Result<(u8, u16), ProtocolError> {
    if header[0] != MAGIC {
        return Err(ProtocolError::InvalidMagic(header[0]));
    }
    let msg_type = header[1];
    let payload_len = u16::from_be_bytes([header[2], header[3]]);
    if payload_len as usize > MAX_PAYLOAD_LEN {
        return Err(ProtocolError::PayloadTooLarge(payload_len as usize));
    }
    Ok((msg_type, payload_len))
}

fn expect_len(payload: &[u8], expected: usize) -> Result<(), ProtocolError> {
    if payload.len() != expected {
        return Err(ProtocolError::MalformedPayload(format!(
            "expected {expected} payload bytes, got {}",
            payload.len()
        )));
    }
    Ok(())
}

fn bool_to_u8(value: bool) -> u8 {
    u8::from(value)
}

fn u8_to_bool(value: u8) -> Result<bool, ProtocolError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(ProtocolError::MalformedPayload(format!(
            "invalid boolean byte {other}"
        ))),
    }
}

/// Read one frame from an async stream.
///
/// Returns `Ok(None)` on a clean EOF at a frame boundary. A clean EOF in the
/// middle of a frame is reported as a truncation error. The payload length is
/// validated against [`MAX_PAYLOAD_LEN`] *before* any payload buffer is
/// allocated.
pub async fn read_packet<R>(reader: &mut R) -> Result<Option<EventPacket>, ProtocolError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; HEADER_LEN];
    let mut filled = 0;
    while filled < HEADER_LEN {
        match reader.read(&mut header[filled..]).await {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(ProtocolError::TruncatedHeader { actual: filled });
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProtocolError::Io(e)),
        }
    }

    let (msg_type, payload_len) = parse_header(&header)?;
    let mut payload = vec![0u8; payload_len as usize];
    let mut read = 0;
    while read < payload.len() {
        match reader.read(&mut payload[read..]).await {
            Ok(0) => {
                return Err(ProtocolError::TruncatedPayload {
                    expected: payload.len(),
                    actual: read,
                });
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProtocolError::Io(e)),
        }
    }

    EventPacket::decode_payload(msg_type, &payload).map(Some)
}

/// Encode and write one frame to an async stream, flushing afterwards.
pub async fn write_packet<W>(writer: &mut W, packet: &EventPacket) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
{
    let frame = packet.encode()?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn all_packets() -> Vec<EventPacket> {
        vec![
            EventPacket::Key {
                hid_usage: 0x04,
                pressed: true,
            },
            EventPacket::Key {
                hid_usage: 0xE7,
                pressed: false,
            },
            EventPacket::MouseMove {
                dx: -1234,
                dy: 5678,
            },
            EventPacket::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            },
            EventPacket::MouseButton {
                button: MouseButton::Extra,
                pressed: false,
            },
            EventPacket::MouseWheel {
                dx: -2,
                dy: 3,
                high_res: true,
            },
            EventPacket::ReleaseAll,
            EventPacket::LedState {
                caps: true,
                num: false,
                scroll: true,
            },
            EventPacket::Heartbeat { seq: 0xDEADBEEF },
            EventPacket::HeartbeatAck { seq: 0x12345678 },
            EventPacket::ClientHello {
                client_name: "netkvm-client-日本語".into(),
                platform: Platform::MacOs,
                protocol_version: 1,
            },
        ]
    }

    #[test]
    fn roundtrip_all_packets() {
        for packet in all_packets() {
            let frame = packet.encode().unwrap();
            assert_eq!(frame[0], MAGIC);
            assert_eq!(frame.len(), HEADER_LEN + frame_payload_len(&frame));
            assert!(frame.len() <= MAX_FRAME_LEN);
            let decoded = EventPacket::decode(&frame).unwrap();
            assert_eq!(decoded, packet);
        }
    }

    fn frame_payload_len(frame: &[u8]) -> usize {
        u16::from_be_bytes([frame[2], frame[3]]) as usize
    }

    #[test]
    fn encode_into_appends() {
        let mut buf = vec![0xAA, 0xBB];
        let packet = EventPacket::ReleaseAll;
        packet.encode_into(&mut buf).unwrap();
        assert_eq!(&buf[..2], &[0xAA, 0xBB]);
        assert_eq!(EventPacket::decode(&buf[2..]).unwrap(), packet);
    }

    #[test]
    fn rejects_invalid_magic() {
        let mut frame = EventPacket::ReleaseAll.encode().unwrap();
        frame[0] = 0x00;
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::InvalidMagic(0x00))
        ));
    }

    #[test]
    fn rejects_oversized_payload() {
        let frame = [MAGIC, MSG_KEY, 0x10, 0x01]; // 4097 bytes
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::PayloadTooLarge(4097))
        ));
        let frame = [MAGIC, MSG_KEY, 0xFF, 0xFF]; // 65535 bytes
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::PayloadTooLarge(65535))
        ));
    }

    #[test]
    fn rejects_truncated_header_and_payload() {
        let short = [MAGIC, MSG_KEY];
        assert!(matches!(
            EventPacket::decode(&short),
            Err(ProtocolError::TruncatedHeader { actual: 2 })
        ));

        let mut frame = EventPacket::Key {
            hid_usage: 0x04,
            pressed: true,
        }
        .encode()
        .unwrap();
        frame.pop();
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::TruncatedPayload {
                expected: 3,
                actual: 2
            })
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut frame = EventPacket::ReleaseAll.encode().unwrap();
        frame.push(0x00);
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::TrailingBytes { .. })
        ));
    }

    #[test]
    fn rejects_unknown_message_type() {
        let frame = [MAGIC, 0xEE, 0x00, 0x00];
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::UnknownMessageType(0xEE))
        ));
    }

    #[test]
    fn rejects_malformed_payloads() {
        // invalid bool
        let frame = [MAGIC, MSG_KEY, 0x00, 0x03, 0x00, 0x04, 0x02];
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::MalformedPayload(_))
        ));
        // invalid mouse button
        let frame = [MAGIC, MSG_MOUSE_BUTTON, 0x00, 0x02, 0x09, 0x01];
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::MalformedPayload(_))
        ));
        // invalid LED flags
        let frame = [MAGIC, MSG_LED_STATE, 0x00, 0x01, 0x08];
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::MalformedPayload(_))
        ));
        // wrong payload size
        let frame = [MAGIC, MSG_HEARTBEAT, 0x00, 0x03, 0x00, 0x00, 0x01];
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::MalformedPayload(_))
        ));
        // invalid UTF-8 in ClientHello
        let frame = [
            MAGIC,
            MSG_CLIENT_HELLO,
            0x00,
            0x05,
            0x01,
            0x00,
            0x00,
            0x01,
            0xFF,
        ];
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::MalformedPayload(_))
        ));
        // invalid platform
        let frame = [MAGIC, MSG_CLIENT_HELLO, 0x00, 0x04, 0x01, 0x7F, 0x00, 0x00];
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::MalformedPayload(_))
        ));
        // name length mismatch
        let frame = [
            MAGIC,
            MSG_CLIENT_HELLO,
            0x00,
            0x05,
            0x01,
            0x00,
            0x00,
            0x02,
            b'a',
        ];
        assert!(matches!(
            EventPacket::decode(&frame),
            Err(ProtocolError::MalformedPayload(_))
        ));
    }

    #[test]
    fn rejects_too_large_client_hello() {
        let packet = EventPacket::ClientHello {
            client_name: "x".repeat(MAX_PAYLOAD_LEN),
            platform: Platform::Linux,
            protocol_version: 1,
        };
        assert!(matches!(
            packet.encode(),
            Err(ProtocolError::PayloadTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn async_framing_roundtrip_and_clean_eof() {
        let (mut a, mut b) = duplex(256);
        let packets = all_packets();
        let expected = packets.clone();
        let writer = tokio::spawn(async move {
            for packet in &packets {
                write_packet(&mut a, packet).await.unwrap();
            }
            drop(a);
        });
        for expected_packet in expected {
            let packet = read_packet(&mut b).await.unwrap().unwrap();
            assert_eq!(packet, expected_packet);
        }
        assert!(read_packet(&mut b).await.unwrap().is_none());
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn async_framing_rejects_truncated_header_and_payload() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&[MAGIC, MSG_KEY]).await.unwrap();
        drop(a);
        assert!(matches!(
            read_packet(&mut b).await,
            Err(ProtocolError::TruncatedHeader { actual: 2 })
        ));

        let (mut a, mut b) = duplex(64);
        a.write_all(&[MAGIC, MSG_KEY, 0x00, 0x03, 0x00])
            .await
            .unwrap();
        drop(a);
        assert!(matches!(
            read_packet(&mut b).await,
            Err(ProtocolError::TruncatedPayload {
                expected: 3,
                actual: 1
            })
        ));
    }

    #[tokio::test]
    async fn async_framing_rejects_oversized_without_allocation() {
        let (mut a, mut b) = duplex(64);
        // Header alone declares 65535 bytes and then closes; reader must
        // reject from the header without waiting for the payload.
        a.write_all(&[MAGIC, MSG_KEY, 0xFF, 0xFF]).await.unwrap();
        drop(a);
        assert!(matches!(
            read_packet(&mut b).await,
            Err(ProtocolError::PayloadTooLarge(65535))
        ));
    }
}
