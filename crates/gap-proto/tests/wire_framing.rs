//! Unit and edge-case tests for `GAPB` v1 binary Protobuf wire framing (`OPS-057`, `FED-029`).
#![forbid(unsafe_code)]

use std::io::{self, Cursor, ErrorKind, Read};

use bytes::Bytes;
use gap_proto::wire::{
    DEFAULT_MAX_FRAME_BYTES, GAPB_FLAG_BATCH, GAPB_FLAG_REQUEST, GAPB_FLAG_RESPONSE,
    GAPB_HEADER_LEN, GAPB_MAGIC, GAPB_VERSION_V1, GapWireBatchRequest, GapWireBatchResponse,
    GapWireControl, GapWireError, GapWireFrame, GapWireHeader, GapWireRequest, GapWireResponse,
    WireFrameError, decode_frame, encode_frame, gap_wire_frame::Payload, is_gapb_magic,
    parse_frame_header, read_frame_sync, try_read_frame_sync, write_frame_sync,
};

fn sample_request(stream_id: u64) -> GapWireRequest {
    GapWireRequest {
        stream_id,
        query: "query Ping { ping }".to_owned(),
        operation_name: "Ping".to_owned(),
        variables_json: Bytes::from_static(br#"{"id":1}"#),
        extensions_json: Bytes::from_static(br#"{"trace":true}"#),
        idempotency_key: format!("idem-{stream_id}"),
        headers: vec![
            GapWireHeader {
                key: "x-custom".to_owned(),
                value: "alpha".to_owned(),
            },
            GapWireHeader {
                key: "accept".to_owned(),
                value: "application/graphql-response+json".to_owned(),
            },
        ],
        media_type: "application/graphql-response+json".to_owned(),
    }
}

fn sample_response(stream_id: u64, cache_hit: bool) -> GapWireResponse {
    GapWireResponse {
        stream_id,
        status_code: 200,
        body_json: Bytes::from_static(br#"{"data":{"ping":"pong"}}"#),
        content_type: "application/graphql-response+json".to_owned(),
        cache_hit,
    }
}

// spec: OPS-057
#[test]
fn gapb_magic_prefix_detection() {
    assert!(!is_gapb_magic(b""));
    assert!(!is_gapb_magic(b"GAP"));
    assert!(!is_gapb_magic(b"{"));
    assert!(!is_gapb_magic(b"POST /graphql HTTP/1.1"));
    assert!(!is_gapb_magic(b"HTTP/1.1 200 OK"));
    assert!(is_gapb_magic(b"GAPB"));
    assert!(is_gapb_magic(b"GAPB\x01\x02\x00\x00\x00\x10"));
}

// spec: OPS-057, FED-029
#[test]
fn all_seven_payload_variants_roundtrip_with_expected_flags() {
    let cases = [
        (
            GapWireFrame {
                payload: Some(Payload::Request(sample_request(11))),
            },
            GAPB_FLAG_REQUEST,
        ),
        (
            GapWireFrame {
                payload: Some(Payload::Response(sample_response(11, true))),
            },
            GAPB_FLAG_RESPONSE,
        ),
        (
            GapWireFrame {
                payload: Some(Payload::BatchRequest(GapWireBatchRequest {
                    batch_id: 77,
                    requests: vec![sample_request(1), sample_request(2)],
                })),
            },
            GAPB_FLAG_BATCH | GAPB_FLAG_REQUEST,
        ),
        (
            GapWireFrame {
                payload: Some(Payload::BatchResponse(GapWireBatchResponse {
                    batch_id: 77,
                    responses: vec![sample_response(1, false), sample_response(2, true)],
                })),
            },
            GAPB_FLAG_BATCH | GAPB_FLAG_RESPONSE,
        ),
        (
            GapWireFrame {
                payload: Some(Payload::Ping(GapWireControl { nonce: 0xdead_beef })),
            },
            0,
        ),
        (
            GapWireFrame {
                payload: Some(Payload::Pong(GapWireControl { nonce: 0xdead_beef })),
            },
            0,
        ),
        (
            GapWireFrame {
                payload: Some(Payload::Error(GapWireError {
                    stream_id: 11,
                    status_code: 403,
                    code: "FORBIDDEN".to_owned(),
                    message: "policy denied".to_owned(),
                })),
            },
            0,
        ),
    ];

    for (frame, expected_flags) in cases {
        let encoded = encode_frame(&frame, DEFAULT_MAX_FRAME_BYTES).expect("encode frame");
        assert!(encoded.len() > GAPB_HEADER_LEN);
        assert_eq!(&encoded[..4], &GAPB_MAGIC);
        assert_eq!(encoded[4], GAPB_VERSION_V1);
        assert_eq!(encoded[5], expected_flags);

        let hdr_bytes: [u8; GAPB_HEADER_LEN] = encoded[..GAPB_HEADER_LEN]
            .try_into()
            .expect("10-byte header");
        let parsed =
            parse_frame_header(&hdr_bytes, DEFAULT_MAX_FRAME_BYTES).expect("parse frame header");
        assert_eq!(parsed.version, GAPB_VERSION_V1);
        assert_eq!(parsed.flags, expected_flags);
        assert_eq!(parsed.payload_len, encoded.len() - GAPB_HEADER_LEN);

        let (decoded, consumed) =
            decode_frame(&encoded, DEFAULT_MAX_FRAME_BYTES).expect("decode frame");
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, frame);
    }
}

// spec: OPS-057, FED-029
#[test]
fn decode_frame_consumes_concatenated_pipelined_frames_sequentially() {
    let f1 = GapWireFrame {
        payload: Some(Payload::Request(sample_request(1))),
    };
    let f2 = GapWireFrame {
        payload: Some(Payload::Ping(GapWireControl { nonce: 99 })),
    };
    let f3 = GapWireFrame {
        payload: Some(Payload::BatchRequest(GapWireBatchRequest {
            batch_id: 500,
            requests: vec![sample_request(2), sample_request(3)],
        })),
    };

    let mut wire = Vec::new();
    wire.extend_from_slice(&encode_frame(&f1, DEFAULT_MAX_FRAME_BYTES).expect("f1"));
    wire.extend_from_slice(&encode_frame(&f2, DEFAULT_MAX_FRAME_BYTES).expect("f2"));
    wire.extend_from_slice(&encode_frame(&f3, DEFAULT_MAX_FRAME_BYTES).expect("f3"));

    let (d1, c1) = decode_frame(&wire, DEFAULT_MAX_FRAME_BYTES).expect("d1");
    assert_eq!(d1, f1);
    let (d2, c2) = decode_frame(&wire[c1..], DEFAULT_MAX_FRAME_BYTES).expect("d2");
    assert_eq!(d2, f2);
    let (d3, c3) = decode_frame(&wire[c1 + c2..], DEFAULT_MAX_FRAME_BYTES).expect("d3");
    assert_eq!(d3, f3);
    assert_eq!(c1 + c2 + c3, wire.len());
}

// spec: OPS-057
#[test]
fn fail_closed_on_empty_oversized_bad_magic_bad_version_truncated_and_corrupt_protobuf() {
    // Empty `payload: None` rejected on encode.
    assert_eq!(
        encode_frame(&GapWireFrame { payload: None }, 1024),
        Err(WireFrameError::EmptyPayload)
    );

    let frame = GapWireFrame {
        payload: Some(Payload::Request(sample_request(7))),
    };
    let encoded = encode_frame(&frame, DEFAULT_MAX_FRAME_BYTES).expect("encode");
    let payload_len = encoded.len() - GAPB_HEADER_LEN;

    // Zero or tight max_frame_bytes rejected on encode & parse & decode.
    assert!(matches!(
        encode_frame(&frame, 0),
        Err(WireFrameError::FrameTooLarge { max: 0, .. })
    ));
    assert_eq!(
        encode_frame(&frame, payload_len - 1),
        Err(WireFrameError::FrameTooLarge {
            len: payload_len,
            max: payload_len - 1
        })
    );
    assert_eq!(
        decode_frame(&encoded, payload_len - 1),
        Err(WireFrameError::FrameTooLarge {
            len: payload_len,
            max: payload_len - 1
        })
    );

    // Exact boundary succeeds.
    assert!(encode_frame(&frame, payload_len).is_ok());
    assert!(decode_frame(&encoded, payload_len).is_ok());

    // Bad magic rejected.
    let mut bad_magic = encoded.to_vec();
    bad_magic[0..4].copy_from_slice(b"HTTP");
    assert_eq!(
        decode_frame(&bad_magic, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::InvalidMagic(*b"HTTP"))
    );
    assert_eq!(
        decode_frame(b"HTTP", DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::InvalidMagic(*b"HTTP"))
    );

    // Unsupported version rejected.
    for bad_ver in [0_u8, 2_u8, 255_u8] {
        let mut bad = encoded.to_vec();
        bad[4] = bad_ver;
        assert_eq!(
            decode_frame(&bad, DEFAULT_MAX_FRAME_BYTES),
            Err(WireFrameError::UnsupportedVersion(bad_ver))
        );
    }

    // Zero payload length in header rejected.
    let zero_len_hdr = [b'G', b'A', b'P', b'B', GAPB_VERSION_V1, 0, 0, 0, 0, 0];
    assert_eq!(
        parse_frame_header(&zero_len_hdr, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::EmptyPayload)
    );
    assert_eq!(
        decode_frame(&zero_len_hdr, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::EmptyPayload)
    );

    // Truncated header & truncated payload rejected.
    assert_eq!(
        decode_frame(&[], DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::Truncated {
            expected: GAPB_HEADER_LEN,
            actual: 0
        })
    );
    assert_eq!(
        decode_frame(&encoded[..GAPB_HEADER_LEN - 1], DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::Truncated {
            expected: GAPB_HEADER_LEN,
            actual: GAPB_HEADER_LEN - 1
        })
    );
    assert_eq!(
        decode_frame(&encoded[..encoded.len() - 1], DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::Truncated {
            expected: encoded.len(),
            actual: encoded.len() - 1
        })
    );

    // Corrupt protobuf wire bytes (wire type 7 is invalid in Protobuf).
    let mut corrupt = vec![b'G', b'A', b'P', b'B', GAPB_VERSION_V1, 0, 0, 0, 0, 2];
    corrupt.extend_from_slice(&[0x0f, 0xff]);
    assert!(matches!(
        decode_frame(&corrupt, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::Decode(_))
    ));

    // Valid protobuf with only unknown tag (99 = varint 1) yields payload == None -> fail closed!
    let mut unknown_only = vec![b'G', b'A', b'P', b'B', GAPB_VERSION_V1, 0, 0, 0, 0, 3];
    unknown_only.extend_from_slice(&[0xf8, 0x06, 0x01]);
    assert_eq!(
        decode_frame(&unknown_only, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::EmptyPayload)
    );
}

struct ChunkedInterruptReader {
    data: Vec<u8>,
    pos: usize,
    step: usize,
}

impl Read for ChunkedInterruptReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.step += 1;
        if self.step.is_multiple_of(3) {
            return Err(io::Error::new(ErrorKind::Interrupted, "simulated EINTR"));
        }
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(3).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

// spec: OPS-057, FED-029
#[test]
fn sync_read_write_helpers_handle_multiple_frames_eintr_and_eof() {
    let f1 = GapWireFrame {
        payload: Some(Payload::Request(sample_request(1))),
    };
    let f2 = GapWireFrame {
        payload: Some(Payload::Response(sample_response(1, false))),
    };

    let mut wire = Vec::new();
    write_frame_sync(&mut wire, &f1, DEFAULT_MAX_FRAME_BYTES).expect("write f1");
    write_frame_sync(&mut wire, &f2, DEFAULT_MAX_FRAME_BYTES).expect("write f2");

    let mut reader = ChunkedInterruptReader {
        data: wire.clone(),
        pos: 0,
        step: 0,
    };
    assert_eq!(
        try_read_frame_sync(&mut reader, DEFAULT_MAX_FRAME_BYTES).expect("read f1"),
        Some(f1.clone())
    );
    assert_eq!(
        read_frame_sync(&mut reader, DEFAULT_MAX_FRAME_BYTES).expect("read f2"),
        f2
    );
    assert_eq!(
        try_read_frame_sync(&mut reader, DEFAULT_MAX_FRAME_BYTES).expect("clean EOF"),
        None
    );
    assert_eq!(
        read_frame_sync(&mut reader, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::Truncated {
            expected: GAPB_HEADER_LEN,
            actual: 0
        })
    );

    // Partial header EOF fails closed even on try_read_frame_sync.
    let mut partial_hdr = Cursor::new(&wire[..5]);
    assert_eq!(
        try_read_frame_sync(&mut partial_hdr, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::Truncated {
            expected: GAPB_HEADER_LEN,
            actual: 5
        })
    );

    // Partial payload EOF fails closed.
    let mut partial_payload = Cursor::new(&wire[..GAPB_HEADER_LEN + 2]);
    assert!(matches!(
        read_frame_sync(&mut partial_payload, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::Truncated { .. })
    ));

    // Huge declared length against tiny stream never pre-allocates huge buffer and fails closed
    // either on cap or truncation.
    let huge_hdr = [
        b'G',
        b'A',
        b'P',
        b'B',
        GAPB_VERSION_V1,
        0,
        0x7f,
        0xff,
        0xff,
        0xff,
    ];
    let mut huge_cursor = Cursor::new(&huge_hdr);
    assert!(matches!(
        read_frame_sync(&mut huge_cursor, usize::MAX),
        Err(WireFrameError::Truncated { .. })
    ));
}

// spec: OPS-057
#[test]
fn decode_rejects_unknown_reserved_flags_and_flag_payload_mismatch() {
    let req = GapWireFrame {
        payload: Some(Payload::Request(GapWireRequest {
            stream_id: 1,
            query: "{ ping }".to_owned(),
            ..GapWireRequest::default()
        })),
    };
    let encoded = encode_frame(&req, DEFAULT_MAX_FRAME_BYTES).expect("encode request");

    // Unknown/reserved flag bits fail in parse_frame_header, decode_frame, and try_read_frame_sync.
    for bad_flags in [
        0x08_u8,
        0x80_u8,
        0xff_u8,
        GAPB_FLAG_BATCH,
        GAPB_FLAG_REQUEST | GAPB_FLAG_RESPONSE,
    ] {
        let mut mutated = encoded.to_vec();
        mutated[5] = bad_flags;
        let hdr: [u8; GAPB_HEADER_LEN] = mutated[..GAPB_HEADER_LEN].try_into().expect("hdr");
        assert_eq!(
            parse_frame_header(&hdr, DEFAULT_MAX_FRAME_BYTES),
            Err(WireFrameError::InvalidFlags(bad_flags))
        );
        assert_eq!(
            decode_frame(&mutated, DEFAULT_MAX_FRAME_BYTES),
            Err(WireFrameError::InvalidFlags(bad_flags))
        );
        let mut cursor = Cursor::new(&mutated);
        assert_eq!(
            try_read_frame_sync(&mut cursor, DEFAULT_MAX_FRAME_BYTES),
            Err(WireFrameError::InvalidFlags(bad_flags))
        );
    }

    // Valid flag bit that disagrees with decoded payload variant fails closed.
    let mut mismatched = encoded.to_vec();
    mismatched[5] = GAPB_FLAG_RESPONSE;
    assert_eq!(
        decode_frame(&mismatched, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::InvalidFlags(GAPB_FLAG_RESPONSE))
    );
    let mut cursor = Cursor::new(&mismatched);
    assert_eq!(
        try_read_frame_sync(&mut cursor, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::InvalidFlags(GAPB_FLAG_RESPONSE))
    );

    // Ping frame with REQUEST flag fails closed.
    let ping = GapWireFrame {
        payload: Some(Payload::Ping(GapWireControl { nonce: 7 })),
    };
    let mut ping_buf = encode_frame(&ping, DEFAULT_MAX_FRAME_BYTES)
        .expect("encode ping")
        .to_vec();
    ping_buf[5] = GAPB_FLAG_REQUEST;
    assert_eq!(
        decode_frame(&ping_buf, DEFAULT_MAX_FRAME_BYTES),
        Err(WireFrameError::InvalidFlags(GAPB_FLAG_REQUEST))
    );
}
