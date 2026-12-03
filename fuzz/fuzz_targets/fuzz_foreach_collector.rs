//! Fuzz target for `ForeachCollector` NGC `QueryResponse` stream state machine
//! (`NGC-020`, `NGC-096`, `ADR-035`).
#![no_main]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use gap_ngc_sdk::foreach::ForeachCollector;
use gap_proto::ngc::v1::{QueryResponse, query_response};
use libfuzzer_sys::fuzz_target;
use prost::Message as _;

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_FRAMES: usize = 64;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT_BYTES {
        return;
    }

    let slots = usize::from(data[0] % 16) + 1;
    let mut buffering = ForeachCollector::new(slots);
    let mut validating = ForeachCollector::new(slots);

    let mut rest = &data[1..];
    let mut frames_seen = 0_usize;
    let mut buff_err = false;
    let mut val_err = false;

    while rest.len() >= 2 && frames_seen < MAX_FRAMES {
        let frame_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        rest = &rest[2..];
        if frame_len > rest.len() {
            break;
        }
        let frame_bytes = &rest[..frame_len];
        rest = &rest[frame_len..];
        frames_seen += 1;

        let Ok(resp) = QueryResponse::decode(frame_bytes) else {
            continue;
        };
        match resp.chunk {
            Some(query_response::Chunk::Rows(chunk)) => {
                if !val_err && validating.observe_chunk(&chunk).is_err() {
                    val_err = true;
                }
                if !buff_err && buffering.push_chunk(chunk).is_err() {
                    buff_err = true;
                }
            }
            Some(query_response::Chunk::Complete(comp)) => {
                if !val_err && validating.observe_complete(comp.clone()).is_err() {
                    val_err = true;
                }
                if !buff_err && buffering.observe_complete(comp).is_err() {
                    buff_err = true;
                }
            }
            None => {}
        }
        if buff_err != val_err {
            std::process::abort();
        }
    }

    if !buff_err && !val_err {
        let b_res = buffering.finish();
        let v_res = validating.finish_validation();
        if b_res.is_ok() != v_res.is_ok() {
            std::process::abort();
        }
    }
});
