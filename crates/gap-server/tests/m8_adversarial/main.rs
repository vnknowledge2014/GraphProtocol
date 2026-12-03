//! Integration entrypoint mounting `tests/m8_adversarial/mod.rs` (`WP-M8-11`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../../tests/m8_adversarial/mod.rs"]
mod matrix;

mod r28_p2;
mod tier5_r11_p2_regressions;
mod tier5_r12_p2_regressions;
mod tier5_r14_p2_regressions;
mod tier5_r17_p2_regressions;
mod tier5_r18_p2_regressions;
mod tier5_r26_p2_regressions;
mod tier5_r27_p2_regressions;
mod tier5_r36_p2_regressions;
mod tier5_r38_p2_regressions;
