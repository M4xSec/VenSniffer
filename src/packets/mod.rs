//! Packet inspection: capture buffer, dissectors, filters, conversations and detectors

// wire formats are full of deliberate narrowing, short names and long tables
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::struct_excessive_bools,
    // tables of names and numbers: one line per entry reads better than merged ones
    clippy::match_same_arms,
    clippy::unreadable_literal,
    clippy::float_cmp,
    // the dissectors share one shape: they all return an option
    clippy::unnecessary_wraps,
    clippy::map_unwrap_or,
    clippy::semicolon_if_nothing_returned
)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::print_stdout,
        clippy::format_collect,
        clippy::assert_is_empty
    )
)]

pub mod detect;
pub mod dissect;
pub mod engine;
pub mod explain;
pub mod export;
pub mod fields;
pub mod filter;
pub mod follow;
pub mod hpack;
mod hpack_tables;
pub mod owners;
pub mod proto;
pub mod record;
pub mod state;
pub mod stream;
pub mod tlsdec;
pub mod tree;
pub mod tshark;

#[cfg(test)]
mod tests;
