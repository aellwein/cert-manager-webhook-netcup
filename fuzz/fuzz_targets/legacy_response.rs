//! Decoding any body as an answer of the legacy API gives values or an error, and never panics.

#![no_main]

#[allow(dead_code)] // The target calls some of the functions of the file.
#[path = "../../src/netcup/wire.rs"]
mod wire;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|body: &[u8]| {
    if let Ok(reply) = wire::legacy_reply(body) {
        let _ = wire::session(reply.data.clone());
        let _ = wire::zone(reply.data.clone());
        let _ = wire::records(reply.data);
    }
});
