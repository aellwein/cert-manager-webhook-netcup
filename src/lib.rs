//! The clients of the netcup DNS APIs that the webhook is built on. They use nothing of the
//! webhook, so that they can become a crate of their own.

pub mod netcup;
