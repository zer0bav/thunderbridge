//! ProtonMail API client and login flow.

pub mod attachments;
pub mod auth;
pub mod client;
pub mod crypto;
pub mod events;
pub mod humanverify;
pub mod mail;
pub mod messages;
pub mod send;

pub use client::Client;
