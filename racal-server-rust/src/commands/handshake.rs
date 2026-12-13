//! NC / NO handshake and heartbeat.

use crate::error::Result;
use crate::protocol::Request;

use super::Deps;

pub fn handle(_request: &Request, _deps: &Deps) -> Result<Vec<u8>> {
    Ok(Vec::new())
}
