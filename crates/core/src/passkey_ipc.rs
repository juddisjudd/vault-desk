use std::io::{Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

const MAX_MESSAGE: usize = 256 * 1024;

pub fn pipe_name(user_sid: &str) -> String {
    format!(r"\\.\pipe\vault-desk-passkeys-{user_sid}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Request {
    Status,
    Create(CreateRequest),
    Assert(AssertRequest),
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRequest {
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub excluded: Vec<Vec<u8>>,
    pub user_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertRequest {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    pub allowed: Vec<Vec<u8>>,
    pub user_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    Status { unlocked: bool },
    Created { authenticator_data: Vec<u8> },
    Asserted { credential_id: Vec<u8>, authenticator_data: Vec<u8>, signature: Vec<u8>, user_handle: Vec<u8> },
    Refused { reason: Refusal },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    Cancelled,
    AlreadySaved,
    NoPasskey,
    Failed(String),
}

pub fn write_message<T: Serialize>(out: &mut impl Write, message: &T) -> Result<()> {
    let body = serde_json::to_vec(message).map_err(|e| Error::Protocol(e.to_string()))?;
    let len = u32::try_from(body.len()).map_err(|_| Error::Protocol("message too long".into()))?;
    out.write_all(&len.to_be_bytes()).and_then(|()| out.write_all(&body)).and_then(|()| out.flush())?;
    Ok(())
}

pub fn read_message<T: DeserializeOwned>(input: &mut impl Read) -> Result<T> {
    let mut len = [0u8; 4];
    input.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(Error::Protocol(format!("passkey message of {len} bytes")));
    }
    let mut body = vec![0; len];
    input.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|e| Error::Protocol(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{AssertRequest, Refusal, Request, Response, read_message, write_message};

    #[test]
    fn messages_survive_the_pipe_framing() {
        let request = Request::Assert(AssertRequest {
            rp_id: "example.com".into(),
            client_data_hash: vec![1; 32],
            allowed: vec![vec![2; 16]],
            user_verified: true,
        });
        let mut wire = Vec::new();
        write_message(&mut wire, &request).unwrap();
        write_message(&mut wire, &Response::Refused { reason: Refusal::Failed("x".into()) }).unwrap();
        let mut input = wire.as_slice();
        assert_eq!(read_message::<Request>(&mut input).unwrap(), request);
        assert!(matches!(read_message::<Response>(&mut input).unwrap(), Response::Refused { .. }));
        assert!(read_message::<Request>(&mut &[0u8, 0, 0, 0][..]).is_err());
    }
}
