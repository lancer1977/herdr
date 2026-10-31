use bytes::Bytes;
use sha2::{Digest, Sha256};

use crate::app::api_helpers::encode_api_keys;

const NONCE_BYTES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PaneInputGuard {
    pub(crate) pane_id: String,
    pub(crate) token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetFingerprint {
    workspace_id: String,
    pane_id: String,
    terminal_id: String,
    terminal_revision: u64,
    child_pid: Option<u32>,
    managed_identity: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtomicTargetError {
    Unavailable,
    Mismatch,
    InvalidKey,
    SendFailed,
}

impl std::fmt::Display for AtomicTargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "pane input target is unavailable",
            Self::Mismatch => "pane input target changed; prepare a new guard",
            Self::InvalidKey => "unsupported key",
            Self::SendFailed => "pane input could not be queued",
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AtomicTargetGuard {
    nonce: [u8; NONCE_BYTES],
}

impl AtomicTargetGuard {
    pub(crate) fn new() -> std::io::Result<Self> {
        let mut nonce = [0; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|err| {
            std::io::Error::other(format!("secure random source unavailable: {err}"))
        })?;
        Ok(Self { nonce })
    }

    fn token(&self, target: &TargetFingerprint) -> String {
        let mut hash = Sha256::new();
        put_bytes(&mut hash, &self.nonce);
        put_str(&mut hash, &target.workspace_id);
        put_str(&mut hash, &target.pane_id);
        put_str(&mut hash, &target.terminal_id);
        put_u64(&mut hash, target.terminal_revision);
        match target.child_pid {
            Some(pid) => {
                put_u64(&mut hash, 1);
                put_u64(&mut hash, u64::from(pid));
            }
            None => put_u64(&mut hash, 0),
        }
        put_str(&mut hash, &target.managed_identity);
        format!("{:x}", hash.finalize())
    }

    fn matches(&self, token: &str, target: &TargetFingerprint) -> bool {
        token.len() == 64
            && token
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            && self.token(target).as_bytes() == token.as_bytes()
    }
}

fn put_bytes(hash: &mut Sha256, value: &[u8]) {
    put_u64(hash, value.len() as u64);
    hash.update(value);
}

fn put_str(hash: &mut Sha256, value: &str) {
    put_bytes(hash, value.as_bytes());
}

fn put_u64(hash: &mut Sha256, value: u64) {
    hash.update(value.to_be_bytes());
}

impl crate::app::App {
    pub(crate) fn prepare_pane_input_guard(
        &self,
        pane_id: &str,
    ) -> Result<PaneInputGuard, AtomicTargetError> {
        let target = self.input_target_fingerprint(pane_id)?;
        Ok(PaneInputGuard {
            pane_id: target.pane_id.clone(),
            token: self.atomic_target_guard.token(&target),
        })
    }

    pub(crate) fn send_text_guarded(
        &mut self,
        pane_id: &str,
        expected_target: &str,
        text: String,
    ) -> Result<(), AtomicTargetError> {
        let target = self.input_target_fingerprint(pane_id)?;
        if !self.atomic_target_guard.matches(expected_target, &target) {
            return Err(AtomicTargetError::Mismatch);
        }
        let (ws_idx, resolved_pane_id) = self
            .parse_pane_id(pane_id)
            .ok_or(AtomicTargetError::Unavailable)?;
        let runtime = self
            .lookup_runtime_sender(ws_idx, resolved_pane_id)
            .ok_or(AtomicTargetError::Unavailable)?;
        runtime
            .try_send_bytes(Bytes::from(text))
            .map_err(|_| AtomicTargetError::SendFailed)
    }

    pub(crate) fn send_keys_guarded(
        &mut self,
        pane_id: &str,
        expected_target: &str,
        keys: &[String],
    ) -> Result<(), AtomicTargetError> {
        let target = self.input_target_fingerprint(pane_id)?;
        if !self.atomic_target_guard.matches(expected_target, &target) {
            return Err(AtomicTargetError::Mismatch);
        }
        let (ws_idx, resolved_pane_id) = self
            .parse_pane_id(pane_id)
            .ok_or(AtomicTargetError::Unavailable)?;
        let runtime = self
            .lookup_runtime_sender(ws_idx, resolved_pane_id)
            .ok_or(AtomicTargetError::Unavailable)?;
        let encoded = encode_api_keys(runtime, keys).map_err(|_| AtomicTargetError::InvalidKey)?;
        let bytes = encoded.into_iter().flatten().collect::<Vec<_>>();
        runtime
            .try_send_bytes(Bytes::from(bytes))
            .map_err(|_| AtomicTargetError::SendFailed)
    }

    fn input_target_fingerprint(
        &self,
        pane_id: &str,
    ) -> Result<TargetFingerprint, AtomicTargetError> {
        let (ws_idx, resolved_pane_id) = self
            .parse_pane_id(pane_id)
            .ok_or(AtomicTargetError::Unavailable)?;
        let public_pane_id = self
            .public_pane_id(ws_idx, resolved_pane_id)
            .ok_or(AtomicTargetError::Unavailable)?;
        let terminal_id = self
            .state
            .terminal_id_for_pane(ws_idx, resolved_pane_id)
            .ok_or(AtomicTargetError::Unavailable)?;
        let terminal = self
            .state
            .terminals
            .get(&terminal_id)
            .ok_or(AtomicTargetError::Unavailable)?;
        let runtime = self
            .lookup_runtime_sender(ws_idx, resolved_pane_id)
            .ok_or(AtomicTargetError::Unavailable)?;
        Ok(TargetFingerprint {
            workspace_id: self.public_workspace_id(ws_idx),
            pane_id: public_pane_id,
            terminal_id: terminal.id.to_string(),
            terminal_revision: terminal.revision,
            child_pid: runtime.child_pid(),
            managed_identity: terminal.input_guard_identity(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> TargetFingerprint {
        TargetFingerprint {
            workspace_id: "w:p".into(),
            pane_id: "w:p1".into(),
            terminal_id: "term-1".into(),
            terminal_revision: 7,
            child_pid: Some(42),
            managed_identity: "codex\0session-1".into(),
        }
    }

    #[test]
    fn token_is_lowercase_hex_and_changes_with_each_target_component() {
        let guard = AtomicTargetGuard {
            nonce: [7; NONCE_BYTES],
        };
        let token = guard.token(&target());
        assert_eq!(token.len(), 64);
        assert!(token
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
        assert!(guard.matches(&token, &target()));

        let mut changed = target();
        changed.terminal_revision += 1;
        assert!(!guard.matches(&token, &changed));
    }

    #[test]
    fn malformed_or_uppercase_tokens_fail_closed() {
        let guard = AtomicTargetGuard {
            nonce: [9; NONCE_BYTES],
        };
        let token = guard.token(&target());
        assert!(!guard.matches(&token[..63], &target()));
        assert!(!guard.matches(&token.to_ascii_uppercase(), &target()));
        assert!(!guard.matches(&format!("{token}0"), &target()));
    }
}
