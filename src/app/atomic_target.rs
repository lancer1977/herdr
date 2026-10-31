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
    event_sequence: u64,
    content_sequence: u64,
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
        put_u64(&mut hash, target.event_sequence);
        put_u64(&mut hash, target.content_sequence);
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
            token: self
                .atomic_target_guard
                .as_ref()
                .ok_or(AtomicTargetError::Unavailable)?
                .token(&target),
        })
    }

    pub(crate) fn send_text_guarded(
        &mut self,
        pane_id: &str,
        expected_target: &str,
        text: String,
    ) -> Result<(), AtomicTargetError> {
        let target = self.input_target_fingerprint(pane_id)?;
        if !self
            .atomic_target_guard
            .as_ref()
            .ok_or(AtomicTargetError::Unavailable)?
            .matches(expected_target, &target)
        {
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
        if !self
            .atomic_target_guard
            .as_ref()
            .ok_or(AtomicTargetError::Unavailable)?
            .matches(expected_target, &target)
        {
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
            event_sequence: self
                .event_hub
                .input_guard_sequence()
                .ok_or(AtomicTargetError::Unavailable)?,
            content_sequence: runtime.content_seq(),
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
            event_sequence: 3,
            content_sequence: 4,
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

        let mut variants = Vec::new();
        let mut changed = target();
        changed.terminal_revision += 1;
        variants.push(changed);
        let mut changed = target();
        changed.event_sequence += 1;
        variants.push(changed);
        let mut changed = target();
        changed.content_sequence += 1;
        variants.push(changed);
        let mut changed = target();
        changed.workspace_id.push('x');
        variants.push(changed);
        let mut changed = target();
        changed.pane_id.push('x');
        variants.push(changed);
        let mut changed = target();
        changed.terminal_id.push('x');
        variants.push(changed);
        let mut changed = target();
        changed.child_pid = Some(43);
        variants.push(changed);
        let mut changed = target();
        changed.managed_identity.push('x');
        variants.push(changed);
        for changed in variants {
            assert!(!guard.matches(&token, &changed));
        }
        assert!(!AtomicTargetGuard {
            nonce: [8; NONCE_BYTES]
        }
        .matches(&token, &target()));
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
    fn app_with_target() -> (crate::app::App, String, tokio::sync::mpsc::Receiver<Bytes>) {
        let (_, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = crate::app::App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        app.state.workspaces = vec![crate::workspace::Workspace::test_new("guard")];
        app.state.ensure_test_terminals();
        let pane = app.state.workspaces[0].tabs[0].root_pane;
        let public = app.public_pane_id(0, pane).unwrap();
        let (runtime, rx) = crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 1);
        app.state.insert_test_runtime(pane, runtime);
        (app, public, rx)
    }

    #[tokio::test]
    async fn unchanged_guard_sends_once_and_keys_enqueue_atomically() {
        let (mut app, pane, mut rx) = app_with_target();
        let guard = app.prepare_pane_input_guard(&pane).unwrap();
        assert_eq!(guard.pane_id, pane);
        app.send_text_guarded(&pane, &guard.token, "hello".into())
            .unwrap();
        assert_eq!(rx.try_recv().unwrap(), Bytes::from("hello"));
        app.send_keys_guarded(&pane, &guard.token, &["a".into(), "b".into()])
            .unwrap();
        assert_eq!(rx.try_recv().unwrap(), Bytes::from("ab"));
        assert!(rx.try_recv().is_err());
        assert_eq!(
            app.send_keys_guarded(&pane, &guard.token, &["a".into(), "not-a-key".into()]),
            Err(AtomicTargetError::InvalidKey)
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn changed_generation_restart_and_missing_nonce_never_enqueue() {
        let (mut app, pane, mut rx) = app_with_target();
        let token = app.prepare_pane_input_guard(&pane).unwrap().token;
        app.event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneFocused,
            data: crate::api::schema::EventData::PaneFocused {
                pane_id: pane.clone(),
                workspace_id: app.public_workspace_id(0),
            },
        });
        // Same visible target after intervening lifecycle activity must reject.
        assert_eq!(
            app.send_text_guarded(&pane, &token, "denied".into()),
            Err(AtomicTargetError::Mismatch)
        );
        let token = app.prepare_pane_input_guard(&pane).unwrap().token;
        app.atomic_target_guard = Some(AtomicTargetGuard::new().unwrap());
        assert_eq!(
            app.send_text_guarded(&pane, &token, "denied".into()),
            Err(AtomicTargetError::Mismatch)
        );
        app.atomic_target_guard = None;
        assert_eq!(
            app.prepare_pane_input_guard(&pane),
            Err(AtomicTargetError::Unavailable)
        );
        assert_eq!(
            app.send_text_guarded(&pane, &token, "denied".into()),
            Err(AtomicTargetError::Unavailable)
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn target_replacement_and_content_revision_never_enqueue() {
        let (mut app, pane, mut rx) = app_with_target();
        let token = app.prepare_pane_input_guard(&pane).unwrap().token;
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        app.state.terminals.get_mut(&terminal_id).unwrap().revision += 1;
        assert_eq!(
            app.send_text_guarded(&pane, &token, "denied".into()),
            Err(AtomicTargetError::Mismatch)
        );
        let token = app.prepare_pane_input_guard(&pane).unwrap().token;
        app.lookup_runtime_sender(0, pane_id)
            .unwrap()
            .test_process_pty_bytes(b"output");
        assert_eq!(
            app.send_text_guarded(&pane, &token, "denied".into()),
            Err(AtomicTargetError::Mismatch)
        );
        assert!(rx.try_recv().is_err());
    }
    #[tokio::test]
    async fn replacement_terminal_under_same_public_pane_rejects_old_guard() {
        let (mut app, pane, mut old_rx) = app_with_target();
        let token = app.prepare_pane_input_guard(&pane).unwrap().token;
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let replacement = crate::terminal::TerminalId::alloc();
        app.state.terminals.insert(
            replacement.clone(),
            crate::terminal::TerminalState::new(replacement.clone(), "/tmp".into()),
        );
        app.state.workspaces[0].tabs[0]
            .panes
            .get_mut(&pane_id)
            .unwrap()
            .attached_terminal_id = replacement;
        let (runtime, mut new_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 1);
        app.state.insert_test_runtime(pane_id, runtime);
        assert_eq!(
            app.send_text_guarded(&pane, &token, "denied".into()),
            Err(AtomicTargetError::Mismatch)
        );
        assert!(old_rx.try_recv().is_err());
        assert!(new_rx.try_recv().is_err());
    }
}
