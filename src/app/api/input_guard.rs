use crate::api::schema::{
    PaneInputPrepareParams, PaneSendKeysGuardedParams, PaneSendTextGuardedParams, ResponseResult,
};
use crate::app::atomic_target::AtomicTargetError;
use crate::app::App;

use super::responses::{encode_error, encode_success};

impl App {
    pub(super) fn handle_pane_input_prepare(
        &self,
        id: String,
        params: PaneInputPrepareParams,
    ) -> String {
        match self.prepare_pane_input_guard(&params.pane_id) {
            Ok(guard) => encode_success(
                id,
                ResponseResult::PaneInputGuard {
                    pane_id: guard.pane_id,
                    token: guard.token,
                },
            ),
            Err(error) => encode_guard_error(id, error),
        }
    }

    pub(super) fn handle_pane_send_text_guarded(
        &mut self,
        id: String,
        params: PaneSendTextGuardedParams,
    ) -> String {
        match self.send_text_guarded(&params.pane_id, &params.expected_target, params.text) {
            Ok(()) => encode_success(id, ResponseResult::Ok {}),
            Err(error) => encode_guard_error(id, error),
        }
    }

    pub(super) fn handle_pane_send_keys_guarded(
        &mut self,
        id: String,
        params: PaneSendKeysGuardedParams,
    ) -> String {
        match self.send_keys_guarded(&params.pane_id, &params.expected_target, &params.keys) {
            Ok(()) => encode_success(id, ResponseResult::Ok {}),
            Err(error) => encode_guard_error(id, error),
        }
    }
}

fn encode_guard_error(id: String, error: AtomicTargetError) -> String {
    let code = match error {
        AtomicTargetError::Unavailable => "pane_not_found",
        AtomicTargetError::Mismatch => "pane_input_target_mismatch",
        AtomicTargetError::InvalidKey => "invalid_key",
        AtomicTargetError::SendFailed => "pane_send_failed",
    };
    encode_error(id, code, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::schema::{Method, Request, SuccessResponse};
    use crate::config::Config;
    use crate::workspace::Workspace;

    #[tokio::test]
    async fn prepare_and_guarded_send_use_standard_envelopes_and_same_token() {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        app.state.workspaces = vec![Workspace::test_new("input-guard")];
        app.state.ensure_test_terminals();
        let root_pane = app.state.workspaces[0].tabs[0].root_pane;
        let (runtime, mut sent_bytes) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 1);
        app.state.insert_test_runtime(root_pane, runtime);
        let expected_pane_id = app
            .public_pane_id(0, app.state.workspaces[0].tabs[0].root_pane)
            .unwrap();

        let prepared: SuccessResponse = serde_json::from_str(&app.handle_api_request(Request {
            id: "prepare-1".into(),
            method: Method::PaneInputPrepare(PaneInputPrepareParams {
                pane_id: expected_pane_id.clone(),
            }),
        }))
        .unwrap();
        assert_eq!(prepared.id, "prepare-1");
        let ResponseResult::PaneInputGuard { pane_id, token } = prepared.result else {
            panic!("expected pane_input_guard result");
        };
        assert_eq!(pane_id, expected_pane_id);
        assert!(!token.is_empty());

        let sent: SuccessResponse = serde_json::from_str(&app.handle_api_request(Request {
            id: "send-1".into(),
            method: Method::PaneSendTextGuarded(PaneSendTextGuardedParams {
                pane_id: pane_id.clone(),
                expected_target: token,
                text: "hello".into(),
            }),
        }))
        .unwrap();
        assert_eq!(sent.id, "send-1");
        assert!(matches!(sent.result, ResponseResult::Ok {}));
        assert_eq!(sent_bytes.try_recv().unwrap(), bytes::Bytes::from("hello"));
        assert!(sent_bytes.try_recv().is_err());
    }
}
