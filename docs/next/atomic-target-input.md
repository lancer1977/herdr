# Guarded pane input

The JSON API can bind a pane input operation to the exact target observed by a
caller. Prepare a target first:

```json
{"id":"prepare-1","method":"pane.input.prepare","params":{"pane_id":"workspace:tab/pane"}}
```

The standard response envelope contains a `result` tagged `pane_input_guard`
with `pane_id` and `token`. Pass that token to exactly one guarded send:

```json
{"id":"send-1","method":"pane.send_text_guarded","params":{"pane_id":"workspace:tab/pane","expected_target":"TOKEN","text":"hello"}}
```

`pane.send_keys_guarded` has the same `pane_id` and required
`expected_target`, followed by a `keys` array. A missing, malformed, or stale
token returns an error and performs no write. The comparison and enqueue happen
within the same serialized application operation.

The CLI equivalents are:

```text
herdr pane prepare-input PANE
herdr pane send-text-guarded PANE --expected-target TOKEN -- TEXT
herdr pane send-keys-guarded PANE --expected-target TOKEN -- KEY...
```

The guarded send commands retain the quiet-success behavior of the legacy send
commands.

This local source candidate also binds the guard to terminal content and a
server event-order watermark. Any intervening server event, including unrelated
activity, conservatively invalidates the guard. Prepare and ask for approval
again; never silently retry a send. A missing secure random source disables
guarded input without disabling other server use. The token qualifies
Herdr-managed state, not a physical foreground-process identity. This patch is
not a released or deployed runtime capability.
