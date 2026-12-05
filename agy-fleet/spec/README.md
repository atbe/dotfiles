# agy-fleet models

TLA+ models of the three agy-fleet flows where step order decides whether
the result is right, checked with [everystate](https://github.com/mattzcarey/everystate).

```sh
cd agy-fleet/spec
everystate -config SlackRelay.cfg SlackRelay.tla          # 0: holds
everystate -config SlackRelayTrustPage.cfg SlackRelay.tla # 12: the bug it guards against
everystate -config LoginMigrate.cfg LoginMigrate.tla      # 0
everystate -config LoginMigrateOldOrder.cfg LoginMigrate.tla  # 12
everystate -config LoginMigrateReturning.cfg LoginMigrate.tla # 0
everystate -config LoginMigrateKeepExisting.cfg LoginMigrate.tla # 12
everystate -config MCRestart.cfg MCRestart.tla            # 0
everystate -config MCRestartNoVerify.cfg MCRestart.tla    # 12
```

`go test ./...` (one level up) then checks that the real code follows the
models. It runs agy-fleet against real tmux with a fake agy, records each
step to `$AGY_FLEET_TRACE/<Spec>.jsonl` (see `observe` in `host.go`), and runs
`everystate conform` on the trace with no unlogged steps. It also checks
that a run does *not* conform to the broken models.

## SlackRelay: `slack`, `slack-finish` (slack.go)

| Action | Code |
|---|---|
| Spawn, Sibling, Timeout, Exchange, ExchangeFails | mcp-remote (the fake logs its own) |
| BuildURL | `hostSlackURL` |
| Approve | the user, in a browser |
| Relay, Report, GiveUp | `hostSlackFinish` |

`NoFalseOK`: report ok only if a token was saved. The success page is served
*before* the token exchange, so trusting the page (`TrustPage=TRUE`) violates
this invariant. `LinkRedeemable`: the link names a flow whose verifier is on
disk. Bounds: 3 flows.

## LoginMigrate: `login`, `finish` (login.go, restartWith in restart.go)

| Action | Code |
|---|---|
| Refresh | a running agy session rotating a plugin token |
| StopAll | stop phase of `restartWith` |
| Read, Write | `migrateSecrets` |
| Launch | launch phase of `restartWith` |

`SignedInAfterLogin`: after login, the new scope holds the latest token. If
the migration runs while sessions are up (`StopFirst=FALSE`, the old bash
order), a session can refresh between Read and Write, and Write copies a
stale token. Bounds: tokens up to `MaxIssued`=4.

`Returning=TRUE` switches back to an account used before, which already
has an older entry. Migration overwrites it with the entry the sessions were
using. Keeping the existing entry (`KeepExisting=TRUE`, the earlier behaviour)
leaves the plugin signed out.

## Restart: `restart`, `finish` (restartWith in restart.go)

| Action | Code |
|---|---|
| Record | manifest written before anything is stopped |
| Stop | `stopPane` |
| Launch | `launchPane` (only after every pane is stopped) |
| Check, Nudge, Verify | settle checks in `launchPane` |

`NoFalseOK`: a pane is reported ok only if it holds its own conversation
after the resume note. Without the final check (`VerifyAfterNudge=FALSE`),
an agy that switches conversations on its first input is reported ok.
`RecordedBeforeStop`, `OneHolder`: no conversation is held by two panes.
Bounds: 2 panes. `MCRestart.tla` supplies the per-pane `Want` map.

Not modelled: ssh transport, multiple hosts (each host runs the same flow
independently), and agy internals beyond the presence lock.
