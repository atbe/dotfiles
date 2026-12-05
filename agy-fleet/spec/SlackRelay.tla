---------------------------- MODULE SlackRelay ----------------------------
(* agy-fleet slack: finish the Slack MCP sign-in for an agy whose mcp-remote  *)
(* helper waits on localhost:3118 on a machine reached over ssh.               *)
(*                                                                            *)
(* The environment: agy (re)spawns a helper; each helper starts a flow and    *)
(* saves its PKCE verifier under the flow's state; sibling agy sessions start  *)
(* helpers that cannot bind the port but still save verifiers; a helper gives  *)
(* up after its auth timeout and agy spawns another. A listener redeems any    *)
(* state whose verifier is on disk (mcp-remote useAuthorizationState). The     *)
(* success page is served when the code arrives; the token exchange follows   *)
(* and can fail.                                                               *)
(*                                                                            *)
(* agy-fleet (slack.go): BuildURL = hostSlackURL, Approve = the user,         *)
(* Relay = hostSlackFinish's GET to the listener, Report = its verdict.       *)
EXTENDS Naturals, FiniteSets

CONSTANTS Flows,        \* states the helpers can pick (model values)
          None,
          WaitsForListener, \* Relay waits for a respawned listener (slack.go)
          TrustPage     \* broken variant: report ok on the success page alone

VARIABLES listener,  \* flow of the helper bound to the port, or None
          verifiers, \* flows whose verifier file is on disk
          url,       \* flow the printed link names, or None
          code,      \* flow the user approved (code in the callback), or None
          got,       \* flow of a code the listener received, awaiting exchange
          token,     \* a token file was written
          report     \* "none", "ok" or "failed"

vars == <<listener, verifiers, url, code, got, token, report>>

TypeOK ==
    /\ listener \in Flows \cup {None}
    /\ verifiers \subseteq Flows
    /\ url \in Flows \cup {None}
    /\ code \in Flows \cup {None}
    /\ got \in Flows \cup {None}
    /\ token \in BOOLEAN
    /\ report \in {"none", "ok", "failed"}

Init ==
    /\ listener = None /\ verifiers = {} /\ url = None /\ code = None
    /\ got = None /\ token = FALSE /\ report = "none"

\* ---- environment ----
Spawn(f) ==           \* agy starts a helper; it binds the port and saves its verifier
    /\ listener = None /\ f \notin verifiers
    /\ listener' = f /\ verifiers' = verifiers \cup {f}
    /\ UNCHANGED <<url, code, got, token, report>>

Sibling(f) ==         \* another session's helper cannot bind but saves a verifier
    /\ f \notin verifiers
    /\ verifiers' = verifiers \cup {f}
    /\ UNCHANGED <<listener, url, code, got, token, report>>

Timeout ==            \* auth timeout: the helper exits (its verifier stays on disk)
    /\ listener # None /\ got = None
    /\ listener' = None
    /\ UNCHANGED <<verifiers, url, code, got, token, report>>

Exchange ==           \* the listener redeems the code with the verifier on disk
    /\ got # None /\ got \in verifiers
    /\ token' = TRUE /\ got' = None /\ listener' = None
    /\ verifiers' = verifiers \ {got}
    /\ UNCHANGED <<url, code, report>>

ExchangeFails ==      \* Slack refuses the code (expired, already used)
    /\ got # None
    /\ got' = None
    /\ UNCHANGED <<listener, verifiers, url, code, token, report>>

\* ---- agy-fleet and the user ----
BuildURL ==           \* hostSlackURL: a listener is up; name a saved flow
    /\ url = None /\ listener # None
    /\ \E f \in verifiers : url' = f
    /\ UNCHANGED <<listener, verifiers, code, got, token, report>>

Approve ==            \* the user approves the link in a browser
    /\ url # None /\ code = None
    /\ code' = url
    /\ UNCHANGED <<listener, verifiers, url, got, token, report>>

Relay ==              \* hostSlackFinish: GET the callback on the listener
    /\ code # None /\ report = "none" /\ got = None
    /\ IF listener # None /\ code \in verifiers
       THEN /\ got' = code
            /\ report' = IF TrustPage THEN "ok" ELSE report
       ELSE IF listener = None /\ WaitsForListener
            THEN FALSE                       \* keep waiting for a respawn
            ELSE /\ report' = "failed" /\ UNCHANGED got
    /\ UNCHANGED <<listener, verifiers, url, code, token>>

Report ==             \* hostSlackFinish: ok only when a token file appeared
    /\ report = "none" /\ code # None /\ got = None
    /\ token
    /\ report' = "ok"
    /\ UNCHANGED <<listener, verifiers, url, code, got, token>>

GiveUp ==             \* hostSlackFinish: no token within its wait
    /\ report = "none" /\ code # None /\ ~token
    /\ report' = "failed"
    /\ UNCHANGED <<listener, verifiers, url, code, got, token>>

Next ==
    \/ \E f \in Flows : Spawn(f) \/ Sibling(f)
    \/ Timeout \/ Exchange \/ ExchangeFails
    \/ BuildURL \/ Approve \/ Relay \/ Report \/ GiveUp

Spec == Init /\ [][Next]_vars

\* The promise: "ok Slack signed in" is printed only if a token was saved.
NoFalseOK == report = "ok" => token

\* The link names a flow some listener can redeem (its verifier is on disk
\* when built), so a sibling's newer verifier does not make a dead link.
LinkRedeemable == (url # None /\ code = None /\ ~token) => url \in verifiers
=============================================================================
