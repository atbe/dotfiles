------------------------------ MODULE Restart ------------------------------
(* agy-fleet restart on one machine: every tmux pane running agy is stopped,  *)
(* then relaunched with --conversation=<the one it held>, then sent a resume  *)
(* note. An agy process holds a presence lock on its conversation. agy can    *)
(* still come up on a fresh conversation (the lock is not free yet, or it     *)
(* ignores the flag), and a prompt typed during startup can land in a new     *)
(* conversation.                                                              *)
(*                                                                            *)
(* agy-fleet (restart.go): Record = the manifest line written before stopping,*)
(* Stop = stopPane, Launch = launchPane, Check = waiting for the lock,        *)
(* Nudge = sending the resume note, Verify = the final lock check + report.   *)
EXTENDS Naturals, FiniteSets

CONSTANTS Panes,      \* tmux panes running agy (model values)
          Want,       \* [pane -> conversation it held before the restart]
          Fresh,      \* stands for any conversation agy made up
          None,
          VerifyAfterNudge  \* FALSE = broken: report ok without the last check

VARIABLES held,       \* [pane -> conversation its agy holds, Fresh, or None]
          phase,      \* [pane -> step of its restart]
          recorded,   \* panes whose conversation is in the manifest
          report      \* [pane -> "none", "ok", "wrong"]

vars == <<held, phase, recorded, report>>
Range(f) == {f[x] : x \in DOMAIN f}
Phases == {"running", "recorded", "stopped", "launched", "checked", "noted", "done"}

TypeOK ==
    /\ held \in [Panes -> Range(Want) \cup {Fresh, None}]
    /\ phase \in [Panes -> Phases]
    /\ recorded \subseteq Panes
    /\ report \in [Panes -> {"none", "ok", "wrong"}]

Init ==
    /\ held = Want
    /\ phase = [p \in Panes |-> "running"]
    /\ recorded = {}
    /\ report = [p \in Panes |-> "none"]

Holder(c) == {q \in Panes : held[q] = c}

Record(p) ==
    /\ phase[p] = "running"
    /\ recorded' = recorded \cup {p} /\ phase' = [phase EXCEPT ![p] = "recorded"]
    /\ UNCHANGED <<held, report>>

\* Every pane is stopped before any is relaunched (stopPanes, then launchPane).
Stop(p) ==
    /\ phase[p] = "recorded"
    /\ held' = [held EXCEPT ![p] = None] /\ phase' = [phase EXCEPT ![p] = "stopped"]
    /\ UNCHANGED <<recorded, report>>

AllStopped == \A q \in Panes : phase[q] \notin {"running", "recorded"}

Launch(p) ==          \* agy --conversation=Want[p]: gets the lock if free, else a fresh one
    /\ phase[p] = "stopped" /\ AllStopped
    /\ \E c \in IF Holder(Want[p]) = {} THEN {Want[p], Fresh} ELSE {Fresh} :
          held' = [held EXCEPT ![p] = c]
    /\ phase' = [phase EXCEPT ![p] = "launched"]
    /\ UNCHANGED <<recorded, report>>

Check(p) ==           \* wait for the lock; give up as WRONG before typing anything
    /\ phase[p] = "launched"
    /\ IF held[p] = Want[p]
       THEN phase' = [phase EXCEPT ![p] = "checked"] /\ UNCHANGED report
       ELSE /\ phase' = [phase EXCEPT ![p] = "done"]
            /\ report' = [report EXCEPT ![p] = "wrong"]
    /\ UNCHANGED <<held, recorded>>

Nudge(p) ==           \* the resume note; it may move agy to a fresh conversation
    /\ phase[p] = "checked"
    /\ \E c \in {held[p], Fresh} : held' = [held EXCEPT ![p] = c]
    /\ phase' = [phase EXCEPT ![p] = "noted"]
    /\ UNCHANGED <<recorded, report>>

Verify(p) ==
    /\ phase[p] = "noted"
    /\ report' = [report EXCEPT ![p] =
          IF ~VerifyAfterNudge \/ held[p] = Want[p] THEN "ok" ELSE "wrong"]
    /\ phase' = [phase EXCEPT ![p] = "done"]
    /\ UNCHANGED <<held, recorded>>

Next == \E p \in Panes :
    Record(p) \/ Stop(p) \/ Launch(p) \/ Check(p) \/ Nudge(p) \/ Verify(p)

Spec == Init /\ [][Next]_vars

\* The promise: "ok" means the pane is back on its own conversation.
NoFalseOK == \A p \in Panes : report[p] = "ok" => held[p] = Want[p]
\* Nothing is stopped before its conversation is in the manifest.
RecordedBeforeStop == \A p \in Panes : phase[p] \notin {"running", "recorded"} => p \in recorded
\* Two agy processes never hold one conversation (the presence lock).
OneHolder == \A c \in Range(Want) : Cardinality(Holder(c)) <= 1
=============================================================================
