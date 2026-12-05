--------------------------- MODULE LoginMigrate ---------------------------
(* agy-fleet login-finish on one machine: install the new Google token, copy  *)
(* each plugin sign-in (Linear, Notion, …) in plugin-secrets.json from the old *)
(* account scope to the new one, and restart the agy sessions.                *)
(*                                                                            *)
(* Assumption under test: a running agy session refreshes a plugin's OAuth    *)
(* token in plugin-secrets.json under the scope it was started with, and the  *)
(* provider rotates refresh tokens, so only the latest one issued works.      *)
(*                                                                            *)
(* agy-fleet (login.go hostLoginFinish, restart.go): StopAll = stopping every *)
(* agy pane, Read/Write = migrateSecrets reading then replacing the file,     *)
(* Launch = relaunching the panes on the new scope.                           *)
EXTENDS Naturals

CONSTANTS StopFirst,   \* TRUE: stop sessions, migrate, relaunch (login.go)
                       \* FALSE: migrate, then restart (the old bash order)
          MaxIssued,   \* bound on refreshes
          Returning,   \* the new account was used before: it has an older entry
          KeepExisting \* TRUE: Write keeps the new account's entry (the old setdefault)

VARIABLES file,     \* [scope -> token version], 0 = no entry
          issued,   \* latest version the provider issued (the only valid one)
          running,  \* scope the agy sessions run under, or "none" (stopped)
          snap,     \* migrateSecrets' copy of the old entry
          pc        \* agy-fleet's step

vars == <<file, issued, running, snap, pc>>
Scopes == {"old", "new"}

TypeOK ==
    /\ file \in [Scopes -> 0..MaxIssued]
    /\ issued \in 2..MaxIssued
    /\ running \in Scopes \cup {"none"}
    /\ snap \in 0..MaxIssued
    /\ pc \in {"start", "stopped", "read", "written", "done"}

Init ==
    /\ file = [old |-> 2, new |-> IF Returning THEN 1 ELSE 0]
    /\ issued = 2 /\ running = "old" /\ snap = 0 /\ pc = "start"

\* A running session refreshes its plugin token: the provider issues a new
\* one and the old one stops working.
Refresh ==
    /\ running # "none" /\ file[running] = issued /\ issued < MaxIssued
    /\ issued' = issued + 1
    /\ file' = [file EXCEPT ![running] = issued + 1]
    /\ UNCHANGED <<running, snap, pc>>

StopAll ==            \* restart.go stopPanes (first, when StopFirst)
    /\ StopFirst /\ pc = "start"
    /\ running' = "none" /\ pc' = "stopped"
    /\ UNCHANGED <<file, issued, snap>>

Read ==               \* migrateSecrets reads plugin-secrets.json
    /\ pc = IF StopFirst THEN "stopped" ELSE "start"
    /\ snap' = file["old"] /\ pc' = "read"
    /\ UNCHANGED <<file, issued, running>>

Write ==              \* migrateSecrets: new entry = old one; replace the file
    /\ pc = "read"
    /\ file' = [old |-> snap, new |-> IF KeepExisting /\ file["new"] # 0 THEN file["new"] ELSE snap]
    /\ pc' = "written"
    /\ UNCHANGED <<issued, running, snap>>

Launch ==             \* sessions come back up on the new account
    /\ pc = "written"
    /\ running' = "new" /\ pc' = "done"
    /\ UNCHANGED <<file, issued, snap>>

Next == Refresh \/ StopAll \/ Read \/ Write \/ Launch
Spec == Init /\ [][Next]_vars

\* The promise: once login-finish is done, the plugin is signed in on the new
\* account with a token that still works.
SignedInAfterLogin == pc = "done" => file["new"] = issued
=============================================================================
