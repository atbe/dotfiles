---- MODULE XAgent ----
EXTENDS Naturals, FiniteSets

\* Formal model of xagent's core delegation lifecycle:
\* - Subscription-first auth isolation (no silent API-key billing)
\* - Alternative-family routing and same-family fallback
\* - Recursion depth bound
\* - Universal high reasoning-effort cap
\* - Read-mode git-status integrity tripwire
\* - Isolated worktree creation and cleanup

CONSTANTS
    StripApiKeysInSubMode, \* TRUE in fixed impl; FALSE reproduces silent API-billing bug
    Families,              \* e.g. {"anthropic", "openai", "google"}
    MaxDepth,              \* e.g. 1
    MaxAttempts            \* e.g. 2

VARIABLES
    phase,                 \* "init" | "planned" | "running" | "verifying" | "succeeded" | "failed"
    callerFamily,
    targetFamily,
    authMode,              \* "subscription" | "api-key" | "auto"
    subPresent,            \* BOOLEAN: logged-in CLI subscription present
    parentHasApiKey,       \* BOOLEAN: API key exported in parent shell
    childHasApiKey,        \* BOOLEAN: API key visible to child CLI process
    authSourceUsed,        \* "none" | "subscription" | "api-key"
    mode,                  \* "read" | "write"
    requestedEffort,       \* "low" | "medium" | "high" | "xhigh" | "max"
    effectiveEffort,       \* "none" | "low" | "medium" | "high" | "xhigh" | "max"
    depth,                 \* 0..MaxDepth+1
    attempt,               \* 0..MaxAttempts
    worktreeActive,        \* BOOLEAN
    repoMutated            \* BOOLEAN: whether child modified files on disk

vars == <<phase, callerFamily, targetFamily, authMode, subPresent,
          parentHasApiKey, childHasApiKey, authSourceUsed, mode,
          requestedEffort, effectiveEffort, depth, attempt,
          worktreeActive, repoMutated>>

ClampEffort(e) ==
    IF e \in {"xhigh", "max"} THEN "high" ELSE e

Init ==
    /\ phase = "init"
    /\ callerFamily \in Families
    /\ targetFamily \in Families
    /\ authMode \in {"subscription", "api-key", "auto"}
    /\ subPresent \in BOOLEAN
    /\ parentHasApiKey \in BOOLEAN
    /\ childHasApiKey = FALSE
    /\ authSourceUsed = "none"
    /\ mode \in {"read", "write"}
    /\ requestedEffort \in {"low", "medium", "high", "xhigh", "max"}
    /\ effectiveEffort = "none"
    /\ depth \in 0..MaxDepth
    /\ attempt = 0
    /\ worktreeActive = FALSE
    /\ repoMutated = FALSE

\* Preflight checks: recursion guard, alternative-family check, auth resolution, effort cap
PlanRun ==
    /\ phase = "init"
    /\ IF depth >= MaxDepth THEN
           /\ phase' = "failed"
           /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                          parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                          requestedEffort, effectiveEffort, depth, attempt,
                          worktreeActive, repoMutated>>
       ELSE IF targetFamily = callerFamily THEN
           \* Alternative-family invariant rejects same-family routing
           /\ phase' = "failed"
           /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                          parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                          requestedEffort, effectiveEffort, depth, attempt,
                          worktreeActive, repoMutated>>
       ELSE IF authMode = "subscription" /\ ~subPresent THEN
           \* Fail fast: never silently fall back to API key
           /\ phase' = "failed"
           /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                          parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                          requestedEffort, effectiveEffort, depth, attempt,
                          worktreeActive, repoMutated>>
       ELSE IF authMode = "api-key" /\ ~parentHasApiKey THEN
           /\ phase' = "failed"
           /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                          parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                          requestedEffort, effectiveEffort, depth, attempt,
                          worktreeActive, repoMutated>>
       ELSE IF authMode = "auto" /\ ~subPresent /\ ~parentHasApiKey THEN
           /\ phase' = "failed"
           /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                          parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                          requestedEffort, effectiveEffort, depth, attempt,
                          worktreeActive, repoMutated>>
       ELSE
           /\ phase' = "planned"
           /\ effectiveEffort' = ClampEffort(requestedEffort)
           /\ IF (authMode = "subscription") \/ (authMode = "auto" /\ subPresent) THEN
                  /\ authSourceUsed' = "subscription"
                  /\ childHasApiKey' = IF StripApiKeysInSubMode THEN FALSE ELSE parentHasApiKey
              ELSE
                  /\ authSourceUsed' = "api-key"
                  /\ childHasApiKey' = parentHasApiKey
           /\ worktreeActive' = (mode = "write")
           /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                          parentHasApiKey, mode, requestedEffort, depth, attempt,
                          repoMutated>>

\* Execute attempt (child depth becomes depth + 1, stays <= MaxDepth)
StartAttempt ==
    /\ phase = "planned"
    /\ attempt < MaxAttempts
    /\ phase' = "running"
    /\ attempt' = attempt + 1
    /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                   parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                   requestedEffort, effectiveEffort, depth, worktreeActive,
                   repoMutated>>

\* Child exits cleanly (optionally mutating repo files)
FinishChildOK ==
    /\ phase = "running"
    /\ phase' = "verifying"
    /\ repoMutated' \in BOOLEAN
    /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                   parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                   requestedEffort, effectiveEffort, depth, attempt,
                   worktreeActive>>

\* Transient failure -> retry or same-family fallback while attempts remain
TransientFail ==
    /\ phase = "running"
    /\ IF attempt < MaxAttempts THEN
           /\ phase' = "planned"
           /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                          parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                          requestedEffort, effectiveEffort, depth, attempt,
                          worktreeActive, repoMutated>>
       ELSE
           /\ phase' = "failed"
           /\ worktreeActive' = FALSE
           /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                          parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                          requestedEffort, effectiveEffort, depth, attempt,
                          repoMutated>>

\* Post-run integrity verification (read-mode git-status tripwire)
VerifyRun ==
    /\ phase = "verifying"
    /\ IF mode = "read" /\ repoMutated THEN
           /\ phase' = "failed"
           /\ worktreeActive' = FALSE
       ELSE
           /\ phase' = "succeeded"
           /\ UNCHANGED worktreeActive
    /\ UNCHANGED <<callerFamily, targetFamily, authMode, subPresent,
                   parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                   requestedEffort, effectiveEffort, depth, attempt,
                   repoMutated>>

\* Explicit cleanup of a finished write worktree
CleanupWorktree ==
    /\ phase \in {"succeeded", "failed"}
    /\ worktreeActive = TRUE
    /\ worktreeActive' = FALSE
    /\ UNCHANGED <<phase, callerFamily, targetFamily, authMode, subPresent,
                   parentHasApiKey, childHasApiKey, authSourceUsed, mode,
                   requestedEffort, effectiveEffort, depth, attempt,
                   repoMutated>>

Done ==
    /\ phase \in {"succeeded", "failed"}
    /\ worktreeActive = FALSE
    /\ UNCHANGED vars

Next ==
    \/ PlanRun
    \/ StartAttempt
    \/ FinishChildOK
    \/ TransientFail
    \/ VerifyRun
    \/ CleanupWorktree
    \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(PlanRun \/ StartAttempt \/ FinishChildOK \/ TransientFail \/ VerifyRun \/ CleanupWorktree)

\* ---- Safety Invariants ----

\* 1. Subscription mode (and auto when subscription exists) NEVER leaks API keys to child processes
NoAccidentalApiBilling ==
    (phase \in {"planned", "running", "verifying", "succeeded"}) =>
        (((authMode = "subscription") \/ (authMode = "auto" /\ subPresent)) =>
            (authSourceUsed = "subscription" /\ childHasApiKey = FALSE))

\* 2. Active runs never delegate back into caller's own model family
NoSameFamilyDelegation ==
    (phase \in {"planned", "running", "verifying", "succeeded"}) =>
        (targetFamily /= callerFamily)

\* 3. Child invocation depth never exceeds MaxDepth
RecursionBounded ==
    (phase \in {"planned", "running", "verifying", "succeeded"}) =>
        (depth + 1 <= MaxDepth)

\* 4. Effective reasoning effort is strictly capped at high (never xhigh/max)
EffortCappedAtHigh ==
    effectiveEffort \in {"none", "low", "medium", "high"}

\* 5. Read-mode runs never succeed if the working tree was mutated
ReadModeIntegrity ==
    (phase = "succeeded" /\ mode = "read") => (repoMutated = FALSE)

\* 6. Read-mode runs never allocate a worktree, and failed runs never leak one
WorktreeSafety ==
    /\ (mode = "read" => worktreeActive = FALSE)
    /\ (phase = "failed" => worktreeActive = FALSE)

\* ---- Liveness ----
EventuallyTerminates == <>(phase \in {"succeeded", "failed"})

====
