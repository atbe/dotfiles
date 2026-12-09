---- MODULE AgyQuotaAutoResume ----
EXTENDS Naturals, Integers

CONSTANTS
    MaxClock,
    MaxAttempts,
    MaxTransient,
    Cooldown,
    MaxSteps

VARIABLES
    clock,
    step,
    paneState,        \* "running" | "idle_ok" | "idle_quota" | "idle_transient"
    hasDraft,         \* TRUE if user has unsent text in input box
    waitActive,       \* TRUE if a quota-wait entry is persisted
    waitStep,         \* transcript progress step when wait was created
    resumeAt,         \* target resume timestamp
    attempts,         \* quota resume attempts for current stall
    lastAttempt,      \* timestamp of last injection (-100 initially)
    injectsThisStep,  \* independent ghost counter: total quota injections at current step
    transientCount,   \* shared consecutive transient retries (Stop hook + watcher)
    transientStep,    \* progress step for shared transient counter
    injectedEarly,    \* safety witness: injected before resumeAt
    injectedRunning,  \* safety witness: injected while running
    injectedDraft,    \* safety witness: injected over user draft
    injectedCooldown  \* safety witness: injected inside cooldown

vars == <<
    clock, step, paneState, hasDraft, waitActive, waitStep, resumeAt,
    attempts, lastAttempt, injectsThisStep, transientCount, transientStep,
    injectedEarly, injectedRunning, injectedDraft, injectedCooldown
>>

TypeOK ==
    /\ clock \in 0..MaxClock
    /\ step \in 0..MaxSteps
    /\ paneState \in {"running", "idle_ok", "idle_quota", "idle_transient"}
    /\ hasDraft \in BOOLEAN
    /\ waitActive \in BOOLEAN
    /\ waitStep \in 0..MaxSteps
    /\ resumeAt \in 0..(MaxClock + 4)
    /\ attempts \in 0..MaxAttempts
    /\ lastAttempt \in (-100)..MaxClock
    /\ injectsThisStep \in 0..(MaxAttempts + 2)
    /\ transientCount \in 0..MaxTransient
    /\ transientStep \in 0..MaxSteps
    /\ injectedEarly \in BOOLEAN
    /\ injectedRunning \in BOOLEAN
    /\ injectedDraft \in BOOLEAN
    /\ injectedCooldown \in BOOLEAN

Init ==
    /\ clock = 0
    /\ step = 0
    /\ paneState = "running"
    /\ hasDraft = FALSE
    /\ waitActive = FALSE
    /\ waitStep = 0
    /\ resumeAt = 0
    /\ attempts = 0
    /\ lastAttempt = -100
    /\ injectsThisStep = 0
    /\ transientCount = 0
    /\ transientStep = 0
    /\ injectedEarly = FALSE
    /\ injectedRunning = FALSE
    /\ injectedDraft = FALSE
    /\ injectedCooldown = FALSE

\* Time advances by 1 tick.
TickClock ==
    /\ clock < MaxClock
    /\ clock' = clock + 1
    /\ UNCHANGED <<step, paneState, hasDraft, waitActive, waitStep, resumeAt,
                   attempts, lastAttempt, injectsThisStep, transientCount, transientStep,
                   injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

\* User starts or finishes typing a draft at an idle prompt.
ToggleDraft ==
    /\ paneState # "running"
    /\ hasDraft' = ~hasDraft
    /\ UNCHANGED <<clock, step, paneState, waitActive, waitStep, resumeAt,
                   attempts, lastAttempt, injectsThisStep, transientCount, transientStep,
                   injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

\* Session makes real transcript progress (new PLANNER_RESPONSE / USER_INPUT / GENERIC).
MakeProgress ==
    /\ step < MaxSteps
    /\ step' = step + 1
    /\ paneState' = "running"
    /\ hasDraft' = FALSE
    /\ injectsThisStep' = 0
    /\ UNCHANGED <<clock, waitActive, waitStep, resumeAt,
                   attempts, lastAttempt, transientCount, transientStep,
                   injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

\* Session completes normally and becomes idle (requires at least some progress or clean end).
FinishNormal ==
    /\ paneState = "running"
    /\ paneState' = "idle_ok"
    /\ UNCHANGED <<clock, step, hasDraft, waitActive, waitStep, resumeAt,
                   attempts, lastAttempt, injectsThisStep, transientCount, transientStep,
                   injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

\* Session hits a quota limit (429) with reset delay d in {1, 2}.
\* Preserves attempts whenever waitStep = step so re-errors never reset the stall cap.
HitQuotaLimit(d) ==
    /\ paneState = "running"
    /\ paneState' = "idle_quota"
    /\ waitActive' = TRUE
    /\ waitStep' = step
    /\ resumeAt' = clock + d
    /\ attempts' = IF waitActive /\ waitStep = step THEN attempts ELSE 0
    /\ UNCHANGED <<clock, step, hasDraft, lastAttempt, injectsThisStep, transientCount, transientStep,
                   injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

\* Session hits a transient 404/5xx error (pre-Stop-hook active pane).
HitTransient ==
    /\ paneState = "running"
    /\ paneState' = "idle_transient"
    /\ UNCHANGED <<clock, step, hasDraft, waitActive, waitStep, resumeAt,
                   attempts, lastAttempt, injectsThisStep, transientCount, transientStep,
                   injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

\* Stop hook consumes 1 transient retry synchronously on a new session.
StopHookTransientRetry ==
    /\ paneState = "running"
    /\ LET cur == IF step > transientStep THEN 0 ELSE transientCount
       IN /\ cur < MaxTransient
          /\ transientCount' = cur + 1
          /\ transientStep' = step
          /\ UNCHANGED <<clock, step, paneState, hasDraft, waitActive, waitStep, resumeAt,
                         attempts, lastAttempt, injectsThisStep,
                         injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

\* Watcher clears wait ONLY after real transcript progress (step > waitStep).
\* Never clears merely because paneState = "running" (which could immediately re-429 at same step).
WatcherClearProgress ==
    /\ waitActive
    /\ step > waitStep
    /\ waitActive' = FALSE
    /\ attempts' = 0
    /\ UNCHANGED <<clock, step, paneState, hasDraft, waitStep, resumeAt,
                   lastAttempt, injectsThisStep, transientCount, transientStep,
                   injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

\* Watcher detects a pre-Stop-hook idle_quota pane with no wait entry yet.
WatcherDetectQuota(d) ==
    /\ paneState = "idle_quota"
    /\ ~waitActive
    /\ waitActive' = TRUE
    /\ waitStep' = step
    /\ resumeAt' = clock + d
    /\ attempts' = 0
    /\ UNCHANGED <<clock, step, paneState, hasDraft, lastAttempt, injectsThisStep, transientCount, transientStep,
                   injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

\* Watcher injects quota resume when due, idle, empty input, unprogressed, within cap & cooldown.
WatcherInjectQuota ==
    /\ waitActive
    /\ paneState = "idle_quota"
    /\ ~hasDraft
    /\ step = waitStep
    /\ clock >= resumeAt
    /\ attempts < MaxAttempts
    /\ (clock - lastAttempt) >= Cooldown
    /\ injectedEarly' = (clock < resumeAt)
    /\ injectedRunning' = (paneState = "running")
    /\ injectedDraft' = hasDraft
    /\ injectedCooldown' = ((clock - lastAttempt) < Cooldown)
    /\ attempts' = attempts + 1
    /\ injectsThisStep' = injectsThisStep + 1
    /\ lastAttempt' = clock
    /\ paneState' = "running"
    /\ UNCHANGED <<clock, step, hasDraft, waitActive, waitStep, resumeAt,
                   transientCount, transientStep>>

\* Watcher injects transient resume for pre-Stop-hook idle_transient pane sharing Stop hook budget.
WatcherInjectTransient ==
    /\ paneState = "idle_transient"
    /\ ~hasDraft
    /\ (clock - lastAttempt) >= Cooldown
    /\ LET cur == IF step > transientStep THEN 0 ELSE transientCount
       IN /\ cur < MaxTransient
          /\ transientCount' = cur + 1
          /\ transientStep' = step
          /\ lastAttempt' = clock
          /\ paneState' = "running"
          /\ UNCHANGED <<clock, step, hasDraft, waitActive, waitStep, resumeAt, attempts,
                         injectsThisStep, injectedEarly, injectedRunning, injectedDraft, injectedCooldown>>

Done ==
    /\ clock = MaxClock
    /\ UNCHANGED vars

Next ==
    \/ TickClock
    \/ ToggleDraft
    \/ MakeProgress
    \/ FinishNormal
    \/ HitQuotaLimit(1)
    \/ HitQuotaLimit(2)
    \/ HitTransient
    \/ StopHookTransientRetry
    \/ WatcherClearProgress
    \/ WatcherDetectQuota(1)
    \/ WatcherDetectQuota(2)
    \/ WatcherInjectQuota
    \/ WatcherInjectTransient
    \/ Done

Spec == Init /\ [][Next]_vars

BoundedAttemptsPerStall == attempts <= MaxAttempts
BoundedInjectionsWithoutProgress == injectsThisStep <= MaxAttempts
BoundedTransientBudget == transientCount <= MaxTransient
NeverInjectEarly == ~injectedEarly
NeverInjectRunning == ~injectedRunning
NeverInjectDraft == ~injectedDraft
NeverInjectCooldown == ~injectedCooldown

====
