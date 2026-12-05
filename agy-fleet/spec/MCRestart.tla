---- MODULE MCRestart ----
\* Two panes on different conversations. The conform test writes its own
\* version of this module with the real pane names and conversation ids.
EXTENDS Restart
WantDef == [p \in Panes |-> IF p = "p1" THEN "c1" ELSE "c2"]
====
