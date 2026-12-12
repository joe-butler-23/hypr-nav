----------------------------- MODULE HyprNav -----------------------------
EXTENDS Naturals, FiniteSets

\* Two workers (local or over SSH) closing panes in one Herdr session.
\* Pane IDs are stable. Any number of independent focus changes may occur
\* between RPCs. Only these workers remove panes. There is no atomic Herdr
\* "close unless last" RPC.
VARIABLES live, focus, lock, key
vars == <<live, focus, lock, key>>
Workers == {1, 2}

Init ==
    /\ live = {"A", "B"}
    /\ focus \in live
    /\ lock = 0
    /\ key = [i \in Workers |-> [pc |-> "start", source |-> "", target |-> "",
                                  closed |-> {}, outer |-> FALSE]]

Switch ==
    /\ focus' \in live \ {focus}
    /\ UNCHANGED <<live, lock, key>>

\* A busy lock or an error terminates the caller. No retry or fallback.
Stop(i) ==
    /\ key[i].pc # "done"
    /\ lock' = IF lock = i THEN 0 ELSE lock
    /\ key' = [key EXCEPT ![i].pc = "done"]
    /\ UNCHANGED <<live, focus>>

ReadProcess(i) ==
    /\ key[i].pc = "start" /\ lock = 0
    /\ lock' = i
    /\ key' = [key EXCEPT ![i].pc = "child", ![i].source = focus]
    /\ UNCHANGED <<live, focus>>

Child(i) ==
    /\ key[i].pc = "child"
    /\ UNCHANGED <<live, focus>>
    /\ \/ /\ key' = [key EXCEPT ![i].pc = "snapshot"]  \* confirmed pass
          /\ UNCHANGED lock
       \/ /\ key' = [key EXCEPT ![i].pc = "done", ![i].closed = {"child"}]
          /\ lock' = 0                                    \* done or lost reply

Snapshot(i) ==
    /\ key[i].pc = "snapshot"
    /\ focus = key[i].source                            \* mismatch can only Stop
    /\ UNCHANGED <<live, focus>>
    /\ IF Cardinality(live) > 1
       THEN /\ key' = [key EXCEPT ![i].target = focus, ![i].pc = "send"]
            /\ UNCHANGED lock
       ELSE /\ key' = [key EXCEPT ![i].pc = "pass"]
            /\ lock' = 0

Send(i) ==
    /\ key[i].pc = "send"
    /\ LET p == key[i].target IN
          /\ live' = live \ {p}
          /\ focus' \in IF live' = {} THEN {""} ELSE live'
          /\ key' = [key EXCEPT ![i].closed = {p}, ![i].pc = "ack"]
    /\ UNCHANGED lock

\* Stop from "ack" models both success and a lost acknowledgement.
\* Only a pass after a single-pane snapshot can reach the parent.
Outer(i) ==
    /\ key[i].pc = "pass"
    /\ key' = [key EXCEPT ![i].pc = "done", ![i].outer = TRUE]
    /\ UNCHANGED <<live, focus, lock>>

Next == Switch \/ (\E i \in Workers :
    Stop(i) \/ ReadProcess(i) \/ Child(i) \/ Snapshot(i) \/ Send(i) \/ Outer(i))
Spec == Init /\ [][Next]_vars

SessionSurvives == live # {}
ExactTarget == \A i \in Workers :
    /\ key[i].target \in {"", key[i].source}
    /\ key[i].closed \subseteq {key[i].source, "child"}
OneClose == \A i \in Workers :
    Cardinality(key[i].closed) + (IF key[i].outer THEN 1 ELSE 0) <= 1
LastPass == \A i \in Workers : key[i].outer => live = {key[i].source}
=============================================================================
