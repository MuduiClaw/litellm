---------------------------- MODULE Workflow ----------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Requests, Payloads, MaxRevision, MaxVersion
VARIABLES requests, publications, submissions

NoPayload == "no payload"
NewRequest ==
    [status |-> "absent", revision |-> 0, base |-> 0,
     submitted |-> NoPayload, draft |-> NoPayload, decisions |-> <<>>]
LiveVersion == Len(publications)
Terminal == {"applied", "rejected", "withdrawn"}

Init ==
    /\ requests = [q \in Requests |-> NewRequest]
    /\ publications = <<>>
    /\ submissions = <<>>

SubmitResult(q, payload) ==
    CASE requests[q].status = "absent" -> "created"
      [] requests[q].submitted = payload -> "replayed"
      [] OTHER -> "conflict"

Submit(q, payload) ==
    IF SubmitResult(q, payload) = "created"
    THEN /\ requests' = [requests EXCEPT ![q] =
                 [NewRequest EXCEPT !.status = "pending", !.revision = 1,
                                    !.base = LiveVersion, !.submitted = payload, !.draft = payload]]
         /\ UNCHANGED publications
         /\ submissions' = Append(submissions, [request |-> q, payload |-> payload])
    ELSE UNCHANGED <<requests, publications, submissions>>

AtRevision(q, expected, states) ==
    /\ requests[q].status \in states
    /\ requests[q].revision = expected

Revise(q, expected, state, draft) ==
    /\ AtRevision(q, expected, {state})
    /\ expected < MaxRevision
    /\ requests' = [requests EXCEPT ![q].status = "pending",
                   ![q].revision = expected + 1,
                   ![q].draft = draft,
                   ![q].base = IF state = "stale" THEN LiveVersion ELSE @]
    /\ UNCHANGED publications

Decide(q, expected, outcome) ==
    requests' = [requests EXCEPT ![q].status = outcome,
                 ![q].decisions = Append(@, [revision |-> expected, status |-> outcome])]

Approve(q, expected) ==
    /\ AtRevision(q, expected, {"pending"})
    /\ IF requests[q].base # LiveVersion
       THEN /\ requests' = [requests EXCEPT ![q].status = "stale"]
            /\ UNCHANGED publications
       ELSE /\ LiveVersion < MaxVersion
            /\ Decide(q, expected, "applied")
            /\ publications' = Append(publications, [request |-> q, revision |-> expected,
                                                      base |-> requests[q].base, draft |-> requests[q].draft])

Reject(q, expected) ==
    /\ AtRevision(q, expected, {"pending"})
    /\ Decide(q, expected, "rejected")
    /\ UNCHANGED publications

Withdraw(q, expected) ==
    /\ AtRevision(q, expected, {"pending", "stale"})
    /\ Decide(q, expected, "withdrawn")
    /\ UNCHANGED publications

DirectWrite ==
    /\ LiveVersion < MaxVersion
    /\ publications' = Append(publications, [request |-> "direct", revision |-> 0,
                                              base |-> LiveVersion, draft |-> NoPayload])
    /\ UNCHANGED requests

SubmitCommand ==
    \E q \in Requests, payload \in Payloads : Submit(q, payload)

ReviseRejectOrWithdraw ==
    \E q \in Requests, expected \in 1..MaxRevision :
        \/ \E draft \in Payloads, state \in {"pending", "stale"} : Revise(q, expected, state, draft)
        \/ Reject(q, expected)
        \/ Withdraw(q, expected)

Next ==
    \/ SubmitCommand
    \/ /\ UNCHANGED submissions
       /\ \/ ReviseRejectOrWithdraw
          \/ \E q \in Requests, expected \in 1..MaxRevision : Approve(q, expected)
          \/ DirectWrite
          \/ UNCHANGED <<requests, publications>>

Spec == Init /\ [][Next]_<<requests, publications, submissions>>

RangeOf(seq) == {seq[i] : i \in DOMAIN seq}

OneDecisionAtReviewedRevision ==
    \A q \in Requests :
        LET request == requests[q]
        IN /\ Len(request.decisions) = IF request.status \in Terminal THEN 1 ELSE 0
           /\ \A d \in RangeOf(request.decisions) :
               /\ d.revision = request.revision
               /\ d.status = request.status

OnlyApprovalsPublish ==
    /\ \A v \in 1..LiveVersion : publications[v].base = v - 1
    /\ \A q \in Requests :
        LET versions == {v \in 1..LiveVersion : publications[v].request = q}
        IN /\ Cardinality(versions) = IF requests[q].status = "applied" THEN 1 ELSE 0
           /\ \A v \in versions : publications[v].revision = requests[q].revision

PublicationTransitionIsAuthorized ==
    /\ Len(publications') \in LiveVersion..(LiveVersion + 1)
    /\ SubSeq(publications', 1, LiveVersion) = publications
    /\ IF Len(publications') = LiveVersion + 1
       THEN
        LET publication == publications'[LiveVersion + 1]
            q == publication.request
        IN IF q = "direct"
           THEN UNCHANGED <<requests, submissions>>
           ELSE /\ q \in Requests
                /\ requests[q].status = "pending"
                /\ requests'[q].status = "applied"
                /\ requests[q].base = LiveVersion
                /\ requests[q].revision = publication.revision
                /\ requests[q].draft = publication.draft
       ELSE TRUE

OnlyDirectWritesOrReviewedApprovalsPublish ==
    [][PublicationTransitionIsAuthorized]_<<requests, publications, submissions>>

NonApprovalsLeaveServingStateAlone ==
    [][(SubmitCommand \/ ReviseRejectOrWithdraw) => UNCHANGED publications]_<<requests, publications, submissions>>

StaleApprovalMarksRequest ==
    \A q \in Requests :
        LET current == requests[q]
            attempt == Approve(q, current.revision) /\ UNCHANGED submissions
            marked == /\ requests' = [requests EXCEPT ![q].status = "stale"]
                      /\ UNCHANGED <<publications, submissions>>
        IN (current.status = "pending" /\ current.base # LiveVersion) =>
           /\ ENABLED (attempt /\ marked)
           /\ ~ENABLED (attempt /\ ~marked)

SubmitReplayKeepsOriginalIdentity ==
    \A q \in Requests :
        LET issued == {i \in DOMAIN submissions : submissions[i].request = q}
        IN IF requests[q].status = "absent"
           THEN /\ issued = {}
                /\ requests[q].submitted = NoPayload
                /\ \A p \in Payloads : SubmitResult(q, p) = "created"
           ELSE /\ Cardinality(issued) = 1
                /\ \A i \in issued : requests[q].submitted = submissions[i].payload
                /\ \A p \in Payloads :
                    SubmitResult(q, p) = IF p = requests[q].submitted THEN "replayed" ELSE "conflict"
=========================================================================
