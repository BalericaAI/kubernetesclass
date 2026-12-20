# Gate 05 — SpeechOPS: Defend the Law

## The 90-second recruiter response

"In this lab I separated authentication from operation-level authorization. Kong authenticated the caller; two private OPA replicas provided deterministic policy decisions in Rego. I defined scoped permissions instead of giving an account universal authority. Chewbacca can operate Falcon, Darth Malgus can operate Lindworm, and HK-47 can read both. All delete requests deny. I validated an independent 30-case matrix, deliberately weakened the policy in two temporary local mutations and proved that the regression tests caught each one. I released a versioned immutable ConfigMap with a guarded rollback and tested both replica identities individually over verified HTTPS. I distinguish a PDP decision from enforcement: the next phase will connect a trusted PEP to the real operation path."

The student must adapt to *their own actual evidence*. Do not claim completion, zero downtime or production enforcement merely because code exists.

## Questions and expected points

1. **Explain authentication and authorization in plain language.** Authentication proves who is asking; authorization determines which action on which resource is permitted.
2. **Explain role scope.** Operator in Falcon grants nothing in Lindworm. The grant is scoped, not global.
3. **Why default deny?** A missing/unknown permission should not silently grant permission. Show a deny caused by missing scope and an invalid operation.
4. **What if HK-47 asks to restart Lindworm?** Deny; auditor grants only read and status. Show relevant Rego rule and false result.
5. **Why reject role claims in input?** Users cannot declare themselves privileged. Grant selection is from reviewed policy; future PEP derives principal from verified identity.
6. **Why independent matrix and mutation tests?** A policy generating its own expected results can reproduce its own bug; altering default or scope must produce regression failure.
7. **Why two replica tests?** A request through a load balancer could repeat the same Pod. Show Pod UID, revision and actual test IDs from final evidence.
8. **What happens if OPA is unavailable?** Future PEP denies dispatch and maps indeterminate to 503; a false decision is a normal denial (403 at PEP). Gate 05 does not yet enforce.
9. **What does rollback do?** Retain old immutable CM, test expected identity/revision, reverse planned template change, validate old deny-all on both replicas.
10. **How does this benefit a company?** Least privilege, simpler audit, repeatable release and rollback, fewer authorization defects, and clearer evidence of who can perform what.

## Whiteboard (five minutes)

Draw Kong authentication, future PEP, private Service and OPA replicas. Distinguish what is active now from later. Annotate three grant examples, method mismatch, Boolean response and no dispatch until PEP. Explain why client credential is not a human identity and why TLS alone does not grant permission.

## Instructor rubric (100 points)

| Skill | Points | Evidence |
|---|---:|---|
| Authentication vs authorization vs PDP/PEP | 20 | Accurate boundary and no false enforcement claim |
| Least privilege and default deny | 20 | Defend two scoped grants and universal delete deny |
| Explain Rego and strict input | 20 | Trace one allow and two denies without AI help |
| Testing and immutable release | 20 | Independent matrix, mutants, exact replica proof, rollback |
| Business impact and audit communication | 20 | Clear, concise, evidence-grounded explanation |

Pass ≥ 80/100. Regardless of score, a claim that an unauthenticated input principal is trustworthy, that OPA automatically blocks Kong, or that fail-open is acceptable requires correction and reassessment.

## Stretch exercise (not required and never deployed without review)

Propose a new operation and define its method, scope and allowed principals. Update the independent expected matrix *first*, write tests, then policy. Explain how adding a role and new user without continually editing the rules motivates Gate 06. Do not introduce Chopper into the Gate 05 baseline. Never use AI to self-authorize a privileged change.
