# EXAMSHIELD Security Specification (Phase 0: Payload-First TDD)

## 1. Data Invariants
1. **Strict RBAC & Anti-Escalation**: A non-admin user cannot create `/users/{uid}` with `role: "admin"`, cannot update their own `role` field, and cannot write to `/admins/{uid}`.
2. **PII Isolation**: User profiles (`/users/{uid}`) contain `email` and `rollNumber` and are readable ONLY by the document owner (`uid == request.auth.uid`) or `isAdmin()`.
3. **Exam Assignment Isolation**: Students can `get` or `list` `/exams/{examId}` and `/exams/{examId}/questions/{qId}` ONLY if `request.auth.token.email in exam.assignedEmails` and `email_verified == true`.
4. **Zero Answer Key Exposure**: `/exams/{examId}/answerKeys/{keyId}` is strictly readable and writable ONLY by `isAdmin()`. Students never receive correct answers before submission.
5. **Single-Submission & Immutability**: `/submissions/{submissionId}` uses deterministic ID `${examId}_${uid}`, allows `create` once by the assigned student, and forbids `update` by students so submitted answers and scores cannot be modified.
6. **Terminal State Locking on Sessions**: Once `/examSessions/{sessionId}` reaches `status: "submitted"` or `"expired"`, students cannot update it. Server-issued `startedAtMs`, `deadlineAtMs`, and `sessionTokenSignature` are immutable after creation.
7. **Immutable Audit Trail**: `/securityLogs/{logId}` entries cannot be updated or deleted by anyone, and `actorUid` must equal `request.auth.uid`.

## 2. Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Self-Role Escalation**: Student sends `POST /users/{uid}` with `{ "role": "admin" }`.
2. **Profile Role Mutation**: Student updates `/users/{uid}` with `{ "role": "admin" }`.
3. **Admin Registry Injection**: Student writes `/admins/{uid}` directly.
4. **Shadow Ghost Field on Exam**: Admin or user sends `{ ...validExam, "ghostBypass": true }` (blocked by `hasOnly`).
5. **Unassigned Exam Read**: Student B attempts `get` on `/exams/{examA}` where Student B's email is not in `assignedEmails`.
6. **Blanket Exam List Scraping**: Student attempts `list` on `/exams` without filtering by `assignedEmails`.
7. **Answer Key Snooping**: Student attempts `get` on `/exams/{examId}/answerKeys/key`.
8. **Duplicate Submission**: Student attempts `create` on `/submissions/{examId}_{uid}` a second time or with mismatched `submissionId`.
9. **Post-Submission Tampering**: Student attempts `update` on `/submissions/{examId}_{uid}` to raise `score: 100`.
10. **Deadline Extension Tampering**: Student updates `/examSessions/{examId}_{uid}` changing `deadlineAtMs`.
11. **Post-Terminal Session Mutation**: Student updates `/examSessions/{examId}_{uid}` after `status == "submitted"`.
12. **Unverified Email Spoofing**: Attacker with `email_verified: false` matching admin email attempts any read/write.
