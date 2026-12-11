# SOC Sentinel Firestore Security Specification

## 1. Data Invariants
1. **Tenant Isolation**: Every tenant-scoped document (`assets`, `agents`, `security_events`, `alerts`, `incidents`, `cases`, `threat_indicators`, `vulnerabilities`, `playbooks`, `playbook_runs`, `audit_logs`, `notifications`, `integrations`, `reports`, `roles`) carries an immutable `orgId` and is readable/writable ONLY by verified members of that exact `orgId` (or bootstrapped Super Administrator).
2. **RBAC Privilege Enforcement**: Read-Only Auditors (`read_only_auditor`) can read tenant documents but cannot mutate operational entities. Only `super_admin` and `org_admin` can modify `roles`, `integrations`, `organizations`, or elevate user roles. Users can NEVER self-assign `super_admin` or `org_admin` on profile creation or update.
3. **PII Isolation**: `/users/{userId}` documents contain PII (`email`) and are strictly readable only by the owning user (`request.auth.uid == userId`) or a verified administrator.
4. **Immutable Audit Trail**: `/audit_logs/{logId}` supports authenticated tenant creation (`actorUid == request.auth.uid`) and read by tenant members, and strictly forbids `update` and `delete`.
5. **Terminal State Locking**: Closed alerts (`status == 'closed'`), closed incidents (`status == 'closed'`), and closed cases (`status == 'closed'`) cannot be modified by standard analysts unless overridden by an administrator.
6. **Temporal & Structural Integrity**: All `createdAt` / `updatedAt` timestamps must equal `request.time`, all IDs must match `^[a-zA-Z0-9_\-]+$` (<= 128 chars), and all strings enforce explicit `.size()` bounds.

## 2. The Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Cross-Tenant Read**: Authenticated user in `org-alpha` attempts `get` or `list` on `/alerts` where `orgId == 'org-beta'`.
2. **Self-Role Escalation on Create**: New user creates `/users/{uid}` with `role: 'super_admin'`.
3. **Self-Role Escalation on Update**: Analyst updates own `/users/{uid}` changing `role` from `security_analyst` to `org_admin`.
4. **Shadow Field Injection**: Analyst updates `/alerts/{id}` with an undeclared field `isVerified: true`.
5. **Unverified Email Admin Spoof**: Token with `email == 'sujithss810@gmail.com'` and `email_verified == false` attempts admin write.
6. **PII Scrape**: Non-admin user attempts `get` on `/users/other-user-uid` or `list` on `/users`.
7. **Audit Log Tampering**: User attempts `update` or `delete` on `/audit_logs/{logId}`.
8. **Terminal Incident Tampering**: Analyst attempts to reopen or edit a `/incidents/{id}` whose existing `status == 'closed'`.
9. **ID Poisoning**: Attacker writes document with 500-character ID or slashes/special chars.
10. **Payload Inflation (Denial of Wallet)**: Attacker writes `/alerts/{id}` with a 100KB `description` string exceeding `maxLength: 2000`.
11. **Timestamp Forgery**: Attacker writes `/assets/{id}` with backdated client `createdAt` (`!= request.time`).
12. **Read-Only Auditor Write**: User with `role == 'read_only_auditor'` attempts to create an `/assets/{id}` or update an `/alerts/{id}`.
