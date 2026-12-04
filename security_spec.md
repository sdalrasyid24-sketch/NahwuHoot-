# NahwuHoot! Firestore Security Specification (Phase 0)

## 1. Data Invariants & Relationship Mapping
- **Master Source of Truth:**
  - `/admins/{adminId}`: Stores verified admin UIDs. Only the bootstrapped owner (`sdalrasyid24@gmail.com` with `email_verified == true`) may create, update, or delete admin records.
  - `/quizPacks/{packId}`: Represents a quiz pack (`pack1`..`pack4`, etc.). Only verified admins (`isBootstrappedAdmin()` or existing `/admins/{uid}`) may read or write packs so students cannot scrape quiz answer keys.
  - `/quizPacks/{packId}/questions/{questionId}`: Belongs strictly to parent `/quizPacks/{packId}`. Every single-document `get`, `create`, `update`, and `delete` enforces the Master Gate against `/quizPacks/{packId}` (`existsAfter`/`getAfter` on create for atomic batch seeding, `exists`/`get` on get/update/delete).
- **Immutability & Temporal Integrity:**
  - `id`, `packId`, `ownerId`, and `createdAt` are immutable after creation.
  - `createdAt` must equal `request.time` on `create`; `updatedAt` must equal `request.time` on `create` and `update`.
- **Volumetric & Structural Guards:**
  - Every ID matches `^[a-zA-Z0-9_\-]+$` and length `<= 64` (or `<= 128` for UIDs).
  - Every string has explicit min/max `.size()` bounds synchronized verbatim with `firebase-blueprint.json`.
  - Bounded arrays: `options` (`size() == 4` for `mcq`, `size() == 2` for `tf`, `size() == 0` for `arrange`) with element type/size checks; `words` (`size() >= 2 && size() <= 12` for `arrange`, `size() == 0` for `mcq`/`tf`) with element type/size checks.
- **No `get()`/`exists()` inside `allow list`:**
  - `allow list` checks `isBootstrappedAdmin() || (isVerifiedSignedIn() && resource.data.ownerId == request.auth.uid)` to prevent O(n) read-cost amplification and prevent unauthenticated/student listing.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Question Read**: Unauthenticated student attempts `get` or `list` on `/quizPacks/pack1/questions`. Must return `PERMISSION_DENIED`.
2. **Unverified Email Spoofing**: Authenticated user with `email == 'sdalrasyid24@gmail.com'` and `email_verified == false` attempts to write `/quizPacks/pack1`. Must return `PERMISSION_DENIED`.
3. **Self-Assigned Admin Escalation**: Regular verified user attempts to create `/admins/{theirUid}` with `{ uid, role: 'admin', ... }`. Must return `PERMISSION_DENIED`.
4. **Shadow Field Injection (Create)**: Admin sends valid `QuizQuestion` plus ghost field `isBypass: true`. Must return `PERMISSION_DENIED` (`hasOnly`).
5. **Shadow Field Injection (Update)**: Admin updates `QuizQuestion` modifying `question` plus undeclared key `secretFlag: true`. Must return `PERMISSION_DENIED` (`affectedKeys().hasOnly`).
6. **Owner Spoofing**: Admin creates a `QuizPack` with `ownerId: 'someone_else'`. Must return `PERMISSION_DENIED` (`ownerId == request.auth.uid`).
7. **Immutable Field Tampering**: Admin attempts to modify `createdAt`, `ownerId`, or `packId` on an existing question. Must return `PERMISSION_DENIED`.
8. **Client-Spoofed Timestamp**: Admin sends `createdAt: Timestamp(2020-01-01)` instead of `request.time`. Must return `PERMISSION_DENIED`.
9. **ID Poisoning / Oversized Path**: Admin attempts to create `/quizPacks/pack1/questions/<200-char-invalid-id!@#>` or mismatched `id != questionId`. Must return `PERMISSION_DENIED`.
10. **Orphaned Question Write**: Admin attempts to create `/quizPacks/nonexistent_pack/questions/q1` without parent pack existing or being created atomically. Must return `PERMISSION_DENIED`.
11. **Value & Array Poisoning**: Admin creates `mcq` question with `options: [123, true]` or `options.size() == 10`, or `arrange` question with `words: ['onlyone']` or 20 words, or `question` length > 500. Must return `PERMISSION_DENIED`.
12. **Cross-Collection Catch-All Access**: Any user attempts read/write to an undeclared collection `/secretNotes/doc1`. Must return `PERMISSION_DENIED`.
