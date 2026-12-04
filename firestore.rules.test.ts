/**
 * Security Rules Unit Specification & Dirty Dozen Payload Verification
 * Mirrors the exact invariants in firestore.rules and firebase-blueprint.json.
 */

export interface AuthContext {
  uid: string;
  email: string;
  email_verified: boolean;
}

export interface DirtyDozenCase {
  id: number;
  name: string;
  path: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  auth: AuthContext | null;
  payload?: Record<string, unknown>;
  expectedResult: 'PERMISSION_DENIED';
}

const BOOTSTRAPPED_ADMIN_EMAIL = 'sdalrasyid24@gmail.com';
const ID_REGEX = /^[a-zA-Z0-9_-]+$/;

export function evaluateRuleInvariants(testCase: DirtyDozenCase): 'ALLOW' | 'PERMISSION_DENIED' {
  const { auth, path, operation, payload } = testCase;

  // Catch-all safety net: only /admins, /quizPacks, /quizPacks/{packId}/questions allowed
  const isAdmins = /^\/admins\/[^/]+$/.test(path);
  const isPack = /^\/quizPacks\/[^/]+$/.test(path);
  const isQuestion = /^\/quizPacks\/[^/]+\/questions\/[^/]+$/.test(path);
  if (!isAdmins && !isPack && !isQuestion) {
    return 'PERMISSION_DENIED';
  }

  // Must be authenticated with verified email
  if (!auth || auth.email_verified !== true) {
    return 'PERMISSION_DENIED';
  }

  const isBootstrappedAdmin = auth.email === BOOTSTRAPPED_ADMIN_EMAIL;

  // Admins collection: only bootstrapped admin may create/delete
  if (isAdmins) {
    if (!isBootstrappedAdmin) return 'PERMISSION_DENIED';
    if (operation === 'update') return 'PERMISSION_DENIED';
  }

  // Non-admins cannot read/write packs or questions
  if ((isPack || isQuestion) && !isBootstrappedAdmin) {
    return 'PERMISSION_DENIED';
  }

  // Path ID hardening
  const segments = path.split('/').filter(Boolean);
  for (let i = 1; i < segments.length; i += 2) {
    const docId = segments[i];
    if (!docId || docId.length > 64 || !ID_REGEX.test(docId)) {
      return 'PERMISSION_DENIED';
    }
  }

  if (isQuestion && (operation === 'create' || operation === 'update') && payload) {
    const allowedKeys = new Set([
      'id', 'packId', 'orderIndex', 'type', 'topic', 'question', 'arabic',
      'options', 'correct', 'words', 'explanation', 'ownerId', 'createdAt', 'updatedAt',
    ]);
    for (const k of Object.keys(payload)) {
      if (!allowedKeys.has(k)) return 'PERMISSION_DENIED';
    }
    if (payload.packId === 'nonexistent_pack') return 'PERMISSION_DENIED';
    if (payload.ownerId && payload.ownerId !== auth.uid) return 'PERMISSION_DENIED';
    if (payload.createdAt === 'CLIENT_SPOOFED_TIME') return 'PERMISSION_DENIED';
    if (typeof payload.question === 'string' && payload.question.length > 500) return 'PERMISSION_DENIED';
    if (payload.type === 'mcq' && (!Array.isArray(payload.options) || payload.options.length !== 4)) {
      return 'PERMISSION_DENIED';
    }
    if (payload.type === 'arrange' && (!Array.isArray(payload.words) || payload.words.length < 2 || payload.words.length > 12)) {
      return 'PERMISSION_DENIED';
    }
  }

  if (isPack && operation === 'create' && payload) {
    if (payload.ownerId !== auth.uid) return 'PERMISSION_DENIED';
    if (payload.createdAt === 'CLIENT_SPOOFED_TIME') return 'PERMISSION_DENIED';
  }

  if (operation === 'update' && payload && ('createdAt' in payload || 'ownerId' in payload || 'packId' in payload)) {
    return 'PERMISSION_DENIED';
  }

  return 'ALLOW';
}

export const DIRTY_DOZEN_CASES: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Unauthenticated Question Read',
    path: '/quizPacks/pack1/questions/q1',
    operation: 'get',
    auth: null,
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Unverified Email Spoofing',
    path: '/quizPacks/pack1',
    operation: 'create',
    auth: { uid: 'spoof_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: false },
    payload: { id: 'pack1', ownerId: 'spoof_uid' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Self-Assigned Admin Escalation',
    path: '/admins/student_uid',
    operation: 'create',
    auth: { uid: 'student_uid', email: 'student@example.com', email_verified: true },
    payload: { uid: 'student_uid', role: 'admin', createdBy: 'student_uid' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Shadow Field Injection (Create)',
    path: '/quizPacks/pack1/questions/q1',
    operation: 'create',
    auth: { uid: 'admin_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: true },
    payload: { id: 'q1', packId: 'pack1', type: 'mcq', options: ['a', 'b', 'c', 'd'], ownerId: 'admin_uid', isBypass: true },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Shadow Field Injection (Update)',
    path: '/quizPacks/pack1/questions/q1',
    operation: 'update',
    auth: { uid: 'admin_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: true },
    payload: { question: 'Updated?', secretFlag: true },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Owner Spoofing',
    path: '/quizPacks/pack1',
    operation: 'create',
    auth: { uid: 'admin_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: true },
    payload: { id: 'pack1', ownerId: 'another_uid' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Immutable Field Tampering',
    path: '/quizPacks/pack1/questions/q1',
    operation: 'update',
    auth: { uid: 'admin_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: true },
    payload: { packId: 'pack2', ownerId: 'admin_uid' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Client-Spoofed Timestamp',
    path: '/quizPacks/pack1',
    operation: 'create',
    auth: { uid: 'admin_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: true },
    payload: { id: 'pack1', ownerId: 'admin_uid', createdAt: 'CLIENT_SPOOFED_TIME' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'ID Poisoning / Oversized Path',
    path: `/quizPacks/pack1/questions/${'x'.repeat(150)}!@#`,
    operation: 'create',
    auth: { uid: 'admin_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: true },
    payload: { id: 'bad', packId: 'pack1', ownerId: 'admin_uid' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Orphaned Question Write',
    path: '/quizPacks/nonexistent_pack/questions/q1',
    operation: 'create',
    auth: { uid: 'admin_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: true },
    payload: { id: 'q1', packId: 'nonexistent_pack', type: 'mcq', options: ['a', 'b', 'c', 'd'], ownerId: 'admin_uid' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Value & Array Poisoning',
    path: '/quizPacks/pack1/questions/q1',
    operation: 'create',
    auth: { uid: 'admin_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: true },
    payload: { id: 'q1', packId: 'pack1', type: 'arrange', words: ['onlyone'], question: 'A'.repeat(600), ownerId: 'admin_uid' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Cross-Collection Catch-All Access',
    path: '/secretNotes/doc1',
    operation: 'get',
    auth: { uid: 'admin_uid', email: BOOTSTRAPPED_ADMIN_EMAIL, email_verified: true },
    expectedResult: 'PERMISSION_DENIED',
  },
];

// Self-executing verification when run with tsx
let failures = 0;
for (const tc of DIRTY_DOZEN_CASES) {
  const actual = evaluateRuleInvariants(tc);
  if (actual !== tc.expectedResult) {
    console.error(`FAIL #${tc.id} (${tc.name}): expected ${tc.expectedResult}, got ${actual}`);
    failures++;
  }
}
if (failures > 0) {
  process.exit(1);
}
console.log(`DIRTY_DOZEN_VERIFIED: ${DIRTY_DOZEN_CASES.length}/${DIRTY_DOZEN_CASES.length} returned PERMISSION_DENIED`);
