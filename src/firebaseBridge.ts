import {
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  onSnapshot,
  serverTimestamp,
  setDoc,
  updateDoc,
  writeBatch,
  type Unsubscribe,
} from 'firebase/firestore';
import {
  auth,
  db,
  googleProvider,
  handleFirestoreError,
  OperationType,
} from './firebase';

export type QuestionType = 'mcq' | 'tf' | 'arrange';

export interface AppQuestion {
  id?: string;
  type?: QuestionType;
  topic?: string;
  q: string;
  arabic?: string;
  options?: string[];
  correct?: number;
  words?: string[];
  explanation?: string;
  orderIndex?: number;
}

export interface AppPack {
  id: string;
  title: string;
  subtitle: string;
  badge: string;
  themeColor?: string;
  questions: AppQuestion[];
}

export interface FirebaseAuthSnapshot {
  uid: string;
  email: string | null;
  displayName: string | null;
  emailVerified: boolean;
}

export interface FirebaseSyncStatus {
  connected: boolean;
  syncing: boolean;
  seeded: boolean;
  user: FirebaseAuthSnapshot | null;
  error: string | null;
  lastSyncedAt: number | null;
}

const ID_CLEAN_REGEX = /[^a-zA-Z0-9_-]/g;

function sanitizeId(raw: string, maxLen = 64, prefix = 'id'): string {
  const cleaned = String(raw || '').replace(ID_CLEAN_REGEX, '_').slice(0, maxLen);
  if (cleaned.length >= 1) return cleaned;
  return `${prefix}_${Date.now()}`.slice(0, maxLen);
}

function clampString(raw: unknown, maxLen: number, fallback = ''): string {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return fallback.slice(0, maxLen);
  return trimmed.slice(0, maxLen);
}

function normalizeQuestionType(q: AppQuestion): QuestionType {
  if (q.type === 'tf' || q.type === 'arrange' || q.type === 'mcq') return q.type;
  if (Array.isArray(q.words) && q.words.length >= 2) return 'arrange';
  if (Array.isArray(q.options) && q.options.length === 2) return 'tf';
  return 'mcq';
}

function buildNormalizedFields(q: AppQuestion, orderIndex: number, packBadge: string) {
  const type = normalizeQuestionType(q);
  const topic = clampString(q.topic || packBadge || 'Nahwu-Sharaf', 120, 'Nahwu-Sharaf');
  const question = clampString(q.q, 500, 'Pertanyaan Nahwu-Sharaf');
  const arabic = clampString(q.arabic ?? '', 500, '');
  const explanation = clampString(
    q.explanation,
    1000,
    'Pembahasan kaidah belum ditambahkan.'
  );
  const safeOrder = Math.max(0, Math.min(500, Math.floor(Number(orderIndex) || 0)));

  let options: string[] = [];
  let words: string[] = [];
  let correct = 0;

  if (type === 'arrange') {
    const rawWords = Array.isArray(q.words) ? q.words : [];
    words = rawWords
      .map((w) => clampString(w, 80, ''))
      .filter(Boolean)
      .slice(0, 12);
    if (words.length < 2) {
      words = ['الكَلِمَةُ', 'الأُولَى'];
    }
    options = [];
    correct = 0;
  } else if (type === 'tf') {
    const rawOpts = Array.isArray(q.options) ? q.options : [];
    options = [
      clampString(rawOpts[0], 200, 'Benar (صَحِيحٌ)'),
      clampString(rawOpts[1], 200, 'Salah (خَطَأٌ)'),
    ];
    correct = Number(q.correct) === 1 ? 1 : 0;
    words = [];
  } else {
    const rawOpts = Array.isArray(q.options) ? q.options : [];
    options = [0, 1, 2, 3].map((idx) =>
      clampString(rawOpts[idx], 200, `Pilihan ${String.fromCharCode(65 + idx)}`)
    );
    const parsedCorrect = Math.floor(Number(q.correct) || 0);
    correct = parsedCorrect >= 0 && parsedCorrect <= 3 ? parsedCorrect : 0;
    words = [];
  }

  return {
    orderIndex: safeOrder,
    type,
    topic,
    question,
    arabic,
    options,
    correct,
    words,
    explanation,
  };
}

function buildPackCreatePayload(pack: AppPack, ownerId: string, questionCount: number) {
  const safePackId = sanitizeId(pack.id, 64, 'pack');
  return {
    id: safePackId,
    title: clampString(pack.title, 160, 'Paket Materi'),
    subtitle: clampString(pack.subtitle, 240, 'Silabus Nahwu-Sharaf'),
    badge: clampString(pack.badge, 60, 'Silabus'),
    themeColor: clampString(pack.themeColor, 40, 'teal'),
    questionCount: Math.max(0, Math.min(200, Math.floor(questionCount))),
    ownerId: sanitizeId(ownerId, 128, 'admin'),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
}

function buildPackUpdatePayload(pack: AppPack, questionCount: number) {
  return {
    title: clampString(pack.title, 160, 'Paket Materi'),
    subtitle: clampString(pack.subtitle, 240, 'Silabus Nahwu-Sharaf'),
    badge: clampString(pack.badge, 60, 'Silabus'),
    themeColor: clampString(pack.themeColor, 40, 'teal'),
    questionCount: Math.max(0, Math.min(200, Math.floor(questionCount))),
    updatedAt: serverTimestamp(),
  };
}

function buildQuestionCreatePayload(
  packId: string,
  questionId: string,
  q: AppQuestion,
  orderIndex: number,
  packBadge: string,
  ownerId: string
) {
  const safePackId = sanitizeId(packId, 64, 'pack');
  const safeQuestionId = sanitizeId(questionId, 64, 'q');
  const fields = buildNormalizedFields(q, orderIndex, packBadge);
  return {
    id: safeQuestionId,
    packId: safePackId,
    ...fields,
    ownerId: sanitizeId(ownerId, 128, 'admin'),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
}

function buildQuestionUpdatePayload(q: AppQuestion, orderIndex: number, packBadge: string) {
  const fields = buildNormalizedFields(q, orderIndex, packBadge);
  return {
    ...fields,
    updatedAt: serverTimestamp(),
  };
}

function firestoreDocToAppQuestion(docId: string, data: Record<string, unknown>): AppQuestion {
  const type = (data.type === 'tf' || data.type === 'arrange' ? data.type : 'mcq') as QuestionType;
  const base: AppQuestion = {
    id: String(data.id || docId),
    type,
    topic: typeof data.topic === 'string' ? data.topic : undefined,
    q: typeof data.question === 'string' ? data.question : '',
    arabic: typeof data.arabic === 'string' ? data.arabic : '',
    explanation: typeof data.explanation === 'string' ? data.explanation : '',
    orderIndex: typeof data.orderIndex === 'number' ? data.orderIndex : 0,
  };
  if (type === 'arrange') {
    base.words = Array.isArray(data.words) ? data.words.map(String) : [];
  } else {
    base.options = Array.isArray(data.options) ? data.options.map(String) : [];
    base.correct = typeof data.correct === 'number' ? data.correct : 0;
  }
  return base;
}

function formatUser(user: User | null): FirebaseAuthSnapshot | null {
  if (!user) return null;
  return {
    uid: user.uid,
    email: user.email,
    displayName: user.displayName,
    emailVerified: user.emailVerified,
  };
}

function extractReadableError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.includes('Quota exceeded')) {
    return 'Kuota harian Firestore tercapai. Kuota akan direset besok.';
  }
  if (raw.includes('permission-denied') || raw.includes('Missing or insufficient permissions')) {
    return 'Akses Firestore ditolak. Pastikan login menggunakan akun Google admin yang terdaftar.';
  }
  if (raw.includes('auth/popup-closed-by-user')) {
    return 'Popup login Google ditutup sebelum selesai.';
  }
  return raw.slice(0, 180);
}

class NahwuFirebaseBridge {
  private unsubscribers: Unsubscribe[] = [];
  private statusListeners: Array<(status: FirebaseSyncStatus) => void> = [];
  private packsCallback: ((packId: string, questions: AppQuestion[]) => void) | null = null;
  private defaultPacksRef: Record<string, AppPack> | null = null;
  private status: FirebaseSyncStatus = {
    connected: false,
    syncing: false,
    seeded: false,
    user: null,
    error: null,
    lastSyncedAt: null,
  };

  constructor() {
    onAuthStateChanged(auth, (user) => {
      this.updateStatus({
        user: formatUser(user),
        connected: Boolean(user),
        error: null,
      });
      if (user && this.defaultPacksRef && this.packsCallback) {
        void this.startSync(this.defaultPacksRef, this.packsCallback);
      } else if (!user) {
        this.stopListeners();
        this.updateStatus({ connected: false, syncing: false, seeded: false });
      }
    });
  }

  private updateStatus(patch: Partial<FirebaseSyncStatus>) {
    this.status = { ...this.status, ...patch };
    for (const listener of this.statusListeners) {
      try {
        listener(this.status);
      } catch {
        // Ignore listener UI errors
      }
    }
  }

  getStatus(): FirebaseSyncStatus {
    return this.status;
  }

  onStatusChange(listener: (status: FirebaseSyncStatus) => void): () => void {
    this.statusListeners.push(listener);
    listener(this.status);
    return () => {
      this.statusListeners = this.statusListeners.filter((l) => l !== listener);
    };
  }

  private stopListeners() {
    for (const unsub of this.unsubscribers) {
      try {
        unsub();
      } catch {
        // Ignore
      }
    }
    this.unsubscribers = [];
  }

  async signInWithGoogle(): Promise<FirebaseAuthSnapshot> {
    try {
      this.updateStatus({ syncing: true, error: null });
      const cred = await signInWithPopup(auth, googleProvider);
      const userSnap = formatUser(cred.user);
      if (!userSnap) {
        throw new Error('Gagal mendapatkan data akun Google.');
      }
      this.updateStatus({ user: userSnap, connected: true, error: null });
      return userSnap;
    } catch (err) {
      const msg = extractReadableError(err);
      this.updateStatus({ syncing: false, error: msg });
      throw new Error(msg);
    }
  }

  async signOutFirebase(): Promise<void> {
    this.stopListeners();
    await signOut(auth);
    this.updateStatus({
      connected: false,
      syncing: false,
      seeded: false,
      user: null,
      error: null,
    });
  }

  registerDefaultPacks(
    defaultPacks: Record<string, AppPack>,
    onPackQuestionsUpdated: (packId: string, questions: AppQuestion[]) => void
  ) {
    this.defaultPacksRef = defaultPacks;
    this.packsCallback = onPackQuestionsUpdated;
    if (auth.currentUser) {
      void this.startSync(defaultPacks, onPackQuestionsUpdated);
    }
  }

  async startSync(
    defaultPacks: Record<string, AppPack>,
    onPackQuestionsUpdated: (packId: string, questions: AppQuestion[]) => void
  ): Promise<void> {
    const user = auth.currentUser;
    if (!user) return;

    this.defaultPacksRef = defaultPacks;
    this.packsCallback = onPackQuestionsUpdated;
    this.stopListeners();
    this.updateStatus({ syncing: true, error: null });

    try {
      // Seed missing packs atomically so Firestore immediately holds all 72 questions
      await this.seedMissingPacks(defaultPacks, user.uid);

      // Attach real-time listeners per pack subcollection
      const packIds = Object.keys(defaultPacks);
      for (const packId of packIds) {
        const questionsPath = `quizPacks/${packId}/questions`;
        const colRef = collection(db, 'quizPacks', packId, 'questions');
        const unsub = onSnapshot(
          colRef,
          (snapshot) => {
            const list: AppQuestion[] = snapshot.docs
              .map((d) => firestoreDocToAppQuestion(d.id, d.data() as Record<string, unknown>))
              .sort((a, b) => (a.orderIndex ?? 0) - (b.orderIndex ?? 0));
            onPackQuestionsUpdated(packId, list);
            this.updateStatus({
              connected: true,
              syncing: false,
              seeded: true,
              error: null,
              lastSyncedAt: Date.now(),
            });
          },
          (error) => {
            this.updateStatus({
              syncing: false,
              error: extractReadableError(error),
            });
            handleFirestoreError(error, OperationType.LIST, questionsPath);
          }
        );
        this.unsubscribers.push(unsub);
      }
    } catch (err) {
      const msg = extractReadableError(err);
      this.updateStatus({ syncing: false, error: msg });
      throw new Error(msg);
    }
  }

  private async seedMissingPacks(
    defaultPacks: Record<string, AppPack>,
    ownerUid: string
  ): Promise<void> {
    const packsPath = 'quizPacks';
    let existingPackIds = new Set<string>();
    try {
      const snap = await getDocs(collection(db, packsPath));
      existingPackIds = new Set(snap.docs.map((d) => d.id));
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, packsPath);
    }

    for (const [packId, pack] of Object.entries(defaultPacks)) {
      if (existingPackIds.has(packId)) {
        continue;
      }
      await this.seedSinglePackAtomic(pack, ownerUid);
    }
  }

  private async seedSinglePackAtomic(pack: AppPack, ownerUid: string): Promise<void> {
    const packId = sanitizeId(pack.id, 64, 'pack');
    const packPath = `quizPacks/${packId}`;
    const batch = writeBatch(db);
    const packRef = doc(db, 'quizPacks', packId);
    const questions = Array.isArray(pack.questions) ? pack.questions.slice(0, 200) : [];

    batch.set(packRef, buildPackCreatePayload(pack, ownerUid, questions.length));

    questions.forEach((q, idx) => {
      const qId = sanitizeId(q.id || `${packId}_q${idx + 1}`, 64, 'q');
      const qRef = doc(db, 'quizPacks', packId, 'questions', qId);
      batch.set(
        qRef,
        buildQuestionCreatePayload(packId, qId, q, idx, pack.badge, ownerUid)
      );
    });

    try {
      await batch.commit();
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, packPath);
    }
  }

  async saveQuestion(
    pack: AppPack,
    question: AppQuestion,
    orderIndex: number,
    totalCountAfterSave: number
  ): Promise<string> {
    const user = auth.currentUser;
    if (!user) {
      throw new Error('Silakan hubungkan akun Google Firebase terlebih dahulu.');
    }

    const packId = sanitizeId(pack.id, 64, 'pack');
    const packRef = doc(db, 'quizPacks', packId);
    const packPath = `quizPacks/${packId}`;

    let packExists = false;
    try {
      const packSnap = await getDoc(packRef);
      packExists = packSnap.exists();
    } catch (error) {
      handleFirestoreError(error, OperationType.GET, packPath);
    }

    if (!packExists) {
      try {
        await setDoc(packRef, buildPackCreatePayload(pack, user.uid, totalCountAfterSave));
      } catch (error) {
        handleFirestoreError(error, OperationType.CREATE, packPath);
      }
    }

    const isUpdate = Boolean(question.id);
    const qId = isUpdate
      ? sanitizeId(question.id as string, 64, 'q')
      : sanitizeId(`${packId}_q_${Date.now()}_${Math.floor(Math.random() * 1000)}`, 64, 'q');
    const qPath = `quizPacks/${packId}/questions/${qId}`;
    const qRef = doc(db, 'quizPacks', packId, 'questions', qId);

    if (isUpdate) {
      let qExists = false;
      try {
        const qSnap = await getDoc(qRef);
        qExists = qSnap.exists();
      } catch (error) {
        handleFirestoreError(error, OperationType.GET, qPath);
      }

      if (qExists) {
        try {
          await updateDoc(qRef, buildQuestionUpdatePayload(question, orderIndex, pack.badge));
        } catch (error) {
          handleFirestoreError(error, OperationType.UPDATE, qPath);
        }
      } else {
        try {
          await setDoc(
            qRef,
            buildQuestionCreatePayload(packId, qId, question, orderIndex, pack.badge, user.uid)
          );
        } catch (error) {
          handleFirestoreError(error, OperationType.CREATE, qPath);
        }
      }
    } else {
      try {
        await setDoc(
          qRef,
          buildQuestionCreatePayload(packId, qId, question, orderIndex, pack.badge, user.uid)
        );
      } catch (error) {
        handleFirestoreError(error, OperationType.CREATE, qPath);
      }
    }

    if (packExists) {
      try {
        await updateDoc(packRef, buildPackUpdatePayload(pack, totalCountAfterSave));
      } catch (error) {
        handleFirestoreError(error, OperationType.UPDATE, packPath);
      }
    }

    this.updateStatus({ lastSyncedAt: Date.now(), error: null });
    return qId;
  }

  async deleteQuestion(
    pack: AppPack,
    questionId: string,
    totalCountAfterDelete: number
  ): Promise<void> {
    const user = auth.currentUser;
    if (!user) {
      throw new Error('Silakan hubungkan akun Google Firebase terlebih dahulu.');
    }

    const packId = sanitizeId(pack.id, 64, 'pack');
    const qId = sanitizeId(questionId, 64, 'q');
    const qPath = `quizPacks/${packId}/questions/${qId}`;
    const packPath = `quizPacks/${packId}`;

    try {
      await deleteDoc(doc(db, 'quizPacks', packId, 'questions', qId));
    } catch (error) {
      handleFirestoreError(error, OperationType.DELETE, qPath);
    }

    try {
      await updateDoc(doc(db, 'quizPacks', packId), buildPackUpdatePayload(pack, totalCountAfterDelete));
    } catch (error) {
      handleFirestoreError(error, OperationType.UPDATE, packPath);
    }

    this.updateStatus({ lastSyncedAt: Date.now(), error: null });
  }

  async resetPackToDefault(pack: AppPack, defaultQuestions: AppQuestion[]): Promise<void> {
    const user = auth.currentUser;
    if (!user) {
      throw new Error('Silakan hubungkan akun Google Firebase terlebih dahulu.');
    }

    const packId = sanitizeId(pack.id, 64, 'pack');
    const packRef = doc(db, 'quizPacks', packId);
    const packPath = `quizPacks/${packId}`;
    const questionsPath = `quizPacks/${packId}/questions`;

    let packExists = false;
    try {
      const packSnap = await getDoc(packRef);
      packExists = packSnap.exists();
    } catch (error) {
      handleFirestoreError(error, OperationType.GET, packPath);
    }

    const existingDocs = [];
    if (packExists) {
      try {
        const snap = await getDocs(collection(db, 'quizPacks', packId, 'questions'));
        existingDocs.push(...snap.docs);
      } catch (error) {
        handleFirestoreError(error, OperationType.LIST, questionsPath);
      }
    }

    if (packExists && existingDocs.length > 0) {
      const deleteBatch = writeBatch(db);
      for (const existingDoc of existingDocs) {
        deleteBatch.delete(existingDoc.ref);
      }
      try {
        await deleteBatch.commit();
      } catch (error) {
        handleFirestoreError(error, OperationType.DELETE, questionsPath);
      }
    }

    const createBatch = writeBatch(db);
    const safeDefaults = defaultQuestions.slice(0, 200);

    if (packExists) {
      createBatch.update(packRef, buildPackUpdatePayload(pack, safeDefaults.length));
    } else {
      createBatch.set(packRef, buildPackCreatePayload(pack, user.uid, safeDefaults.length));
    }

    safeDefaults.forEach((q, idx) => {
      const qId = sanitizeId(`${packId}_q${idx + 1}`, 64, 'q');
      const qRef = doc(db, 'quizPacks', packId, 'questions', qId);
      createBatch.set(
        qRef,
        buildQuestionCreatePayload(packId, qId, q, idx, pack.badge, user.uid)
      );
    });

    try {
      await createBatch.commit();
      this.updateStatus({ lastSyncedAt: Date.now(), error: null });
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, packPath);
    }
  }
}

const bridge = new NahwuFirebaseBridge();

declare global {
  interface Window {
    NahwuFirebase?: NahwuFirebaseBridge;
  }
}

window.NahwuFirebase = bridge;
window.dispatchEvent(new CustomEvent('nahwuhoot:firebase-ready'));
