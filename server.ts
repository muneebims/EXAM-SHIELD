import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import { initializeApp, getApps, getApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { createServer as createViteServer } from 'vite';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const BOOTSTRAPPED_ADMIN_EMAIL = '24bssw062@student.hitms.edu.pk';
const STATE_FILE = path.resolve(process.cwd(), '.examshield-server-state.json');

interface FirebaseAppletConfig {
  projectId: string;
  firestoreDatabaseId?: string;
}

function loadFirebaseConfig(): FirebaseAppletConfig {
  const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
  if (!fs.existsSync(cfgPath)) {
    throw new Error('Missing firebase-applet-config.json. Provision Firebase before starting server.');
  }
  const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf-8')) as FirebaseAppletConfig;
  if (!parsed.projectId || parsed.projectId === 'remixed-project-id') {
    throw new Error('Firebase project is not provisioned yet (placeholder config detected).');
  }
  return parsed;
}

const firebaseConfig = loadFirebaseConfig();
const adminApp = getApps().length
  ? getApp()
  : initializeApp({ projectId: firebaseConfig.projectId });
const adminAuth = getAuth(adminApp);

const SIGNING_SECRET = process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
  ? process.env.SESSION_SECRET
  : crypto.randomBytes(32).toString('hex');

interface StoredExamVault {
  examId: string;
  title: string;
  courseCode: string;
  durationMinutes: number;
  passingScore: number;
  assignedEmails: string[];
  answerKey: Record<string, number>;
  pointsMap: Record<string, number>;
}

interface StoredSessionRecord {
  sessionId: string;
  examId: string;
  studentUid: string;
  studentEmail: string;
  studentName: string;
  rollNumber: string;
  startedAtMs: number;
  deadlineAtMs: number;
  answers: Record<string, number>;
  tabSwitchCount: number;
  sessionTokenSignature: string;
  status: 'in_progress' | 'submitted' | 'expired';
  finalizedSubmission?: {
    id: string;
    examId: string;
    examTitle: string;
    courseCode: string;
    studentUid: string;
    studentName: string;
    studentEmail: string;
    rollNumber: string;
    answers: Record<string, number>;
    gradedResults: Record<string, {
      selectedIndex: number | null;
      correctIndex: number;
      isCorrect: boolean;
      pointsEarned: number;
      maxPoints: number;
    }>;
    score: number;
    earnedPoints: number;
    totalPoints: number;
    passed: boolean;
    tabSwitchCount: number;
    submissionReason: 'manual' | 'auto_timeout' | 'auto_finalized';
    startedAtMs: number;
    deadlineAtMs: number;
    submittedAtMs: number;
    integrityHash: string;
  };
}

interface ServerPersistedState {
  adminPasscodeHash: string | null;
  adminPasscodeSalt: string | null;
  elevatedAdminUids: string[];
  examVault: Record<string, StoredExamVault>;
  sessions: Record<string, StoredSessionRecord>;
}

function readServerState(): ServerPersistedState {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = fs.readFileSync(STATE_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as Partial<ServerPersistedState>;
      return {
        adminPasscodeHash: parsed.adminPasscodeHash ?? null,
        adminPasscodeSalt: parsed.adminPasscodeSalt ?? null,
        elevatedAdminUids: Array.isArray(parsed.elevatedAdminUids) ? parsed.elevatedAdminUids : [],
        examVault: parsed.examVault && typeof parsed.examVault === 'object' ? parsed.examVault : {},
        sessions: parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {},
      };
    }
  } catch (err) {
    console.error('Failed to read server state file:', err);
  }
  return {
    adminPasscodeHash: null,
    adminPasscodeSalt: null,
    elevatedAdminUids: [],
    examVault: {},
    sessions: {},
  };
}

function writeServerState(state: ServerPersistedState): void {
  try {
    fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf-8');
  } catch (err) {
    console.error('Failed to persist server state file:', err);
  }
}

let serverState: ServerPersistedState = readServerState();

function signHmac(payload: string): string {
  return crypto.createHmac('sha256', SIGNING_SECRET).update(payload).digest('hex');
}

function createSessionSignature(examId: string, uid: string, startedAtMs: number, deadlineAtMs: number): string {
  return signHmac(`${examId}:${uid}:${startedAtMs}:${deadlineAtMs}`);
}

function createSubmissionIntegrityHash(payload: {
  id: string;
  examId: string;
  studentUid: string;
  score: number;
  earnedPoints: number;
  totalPoints: number;
  submittedAtMs: number;
}): string {
  return signHmac(
    `${payload.id}|${payload.examId}|${payload.studentUid}|${payload.score}|${payload.earnedPoints}|${payload.totalPoints}|${payload.submittedAtMs}`,
  );
}

interface AuthenticatedRequest extends Request {
  authUser?: {
    uid: string;
    email: string;
    name: string;
    emailVerified: boolean;
    idToken: string;
    isAdmin: boolean;
  };
}

function isValidSafeId(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 1 && value.length <= 128 && /^[a-zA-Z0-9_-]+$/.test(value);
}

async function fetchFirestoreDocWithToken(docPath: string, idToken: string): Promise<{ exists: boolean; data: Record<string, unknown> | null }> {
  const dbId = firebaseConfig.firestoreDatabaseId || '(default)';
  const safeSegments = docPath.split('/').map((seg) => encodeURIComponent(seg)).join('/');
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(firebaseConfig.projectId)}/databases/${encodeURIComponent(dbId)}/documents/${safeSegments}`;
  const resp = await fetch(url, {
    headers: {
      Authorization: `Bearer ${idToken}`,
    },
  });
  if (resp.status === 404) {
    return { exists: false, data: null };
  }
  if (!resp.ok) {
    return { exists: false, data: null };
  }
  const json = (await resp.json()) as { fields?: Record<string, unknown> };
  return { exists: true, data: json.fields ?? {} };
}

function parseFirestoreValue(val: unknown): unknown {
  if (!val || typeof val !== 'object') return undefined;
  const record = val as Record<string, unknown>;
  if ('stringValue' in record) return record.stringValue;
  if ('integerValue' in record) return Number(record.integerValue);
  if ('doubleValue' in record) return Number(record.doubleValue);
  if ('booleanValue' in record) return Boolean(record.booleanValue);
  if ('arrayValue' in record) {
    const arr = record.arrayValue as { values?: unknown[] };
    return Array.isArray(arr.values) ? arr.values.map(parseFirestoreValue) : [];
  }
  if ('mapValue' in record) {
    const mp = record.mapValue as { fields?: Record<string, unknown> };
    const out: Record<string, unknown> = {};
    if (mp.fields) {
      for (const [k, v] of Object.entries(mp.fields)) {
        out[k] = parseFirestoreValue(v);
      }
    }
    return out;
  }
  return undefined;
}

async function checkIsAdmin(uid: string, email: string, idToken: string): Promise<boolean> {
  if (email.toLowerCase() === BOOTSTRAPPED_ADMIN_EMAIL.toLowerCase()) {
    return true;
  }
  const adminDoc = await fetchFirestoreDocWithToken(`admins/${uid}`, idToken);
  return adminDoc.exists;
}

async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Authentication token required.' });
      return;
    }
    const idToken = authHeader.slice('Bearer '.length).trim();
    if (!idToken) {
      res.status(401).json({ error: 'Invalid authorization header.' });
      return;
    }
    const decoded = await adminAuth.verifyIdToken(idToken);
    if (!decoded.email || decoded.email_verified !== true) {
      res.status(403).json({ error: 'Verified institutional email is required.' });
      return;
    }
    const email = decoded.email.toLowerCase();
    const isAdmin = await checkIsAdmin(decoded.uid, email, idToken);
    req.authUser = {
      uid: decoded.uid,
      email,
      name: typeof decoded.name === 'string' && decoded.name ? decoded.name : email.split('@')[0],
      emailVerified: true,
      idToken,
      isAdmin,
    };
    next();
  } catch (err) {
    console.error('Token verification failed:', err);
    res.status(401).json({ error: 'Invalid or expired authentication session.' });
  }
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!req.authUser) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (!req.authUser.isAdmin) {
    res.status(403).json({ error: 'Administrator authorization required for this route.' });
    return;
  }
  next();
}

function gradeSubmission(
  vault: StoredExamVault,
  session: StoredSessionRecord,
  submittedAnswers: Record<string, number>,
  tabSwitchCount: number,
  submissionReason: 'manual' | 'auto_timeout' | 'auto_finalized',
  submittedAtMs: number,
) {
  const gradedResults: Record<string, {
    selectedIndex: number | null;
    correctIndex: number;
    isCorrect: boolean;
    pointsEarned: number;
    maxPoints: number;
  }> = {};

  let earnedPoints = 0;
  let totalPoints = 0;

  for (const [questionId, correctIndex] of Object.entries(vault.answerKey)) {
    const maxPoints = Number(vault.pointsMap[questionId] ?? 10);
    totalPoints += maxPoints;
    const rawSelected = submittedAnswers[questionId];
    const selectedIndex = typeof rawSelected === 'number' && Number.isInteger(rawSelected) && rawSelected >= 0 && rawSelected <= 3
      ? rawSelected
      : null;
    const isCorrect = selectedIndex !== null && selectedIndex === correctIndex;
    const pointsEarned = isCorrect ? maxPoints : 0;
    earnedPoints += pointsEarned;
    gradedResults[questionId] = {
      selectedIndex,
      correctIndex,
      isCorrect,
      pointsEarned,
      maxPoints,
    };
  }

  const score = totalPoints > 0 ? Math.round((earnedPoints / totalPoints) * 100) : 0;
  const passed = score >= vault.passingScore;
  const submissionId = `${vault.examId}_${session.studentUid}`;
  const integrityHash = createSubmissionIntegrityHash({
    id: submissionId,
    examId: vault.examId,
    studentUid: session.studentUid,
    score,
    earnedPoints,
    totalPoints,
    submittedAtMs,
  });

  return {
    id: submissionId,
    examId: vault.examId,
    examTitle: vault.title,
    courseCode: vault.courseCode,
    studentUid: session.studentUid,
    studentName: session.studentName,
    studentEmail: session.studentEmail,
    rollNumber: session.rollNumber,
    answers: submittedAnswers,
    gradedResults,
    score,
    earnedPoints,
    totalPoints,
    passed,
    tabSwitchCount,
    submissionReason,
    startedAtMs: session.startedAtMs,
    deadlineAtMs: session.deadlineAtMs,
    submittedAtMs,
    integrityHash,
  };
}

function verifyPasscodeInput(candidate: string): boolean {
  const envCode = process.env.ADMIN_ACCESS_CODE;
  if (envCode && envCode.trim().length > 0) {
    const a = Buffer.from(candidate);
    const b = Buffer.from(envCode.trim());
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  if (serverState.adminPasscodeHash && serverState.adminPasscodeSalt) {
    const derived = crypto.scryptSync(candidate, serverState.adminPasscodeSalt, 64);
    const stored = Buffer.from(serverState.adminPasscodeHash, 'hex');
    return derived.length === stored.length && crypto.timingSafeEqual(derived, stored);
  }
  return false;
}

const DEMO_EXAM_PACK = [
  {
    id: 'exam_cybersec_101',
    title: 'Network Defense & Applied Cryptography',
    courseCode: 'CYB-401',
    description: 'Midterm assessment covering TLS 1.3 handshakes, symmetric/asymmetric cipher suites, zero-trust perimeter controls, and intrusion detection.',
    durationMinutes: 25,
    passingScore: 70,
    status: 'active' as const,
    randomizeQuestions: true,
    randomizeOptions: true,
    questions: [
      {
        id: 'q_cyb_1',
        prompt: 'Which key exchange mechanism provides forward secrecy in TLS 1.3 connections?',
        options: ['Static RSA Key Transport', 'Ephemeral Diffie-Hellman (ECDHE)', 'MD5 Pre-Shared Key', 'ECB Block Chaining'],
        correctIndex: 1,
        points: 20,
      },
      {
        id: 'q_cyb_2',
        prompt: 'What is the primary security objective of HMAC-SHA256 when signing an examination payload?',
        options: ['Compressing the JSON payload', 'Encrypting client CSS assets', 'Verifying message integrity and authenticity', 'Bypassing firewall inspection'],
        correctIndex: 2,
        points: 20,
      },
      {
        id: 'q_cyb_3',
        prompt: 'Why should security-critical exam deadlines always be validated on the server rather than only in browser JavaScript?',
        options: ['Browser timers run slower on dark mode', 'Clients can manipulate system clocks and client-side state', 'JavaScript cannot compute milliseconds', 'Firestore forbids Date.now() on clients'],
        correctIndex: 1,
        points: 20,
      },
      {
        id: 'q_cyb_4',
        prompt: 'Which HTTP response status code accurately represents an authenticated user lacking administrator privileges?',
        options: ['200 OK', '301 Moved Permanently', '403 Forbidden', '502 Bad Gateway'],
        correctIndex: 2,
        points: 20,
      },
      {
        id: 'q_cyb_5',
        prompt: 'In Zero-Trust Architecture, what principle governs access to sensitive examination answer keys?',
        options: ['Implicit trust on local Wi-Fi', 'Least privilege and explicit per-request verification', 'Security through client obfuscation', 'Shared plaintext passwords'],
        correctIndex: 1,
        points: 20,
      },
    ],
  },
  {
    id: 'exam_software_eng_202',
    title: 'Distributed Systems & Secure APIs',
    courseCode: 'SWE-305',
    description: 'Comprehensive module quiz on idempotent transactions, consensus protocols, race condition mitigation, and role-based access enforcement.',
    durationMinutes: 20,
    passingScore: 60,
    status: 'active' as const,
    randomizeQuestions: true,
    randomizeOptions: false,
    questions: [
      {
        id: 'q_swe_1',
        prompt: 'Which strategy best prevents duplicate examination submissions under concurrent network retries?',
        options: ['Hiding the submit button with CSS opacity', 'Deterministic composite document IDs with server-side idempotency locks', 'Using Math.random() on the client', 'Allowing unlimited updates on submissions'],
        correctIndex: 1,
        points: 25,
      },
      {
        id: 'q_swe_2',
        prompt: 'What is the main advantage of storing salted scrypt password hashes instead of plaintext secrets?',
        options: ['Faster string sorting', 'Resistance against rainbow tables and offline brute-force attacks', 'Smaller database documents', 'Automatic OAuth token refresh'],
        correctIndex: 1,
        points: 25,
      },
      {
        id: 'q_swe_3',
        prompt: 'Which Firestore security rule pattern prevents privilege escalation during profile creation?',
        options: ['Allowing any field on create', 'Enforcing incoming().role == "student" unless caller isAdmin()', 'Checking role only in React state', 'Disabling email verification checks'],
        correctIndex: 1,
        points: 25,
      },
      {
        id: 'q_swe_4',
        prompt: 'When an examination timer expires while a candidate is disconnected, how should the backend respond?',
        options: ['Reset the timer to full duration', 'Auto-finalize the session using the last server-persisted answers', 'Delete the student profile', 'Grant infinite grace time'],
        correctIndex: 1,
        points: 25,
      },
    ],
  },
];

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '512kb' }));

  // Health & Server Clock Endpoint
  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true, serverTimeMs: Date.now() });
  });

  // Verify Auth Session & Role
  app.post('/api/auth/verify', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    res.json({
      uid: user.uid,
      email: user.email,
      name: user.name,
      isAdmin: user.isAdmin,
      serverTimeMs: Date.now(),
    });
  });

  // Admin Passcode Status (no secrets leaked)
  app.get('/api/admin/passcode-status', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const hasEnvCode = Boolean(process.env.ADMIN_ACCESS_CODE && process.env.ADMIN_ACCESS_CODE.trim().length > 0);
    const hasClaimedCode = Boolean(serverState.adminPasscodeHash);
    res.json({
      configured: hasEnvCode || hasClaimedCode,
      mode: hasEnvCode ? 'env' : hasClaimedCode ? 'claimed' : 'unclaimed',
      isAdmin: req.authUser!.isAdmin,
    });
  });

  // One-time bootstrap claim of admin verification passcode (if ADMIN_ACCESS_CODE env var is unset)
  app.post('/api/admin/claim-passcode', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!req.authUser!.isAdmin) {
      res.status(403).json({ error: 'Only an existing administrator can initialize the faculty access code.' });
      return;
    }
    if (process.env.ADMIN_ACCESS_CODE && process.env.ADMIN_ACCESS_CODE.trim().length > 0) {
      res.status(409).json({ error: 'Admin access code is managed by environment secrets.' });
      return;
    }
    if (serverState.adminPasscodeHash) {
      res.status(409).json({ error: 'Admin access code has already been claimed.' });
      return;
    }
    const { passcode } = req.body as { passcode?: unknown };
    if (typeof passcode !== 'string' || passcode.trim().length < 8 || passcode.trim().length > 64) {
      res.status(400).json({ error: 'Passcode must be between 8 and 64 characters.' });
      return;
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(passcode.trim(), salt, 64).toString('hex');
    serverState.adminPasscodeSalt = salt;
    serverState.adminPasscodeHash = hash;
    writeServerState(serverState);
    res.json({ ok: true, message: 'Faculty verification passcode securely hashed and locked.' });
  });

  // Verify faculty passcode without allowing out-of-band elevation unsupported by Firestore rules
  app.post('/api/admin/verify-passcode', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const { passcode } = req.body as { passcode?: unknown };

    if (user.isAdmin) {
      res.json({ authorized: true, isAdmin: true });
      return;
    }

    if (typeof passcode !== 'string' || passcode.trim().length === 0) {
      res.status(400).json({ error: 'Faculty verification passcode is required.' });
      return;
    }

    const valid = verifyPasscodeInput(passcode.trim());
    if (!valid) {
      res.status(403).json({ error: 'Invalid faculty verification passcode.' });
      return;
    }

    res.status(403).json({
      error: `Faculty passcode verified, but your account (${user.email}) is not registered in the Firestore administrator list yet. Ask the primary administrator (${BOOTSTRAPPED_ADMIN_EMAIL}) to grant Admin access in Access Control.`,
    });
  });

  // Admin: Provide curated demo pack (keeps demo answer keys off student client bundles)
  app.post('/api/admin/demo-pack', requireAuth, requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const studentEmail = req.authUser!.email;
    const { additionalEmail } = req.body as { additionalEmail?: unknown };
    const extraEmails: string[] = [];
    if (typeof additionalEmail === 'string' && additionalEmail.includes('@')) {
      extraEmails.push(additionalEmail.trim().toLowerCase());
    }
    const assigned = Array.from(new Set([studentEmail, ...extraEmails, 'student.demo@hitms.edu.pk']));

    for (const exam of DEMO_EXAM_PACK) {
      const answerKey: Record<string, number> = {};
      const pointsMap: Record<string, number> = {};
      for (const q of exam.questions) {
        answerKey[q.id] = q.correctIndex;
        pointsMap[q.id] = q.points;
      }
      serverState.examVault[exam.id] = {
        examId: exam.id,
        title: exam.title,
        courseCode: exam.courseCode,
        durationMinutes: exam.durationMinutes,
        passingScore: exam.passingScore,
        assignedEmails: assigned,
        answerKey,
        pointsMap,
      };
    }
    writeServerState(serverState);

    res.json({
      exams: DEMO_EXAM_PACK.map((exam) => ({
        ...exam,
        assignedEmails: assigned,
      })),
    });
  });

  // Admin: Sync authoritative exam answer key & duration to backend vault
  app.post('/api/admin/exams/sync-key', requireAuth, requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const body = req.body as Partial<StoredExamVault>;
    if (!isValidSafeId(body.examId)) {
      res.status(400).json({ error: 'Valid examId is required.' });
      return;
    }
    if (typeof body.title !== 'string' || body.title.trim().length < 2 || body.title.length > 140) {
      res.status(400).json({ error: 'Valid exam title is required.' });
      return;
    }
    if (typeof body.courseCode !== 'string' || body.courseCode.trim().length < 2 || body.courseCode.length > 32) {
      res.status(400).json({ error: 'Valid courseCode is required.' });
      return;
    }
    if (typeof body.durationMinutes !== 'number' || !Number.isInteger(body.durationMinutes) || body.durationMinutes < 1 || body.durationMinutes > 300) {
      res.status(400).json({ error: 'Duration must be an integer between 1 and 300 minutes.' });
      return;
    }
    if (typeof body.passingScore !== 'number' || !Number.isInteger(body.passingScore) || body.passingScore < 0 || body.passingScore > 100) {
      res.status(400).json({ error: 'Passing score must be between 0 and 100.' });
      return;
    }
    if (!body.answerKey || typeof body.answerKey !== 'object') {
      res.status(400).json({ error: 'Answer key map is required.' });
      return;
    }
    const cleanAnswerKey: Record<string, number> = {};
    const cleanPointsMap: Record<string, number> = {};
    for (const [qId, ans] of Object.entries(body.answerKey)) {
      if (!isValidSafeId(qId) || typeof ans !== 'number' || !Number.isInteger(ans) || ans < 0 || ans > 3) {
        res.status(400).json({ error: `Invalid answer key entry for ${qId}.` });
        return;
      }
      cleanAnswerKey[qId] = ans;
      const pts = body.pointsMap && typeof body.pointsMap[qId] === 'number' ? body.pointsMap[qId] : 10;
      cleanPointsMap[qId] = Math.max(1, Math.min(100, Math.round(pts)));
    }
    const assignedEmails = Array.isArray(body.assignedEmails)
      ? body.assignedEmails
          .filter((e): e is string => typeof e === 'string' && e.includes('@'))
          .map((e) => e.trim().toLowerCase())
          .slice(0, 50)
      : [];

    serverState.examVault[body.examId] = {
      examId: body.examId,
      title: body.title.trim(),
      courseCode: body.courseCode.trim(),
      durationMinutes: body.durationMinutes,
      passingScore: body.passingScore,
      assignedEmails,
      answerKey: cleanAnswerKey,
      pointsMap: cleanPointsMap,
    };
    writeServerState(serverState);
    res.json({ ok: true, examId: body.examId, syncedQuestions: Object.keys(cleanAnswerKey).length });
  });

  // Admin: Delete exam key from vault
  app.delete('/api/admin/exams/:examId', requireAuth, requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const { examId } = req.params;
    if (!isValidSafeId(examId)) {
      res.status(400).json({ error: 'Invalid examId.' });
      return;
    }
    delete serverState.examVault[examId];
    writeServerState(serverState);
    res.json({ ok: true });
  });

  // Admin: Verify cryptographic integrity hashes of submissions
  app.post('/api/admin/verify-submissions', requireAuth, requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const { submissions } = req.body as {
      submissions?: Array<{
        id: string;
        examId: string;
        studentUid: string;
        score: number;
        earnedPoints: number;
        totalPoints: number;
        submittedAtMs: number;
        integrityHash: string;
      }>;
    };
    if (!Array.isArray(submissions)) {
      res.status(400).json({ error: 'Submissions array required.' });
      return;
    }
    const results: Record<string, boolean> = {};
    for (const sub of submissions.slice(0, 200)) {
      if (!sub || typeof sub.id !== 'string' || typeof sub.integrityHash !== 'string') continue;
      const expected = createSubmissionIntegrityHash(sub);
      const a = Buffer.from(sub.integrityHash);
      const b = Buffer.from(expected);
      results[sub.id] = a.length === b.length && crypto.timingSafeEqual(a, b);
    }
    res.json({ verified: results });
  });

  // Student: Start (or resume) a server-clocked examination session
  app.post('/api/exams/:examId/start', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const { examId } = req.params;
      if (!isValidSafeId(examId)) {
        res.status(400).json({ error: 'Invalid examination identifier.' });
        return;
      }

      const user = req.authUser!;
      const { rollNumber, studentName } = req.body as { rollNumber?: unknown; studentName?: unknown };

      // Verify assignment and active status via Firestore REST API using caller's ID token
      const examDoc = await fetchFirestoreDocWithToken(`exams/${examId}`, user.idToken);
      if (!examDoc.exists || !examDoc.data) {
        res.status(403).json({ error: 'Examination not found or not assigned to your account.' });
        return;
      }

      const status = parseFirestoreValue(examDoc.data.status);
      const title = String(parseFirestoreValue(examDoc.data.title) || 'Examination');
      const courseCode = String(parseFirestoreValue(examDoc.data.courseCode) || 'COURSE');
      const durationMinutes = Number(parseFirestoreValue(examDoc.data.durationMinutes) || 30);
      const assignedEmails = (parseFirestoreValue(examDoc.data.assignedEmails) as string[] | undefined) || [];

      if (!user.isAdmin && !assignedEmails.map((e) => e.toLowerCase()).includes(user.email)) {
        res.status(403).json({ error: 'You are not assigned to this examination.' });
        return;
      }
      if (status !== 'active') {
        res.status(403).json({ error: `Examination is currently ${String(status)} and cannot be started.` });
        return;
      }

      const sessionId = `${examId}_${user.uid}`;

      // Prevent duplicate submission (check Firestore & server state)
      const existingSubDoc = await fetchFirestoreDocWithToken(`submissions/${sessionId}`, user.idToken);
      if (existingSubDoc.exists) {
        res.status(409).json({ error: 'Duplicate submission blocked: you have already completed this examination.' });
        return;
      }

      const now = Date.now();
      const existingSession = serverState.sessions[sessionId];
      if (existingSession) {
        if (existingSession.status !== 'in_progress') {
          res.status(409).json({
            error: 'Examination session has already been finalized.',
            finalizedSubmission: existingSession.finalizedSubmission ?? null,
          });
          return;
        }
        // Check if existing session has expired on the server
        if (now > existingSession.deadlineAtMs) {
          const vault = serverState.examVault[examId];
          if (vault) {
            const finalized = gradeSubmission(
              vault,
              existingSession,
              existingSession.answers,
              existingSession.tabSwitchCount,
              'auto_finalized',
              existingSession.deadlineAtMs,
            );
            existingSession.status = 'expired';
            existingSession.finalizedSubmission = finalized;
            writeServerState(serverState);
            res.status(410).json({
              error: 'Examination deadline expired. Your saved answers were automatically finalized.',
              finalizedSubmission: finalized,
            });
            return;
          }
        }

        res.json({
          sessionId,
          examId,
          startedAtMs: existingSession.startedAtMs,
          deadlineAtMs: existingSession.deadlineAtMs,
          serverTimeMs: now,
          sessionTokenSignature: existingSession.sessionTokenSignature,
          answers: existingSession.answers,
          tabSwitchCount: existingSession.tabSwitchCount,
        });
        return;
      }

      // Also check if Firestore already had a session (e.g., if server restarted)
      const fsSessionDoc = await fetchFirestoreDocWithToken(`examSessions/${sessionId}`, user.idToken);
      if (fsSessionDoc.exists && fsSessionDoc.data) {
        const fsStatus = String(parseFirestoreValue(fsSessionDoc.data.status) || 'in_progress');
        const fsStarted = Number(parseFirestoreValue(fsSessionDoc.data.startedAtMs) || now);
        const fsDeadline = Number(parseFirestoreValue(fsSessionDoc.data.deadlineAtMs) || now + durationMinutes * 60_000);
        const fsAnswers = (parseFirestoreValue(fsSessionDoc.data.answers) as Record<string, number> | undefined) || {};
        const fsTabCount = Number(parseFirestoreValue(fsSessionDoc.data.tabSwitchCount) || 0);
        const sig = createSessionSignature(examId, user.uid, fsStarted, fsDeadline);

        serverState.sessions[sessionId] = {
          sessionId,
          examId,
          studentUid: user.uid,
          studentEmail: user.email,
          studentName: typeof studentName === 'string' && studentName.trim() ? studentName.trim() : user.name,
          rollNumber: typeof rollNumber === 'string' ? rollNumber.trim() : '',
          startedAtMs: fsStarted,
          deadlineAtMs: fsDeadline,
          answers: fsAnswers,
          tabSwitchCount: fsTabCount,
          sessionTokenSignature: sig,
          status: fsStatus === 'in_progress' ? 'in_progress' : 'submitted',
        };
        writeServerState(serverState);

        if (fsStatus !== 'in_progress') {
          res.status(409).json({ error: 'Examination session already submitted.' });
          return;
        }
        res.json({
          sessionId,
          examId,
          startedAtMs: fsStarted,
          deadlineAtMs: fsDeadline,
          serverTimeMs: now,
          sessionTokenSignature: sig,
          answers: fsAnswers,
          tabSwitchCount: fsTabCount,
        });
        return;
      }

      // Create brand new authoritative server-timed session
      const startedAtMs = now;
      const deadlineAtMs = startedAtMs + durationMinutes * 60_000;
      const sessionTokenSignature = createSessionSignature(examId, user.uid, startedAtMs, deadlineAtMs);

      serverState.sessions[sessionId] = {
        sessionId,
        examId,
        studentUid: user.uid,
        studentEmail: user.email,
        studentName: typeof studentName === 'string' && studentName.trim() ? studentName.trim() : user.name,
        rollNumber: typeof rollNumber === 'string' ? rollNumber.trim() : '',
        startedAtMs,
        deadlineAtMs,
        answers: {},
        tabSwitchCount: 0,
        sessionTokenSignature,
        status: 'in_progress',
      };
      if (!serverState.examVault[examId]) {
        serverState.examVault[examId] = {
          examId,
          title,
          courseCode,
          durationMinutes,
          passingScore: Number(parseFirestoreValue(examDoc.data.passingScore) || 60),
          assignedEmails,
          answerKey: {},
          pointsMap: {},
        };
      }
      writeServerState(serverState);

      res.json({
        sessionId,
        examId,
        startedAtMs,
        deadlineAtMs,
        serverTimeMs: now,
        sessionTokenSignature,
        answers: {},
        tabSwitchCount: 0,
      });
    } catch (err) {
      console.error('Start exam error:', err);
      res.status(500).json({ error: 'Unable to initialize secure exam session.' });
    }
  });

  // Student: Heartbeat & auto-save answers on server (authoritative clock check)
  app.post('/api/exams/:examId/heartbeat', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const { examId } = req.params;
    if (!isValidSafeId(examId)) {
      res.status(400).json({ error: 'Invalid examId.' });
      return;
    }
    const user = req.authUser!;
    const sessionId = `${examId}_${user.uid}`;
    const session = serverState.sessions[sessionId];
    if (!session) {
      res.status(404).json({ error: 'Active session not found.' });
      return;
    }
    if (session.status !== 'in_progress') {
      res.json({ expired: true, status: session.status, serverTimeMs: Date.now() });
      return;
    }

    const { answers, tabSwitchCount } = req.body as {
      answers?: Record<string, number>;
      tabSwitchCount?: number;
    };

    if (answers && typeof answers === 'object') {
      const sanitized: Record<string, number> = {};
      for (const [qId, opt] of Object.entries(answers)) {
        if (isValidSafeId(qId) && typeof opt === 'number' && Number.isInteger(opt) && opt >= 0 && opt <= 3) {
          sanitized[qId] = opt;
        }
      }
      session.answers = sanitized;
    }
    if (typeof tabSwitchCount === 'number' && Number.isInteger(tabSwitchCount) && tabSwitchCount >= session.tabSwitchCount && tabSwitchCount <= 500) {
      session.tabSwitchCount = tabSwitchCount;
    }
    writeServerState(serverState);

    const now = Date.now();
    const remainingMs = Math.max(0, session.deadlineAtMs - now);
    const expired = now >= session.deadlineAtMs;
    res.json({
      expired,
      remainingMs,
      serverTimeMs: now,
      deadlineAtMs: session.deadlineAtMs,
    });
  });

  // Student: Server-validated & server-graded submission endpoint
  app.post('/api/exams/:examId/submit', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const { examId } = req.params;
      if (!isValidSafeId(examId)) {
        res.status(400).json({ error: 'Invalid examId.' });
        return;
      }
      const user = req.authUser!;
      const sessionId = `${examId}_${user.uid}`;

      const { answers, tabSwitchCount, reason, sessionTokenSignature } = req.body as {
        answers?: Record<string, number>;
        tabSwitchCount?: number;
        reason?: 'manual' | 'auto_timeout';
        sessionTokenSignature?: string;
      };

      const session = serverState.sessions[sessionId];
      if (!session) {
        res.status(404).json({ error: 'No active examination session found on server.' });
        return;
      }
      if (session.status !== 'in_progress') {
        res.status(409).json({
          error: 'Duplicate submission blocked: examination already finalized.',
          submission: session.finalizedSubmission ?? null,
        });
        return;
      }

      if (typeof sessionTokenSignature !== 'string' || sessionTokenSignature !== session.sessionTokenSignature) {
        res.status(403).json({ error: 'Invalid session security signature.' });
        return;
      }

      const existingSubDoc = await fetchFirestoreDocWithToken(`submissions/${sessionId}`, user.idToken);
      if (existingSubDoc.exists) {
        res.status(409).json({ error: 'Duplicate submission detected in database.' });
        return;
      }

      const vault = serverState.examVault[examId];
      if (!vault || Object.keys(vault.answerKey).length === 0) {
        res.status(503).json({ error: 'Examination answer key is not synced on validation server. Please ask administrator to re-save exam.' });
        return;
      }

      const now = Date.now();
      const GRACE_BUFFER_MS = 15_000;
      const isPastDeadline = now > session.deadlineAtMs + GRACE_BUFFER_MS;

      // If student tries to manually submit well after deadline expired, grade last server-saved answers and mark auto_finalized
      const effectiveAnswers: Record<string, number> = {};
      const sourceAnswers = isPastDeadline ? session.answers : (answers && typeof answers === 'object' ? answers : session.answers);
      for (const [qId, opt] of Object.entries(sourceAnswers)) {
        if (isValidSafeId(qId) && typeof opt === 'number' && Number.isInteger(opt) && opt >= 0 && opt <= 3) {
          effectiveAnswers[qId] = opt;
        }
      }

      const finalTabCount = typeof tabSwitchCount === 'number' && Number.isInteger(tabSwitchCount) && tabSwitchCount >= 0 && tabSwitchCount <= 500
        ? Math.max(session.tabSwitchCount, tabSwitchCount)
        : session.tabSwitchCount;

      const finalReason: 'manual' | 'auto_timeout' | 'auto_finalized' = isPastDeadline
        ? 'auto_finalized'
        : reason === 'auto_timeout'
          ? 'auto_timeout'
          : 'manual';

      const submission = gradeSubmission(
        vault,
        session,
        effectiveAnswers,
        finalTabCount,
        finalReason,
        Math.min(now, session.deadlineAtMs + GRACE_BUFFER_MS),
      );

      session.answers = effectiveAnswers;
      session.tabSwitchCount = finalTabCount;
      session.status = isPastDeadline ? 'expired' : 'submitted';
      session.finalizedSubmission = submission;
      writeServerState(serverState);

      res.json({ submission });
    } catch (err) {
      console.error('Submit exam error:', err);
      res.status(500).json({ error: 'Failed to validate and grade examination submission.' });
    }
  });

  // Auto-finalize any expired in-progress sessions for the authenticated student
  app.post('/api/exams/finalize-expired', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const now = Date.now();
    const finalized: NonNullable<StoredSessionRecord['finalizedSubmission']>[] = [];
    let changed = false;

    for (const session of Object.values(serverState.sessions)) {
      if ((session.studentUid === user.uid || user.isAdmin) && session.status === 'in_progress' && now > session.deadlineAtMs + 5000) {
        const vault = serverState.examVault[session.examId];
        if (vault && Object.keys(vault.answerKey).length > 0) {
          const submission = gradeSubmission(
            vault,
            session,
            session.answers,
            session.tabSwitchCount,
            'auto_finalized',
            session.deadlineAtMs,
          );
          session.status = 'expired';
          session.finalizedSubmission = submission;
          finalized.push(submission);
          changed = true;
        }
      }
    }

    if (changed) {
      writeServerState(serverState);
    }

    res.json({ finalized });
  });

  // Serve Vite dev middleware or built production static assets
  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`EXAMSHIELD Secure Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
