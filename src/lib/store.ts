import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import type {
  ApiKeyRecord,
  AuditLogEntry,
  FindingConfidence,
  Project,
  PublicUser,
  User,
  VerificationRun,
} from './types';

interface DatabaseSchema {
  users: User[];
  projects: Project[];
  runs: VerificationRun[];
  apiKeys: ApiKeyRecord[];
  auditLogs: AuditLogEntry[];
  resetTokens: { token: string; userId: string; expiresAt: string }[];
}

const DATA_DIR = process.env.VERCEL
  ? path.join('/tmp', 'veritask-data')
  : path.join(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'veritask-db.json');

function ensureDb(): DatabaseSchema {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DB_PATH)) {
    const empty: DatabaseSchema = {
      users: [],
      projects: [],
      runs: [],
      apiKeys: [],
      auditLogs: [],
      resetTokens: [],
    };
    writeDb(empty);
    return empty;
  }
  try {
    const raw = fs.readFileSync(DB_PATH, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<DatabaseSchema>;
    return {
      users: parsed.users ?? [],
      projects: parsed.projects ?? [],
      runs: parsed.runs ?? [],
      apiKeys: parsed.apiKeys ?? [],
      auditLogs: parsed.auditLogs ?? [],
      resetTokens: parsed.resetTokens ?? [],
    };
  } catch {
    const empty: DatabaseSchema = {
      users: [],
      projects: [],
      runs: [],
      apiKeys: [],
      auditLogs: [],
      resetTokens: [],
    };
    writeDb(empty);
    return empty;
  }
}

function writeDb(db: DatabaseSchema): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const tmp = `${DB_PATH}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf-8');
  fs.renameSync(tmp, DB_PATH);
}

export function toPublicUser(user: User): PublicUser {
  return {
    id: user.id,
    fullName: user.fullName,
    email: user.email,
    role: user.role,
    plan: user.plan,
    monthlyLimit: user.monthlyLimit,
    verificationsUsed: user.verificationsUsed,
    onboardingComplete: user.onboardingComplete,
    verificationGoals: user.verificationGoals,
    consentAcceptedAt: user.consentAcceptedAt,
    createdAt: user.createdAt,
  };
}

export function appendAudit(
  userId: string,
  action: string,
  resourceType: string,
  resourceId: string,
  detail: string
): void {
  const db = ensureDb();
  db.auditLogs.unshift({
    id: crypto.randomUUID(),
    userId,
    action,
    resourceType,
    resourceId,
    detail,
    createdAt: new Date().toISOString(),
  });
  if (db.auditLogs.length > 500) {
    db.auditLogs = db.auditLogs.slice(0, 500);
  }
  writeDb(db);
}

export function getUserByEmail(email: string): User | null {
  const db = ensureDb();
  const normalized = email.trim().toLowerCase();
  return db.users.find((u) => u.email.toLowerCase() === normalized) ?? null;
}

export function getUserById(id: string): User | null {
  const db = ensureDb();
  return db.users.find((u) => u.id === id) ?? null;
}

export function createUser(input: {
  fullName: string;
  email: string;
  passwordHash: string;
}): User {
  const db = ensureDb();
  const normalized = input.email.trim().toLowerCase();
  if (db.users.some((u) => u.email.toLowerCase() === normalized)) {
    throw new Error('An account with this email already exists.');
  }
  const user: User = {
    id: crypto.randomUUID(),
    fullName: input.fullName.trim(),
    email: normalized,
    passwordHash: input.passwordHash,
    role: 'owner',
    plan: 'Pro',
    monthlyLimit: 500,
    verificationsUsed: 0,
    onboardingComplete: false,
    verificationGoals: ['Code', 'Security'],
    consentAcceptedAt: new Date().toISOString(),
    createdAt: new Date().toISOString(),
  };
  db.users.push(user);
  db.auditLogs.unshift({
    id: crypto.randomUUID(),
    userId: user.id,
    action: 'account.created',
    resourceType: 'user',
    resourceId: user.id,
    detail: `Account created for ${user.email}`,
    createdAt: new Date().toISOString(),
  });
  writeDb(db);
  return user;
}

export function updateUser(
  userId: string,
  patch: Partial<
    Pick<
      User,
      | 'fullName'
      | 'plan'
      | 'monthlyLimit'
      | 'onboardingComplete'
      | 'verificationGoals'
      | 'consentAcceptedAt'
      | 'passwordHash'
    >
  >
): User | null {
  const db = ensureDb();
  const idx = db.users.findIndex((u) => u.id === userId);
  if (idx === -1) return null;
  db.users[idx] = { ...db.users[idx], ...patch };
  writeDb(db);
  return db.users[idx];
}

export function deleteUserAndData(userId: string): boolean {
  const db = ensureDb();
  const existed = db.users.some((u) => u.id === userId);
  if (!existed) return false;
  db.users = db.users.filter((u) => u.id !== userId);
  db.projects = db.projects.filter((p) => p.userId !== userId);
  db.runs = db.runs.filter((r) => r.userId !== userId);
  db.apiKeys = db.apiKeys.filter((k) => k.userId !== userId);
  db.auditLogs = db.auditLogs.filter((l) => l.userId !== userId);
  db.resetTokens = db.resetTokens.filter((t) => t.userId !== userId);
  writeDb(db);
  return true;
}

export function createResetToken(email: string): string | null {
  const db = ensureDb();
  const user = db.users.find(
    (u) => u.email.toLowerCase() === email.trim().toLowerCase()
  );
  if (!user) return null;
  const token = `vt_rst_${crypto.randomBytes(16).toString('hex')}`;
  const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();
  db.resetTokens = db.resetTokens.filter((t) => t.userId !== user.id);
  db.resetTokens.push({ token, userId: user.id, expiresAt });
  writeDb(db);
  return token;
}

export function consumeResetToken(token: string, newPasswordHash: string): boolean {
  const db = ensureDb();
  const entry = db.resetTokens.find((t) => t.token === token);
  if (!entry || new Date(entry.expiresAt).getTime() < Date.now()) {
    return false;
  }
  const idx = db.users.findIndex((u) => u.id === entry.userId);
  if (idx === -1) return false;
  db.users[idx].passwordHash = newPasswordHash;
  db.resetTokens = db.resetTokens.filter((t) => t.token !== token);
  writeDb(db);
  return true;
}

// Projects (strictly tenant-isolated by userId)
export function listProjectsForUser(userId: string): Project[] {
  const db = ensureDb();
  return db.projects
    .filter((p) => p.userId === userId)
    .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export function getProjectForUser(userId: string, projectId: string): Project | null {
  const db = ensureDb();
  return db.projects.find((p) => p.userId === userId && p.id === projectId) ?? null;
}

export function upsertProjectForUser(
  userId: string,
  name: string,
  type: string,
  description?: string
): Project {
  const db = ensureDb();
  const trimmed = name.trim();
  const existing = db.projects.find(
    (p) => p.userId === userId && p.name.toLowerCase() === trimmed.toLowerCase()
  );
  const now = new Date().toISOString();
  if (existing) {
    existing.type = type || existing.type;
    if (description) existing.description = description;
    existing.updatedAt = now;
    writeDb(db);
    return existing;
  }
  const project: Project = {
    id: crypto.randomUUID(),
    userId,
    name: trimmed,
    type: type || 'Web App',
    description: description || `${type || 'Web App'} verified with VeriTask AI`,
    createdAt: now,
    updatedAt: now,
    latestRunId: null,
    runCount: 0,
  };
  db.projects.push(project);
  writeDb(db);
  return project;
}

export function deleteProjectForUser(userId: string, projectId: string): boolean {
  const db = ensureDb();
  const target = db.projects.find((p) => p.userId === userId && p.id === projectId);
  if (!target) return false;
  db.projects = db.projects.filter((p) => !(p.userId === userId && p.id === projectId));
  db.runs = db.runs.filter((r) => !(r.userId === userId && r.projectId === projectId));
  db.auditLogs.unshift({
    id: crypto.randomUUID(),
    userId,
    action: 'project.deleted',
    resourceType: 'project',
    resourceId: projectId,
    detail: `Deleted project "${target.name}" and all associated runs`,
    createdAt: new Date().toISOString(),
  });
  writeDb(db);
  return true;
}

// Verification Runs (strictly tenant-isolated by userId)
export function saveRun(run: VerificationRun): VerificationRun {
  const db = ensureDb();
  db.runs.unshift(run);
  const proj = db.projects.find(
    (p) => p.userId === run.userId && p.id === run.projectId
  );
  if (proj) {
    proj.latestRunId = run.id;
    proj.runCount = db.runs.filter(
      (r) => r.userId === run.userId && r.projectId === proj.id
    ).length;
    proj.updatedAt = run.createdAt;
  }
  const user = db.users.find((u) => u.id === run.userId);
  if (user) {
    user.verificationsUsed += 1;
  }
  db.auditLogs.unshift({
    id: crypto.randomUUID(),
    userId: run.userId,
    action: 'verification.completed',
    resourceType: 'run',
    resourceId: run.id,
    detail: `Scanned "${run.projectName}" (${run.filesScanned} files, ${run.findings.length} findings, score ${run.readinessScore})`,
    createdAt: run.createdAt,
  });
  writeDb(db);
  return run;
}

export function listRunsForUser(userId: string, projectId?: string): VerificationRun[] {
  const db = ensureDb();
  return db.runs
    .filter((r) => r.userId === userId && (!projectId || r.projectId === projectId))
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function getRunForUser(userId: string, runId: string): VerificationRun | null {
  const db = ensureDb();
  return db.runs.find((r) => r.userId === userId && r.id === runId) ?? null;
}

export function updateFindingState(
  userId: string,
  runId: string,
  findingId: string,
  patch: { confidence?: FindingConfidence; sentToAgent?: boolean }
): VerificationRun | null {
  const db = ensureDb();
  const run = db.runs.find((r) => r.userId === userId && r.id === runId);
  if (!run) return null;
  const finding = run.findings.find((f) => f.id === findingId);
  if (!finding) return null;
  if (patch.confidence) finding.confidence = patch.confidence;
  if (patch.sentToAgent !== undefined) finding.sentToAgent = patch.sentToAgent;
  writeDb(db);
  return run;
}

export function deleteRunForUser(userId: string, runId: string): boolean {
  const db = ensureDb();
  const run = db.runs.find((r) => r.userId === userId && r.id === runId);
  if (!run) return false;
  db.runs = db.runs.filter((r) => !(r.userId === userId && r.id === runId));
  const proj = db.projects.find((p) => p.userId === userId && p.id === run.projectId);
  if (proj) {
    const remaining = db.runs
      .filter((r) => r.userId === userId && r.projectId === proj.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    proj.runCount = remaining.length;
    proj.latestRunId = remaining[0]?.id ?? null;
  }
  db.auditLogs.unshift({
    id: crypto.randomUUID(),
    userId,
    action: 'run.deleted',
    resourceType: 'run',
    resourceId: runId,
    detail: `Deleted verification run for "${run.projectName}"`,
    createdAt: new Date().toISOString(),
  });
  writeDb(db);
  return true;
}

// API Keys
export function listApiKeysForUser(userId: string): ApiKeyRecord[] {
  const db = ensureDb();
  return db.apiKeys
    .filter((k) => k.userId === userId)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function createApiKeyForUser(
  userId: string,
  name: string
): { record: ApiKeyRecord; plaintextKey: string } {
  const db = ensureDb();
  const rawSecret = crypto.randomBytes(24).toString('hex');
  const plaintextKey = `vt_local_${rawSecret}`;
  const keyHash = crypto.createHash('sha256').update(plaintextKey).digest('hex');
  const record: ApiKeyRecord = {
    id: crypto.randomUUID(),
    userId,
    name: name.trim() || 'CLI / MCP Token',
    prefix: plaintextKey.slice(0, 15) + '…',
    keyHash,
    createdAt: new Date().toISOString(),
    lastUsedAt: null,
  };
  db.apiKeys.unshift(record);
  db.auditLogs.unshift({
    id: crypto.randomUUID(),
    userId,
    action: 'apikey.created',
    resourceType: 'api_key',
    resourceId: record.id,
    detail: `Created API key "${record.name}" (${record.prefix})`,
    createdAt: record.createdAt,
  });
  writeDb(db);
  return { record, plaintextKey };
}

export function revokeApiKeyForUser(userId: string, keyId: string): boolean {
  const db = ensureDb();
  const existed = db.apiKeys.some((k) => k.userId === userId && k.id === keyId);
  if (!existed) return false;
  db.apiKeys = db.apiKeys.filter((k) => !(k.userId === userId && k.id === keyId));
  db.auditLogs.unshift({
    id: crypto.randomUUID(),
    userId,
    action: 'apikey.revoked',
    resourceType: 'api_key',
    resourceId: keyId,
    detail: 'Revoked API key',
    createdAt: new Date().toISOString(),
  });
  writeDb(db);
  return true;
}

export function findUserByApiKey(plaintextKey: string): User | null {
  const db = ensureDb();
  const hash = crypto.createHash('sha256').update(plaintextKey).digest('hex');
  const key = db.apiKeys.find((k) => k.keyHash === hash);
  if (!key) return null;
  key.lastUsedAt = new Date().toISOString();
  writeDb(db);
  return db.users.find((u) => u.id === key.userId) ?? null;
}

export function listAuditLogsForUser(userId: string): AuditLogEntry[] {
  const db = ensureDb();
  return db.auditLogs.filter((l) => l.userId === userId).slice(0, 100);
}
