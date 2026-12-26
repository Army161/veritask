import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { get as blobGet, put as blobPut } from '@vercel/blob';
import type { Engagement } from './audits/model';
import { approvalConfig, issueApproval, verifyApproval, type ReviewerProof } from './audits/approval';
import { publishApprovalIndex, revokeApprovalIndex, readApprovalIndex } from './audits/approval-index';
import { AuditError, createEngagement, advanceEngagement, type CreateInput, type AdvanceInput } from './audits/workflow';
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
  auditEngagements: Engagement[];
  users: User[];
  projects: Project[];
  runs: VerificationRun[];
  apiKeys: ApiKeyRecord[];
  auditLogs: AuditLogEntry[];
  resetTokens: { token: string; userId: string; expiresAt: string }[];
}

const BLOB_PATH = 'veritask-state/veritask-db.json';
const LOCAL_DATA_DIR = process.env.VERCEL
  ? path.join('/tmp', 'veritask-data')
  : path.join(process.cwd(), 'data');
const LOCAL_DB_PATH = path.join(LOCAL_DATA_DIR, 'veritask-db.json');

function useVercelBlob(): boolean {
  return Boolean(process.env.BLOB_READ_WRITE_TOKEN && process.env.VERITASK_FORCE_LOCAL_DB !== '1');
}

function emptyDb(): DatabaseSchema {
  return {
    auditEngagements: [],
    users: [],
    projects: [],
    runs: [],
    apiKeys: [],
    auditLogs: [],
    resetTokens: [],
  };
}

function normalizeDb(parsed: Partial<DatabaseSchema>): DatabaseSchema {
  return {
    auditEngagements: parsed.auditEngagements ?? [],
    users: parsed.users ?? [],
    projects: parsed.projects ?? [],
    runs: parsed.runs ?? [],
    apiKeys: parsed.apiKeys ?? [],
    auditLogs: parsed.auditLogs ?? [],
    resetTokens: parsed.resetTokens ?? [],
  };
}

function readLocalDb(): DatabaseSchema {
  if (!fs.existsSync(LOCAL_DATA_DIR)) {
    fs.mkdirSync(LOCAL_DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(LOCAL_DB_PATH)) {
    const empty = emptyDb();
    writeLocalDb(empty);
    return empty;
  }
  const raw = fs.readFileSync(LOCAL_DB_PATH, 'utf-8');
  return normalizeDb(JSON.parse(raw) as Partial<DatabaseSchema>);
}

function writeLocalDb(db: DatabaseSchema): void {
  if (!fs.existsSync(LOCAL_DATA_DIR)) {
    fs.mkdirSync(LOCAL_DATA_DIR, { recursive: true });
  }
  const tmp = `${LOCAL_DB_PATH}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf-8');
  fs.renameSync(tmp, LOCAL_DB_PATH);
}

// Conditional Blob writes prevent a stale serverless instance overwriting another tenant's state.
// Corrupt or unavailable storage fails closed, never silently falling back to /tmp.
async function readSnapshot(): Promise<{ db: DatabaseSchema; etag?: string }> {
  if (useVercelBlob()) {
    const result = await blobGet(BLOB_PATH, { access: 'private', useCache: false });
    if (!result) return { db: emptyDb() };
    if (result.statusCode !== 200 || !result.stream) throw new Error('Database unavailable.');
    const raw = await new Response(result.stream).text();
    return { db: normalizeDb(JSON.parse(raw) as Partial<DatabaseSchema>), etag: result.blob.etag };
  }
  if (process.env.VERCEL) throw new Error('Private persistent database storage is required on Vercel.');
  return { db: readLocalDb() };
}
async function readDb(): Promise<DatabaseSchema> {
  return (await readSnapshot()).db;
}

async function writeDb(db: DatabaseSchema, etag?: string): Promise<void> {
  if (useVercelBlob()) {
    await blobPut(BLOB_PATH, JSON.stringify(db, null, 2), {
      access: 'private', contentType: 'application/json', addRandomSuffix: false,
      ...(etag ? { ifMatch: etag } : { allowOverwrite: false }),
    });
    return;
  }
  writeLocalDb(db);
}

// Serialize writes within a single Node runtime process to prevent lost updates
let writeChain: Promise<unknown> = Promise.resolve();
function withWriteLock<T>(fn: (db: DatabaseSchema) => Promise<T> | T): Promise<T> {
  const next = writeChain.then(async () => {
    const { db, etag } = await readSnapshot();
    const result = await fn(db);
    await writeDb(db, etag);
    return result;
  });
  writeChain = next.catch(() => {});
  return next;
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

export async function appendAudit(
  userId: string,
  action: string,
  resourceType: string,
  resourceId: string,
  detail: string
): Promise<void> {
  await withWriteLock((db) => {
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
  });
}

export async function getUserByEmail(email: string): Promise<User | null> {
  const db = await readDb();
  const normalized = email.trim().toLowerCase();
  return db.users.find((u) => u.email.toLowerCase() === normalized) ?? null;
}

export async function getUserById(id: string): Promise<User | null> {
  const db = await readDb();
  return db.users.find((u) => u.id === id) ?? null;
}

export async function createUser(input: {
  fullName: string;
  email: string;
  passwordHash: string;
}): Promise<User> {
  return withWriteLock((db) => {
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
    return user;
  });
}

export async function updateUser(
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
): Promise<User | null> {
  return withWriteLock((db) => {
    const idx = db.users.findIndex((u) => u.id === userId);
    if (idx === -1) return null;
    db.users[idx] = { ...db.users[idx], ...patch };
    return db.users[idx];
  });
}

export async function deleteUserAndData(userId: string): Promise<boolean> {
  return withWriteLock(async (db) => {
    const existed = db.users.some((u) => u.id === userId);
    if (!existed) return false;
    for(const a of db.auditEngagements.filter(a=>a.userId===userId&&a.approval))await revokeApprovalIndex(a.approval!,true);
    db.users = db.users.filter((u) => u.id !== userId);
    db.auditEngagements = db.auditEngagements.filter(a => a.userId !== userId);
    db.projects = db.projects.filter((p) => p.userId !== userId);
    db.runs = db.runs.filter((r) => r.userId !== userId);
    db.apiKeys = db.apiKeys.filter((k) => k.userId !== userId);
    db.auditLogs = db.auditLogs.filter((l) => l.userId !== userId);
    db.resetTokens = db.resetTokens.filter((t) => t.userId !== userId);
    return true;
  });
}

export async function createResetToken(email: string): Promise<string | null> {
  return withWriteLock((db) => {
    const user = db.users.find(
      (u) => u.email.toLowerCase() === email.trim().toLowerCase()
    );
    if (!user) return null;
    const token = `vt_rst_${crypto.randomBytes(16).toString('hex')}`;
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();
    db.resetTokens = db.resetTokens.filter((t) => t.userId !== user.id);
    db.resetTokens.push({ token, userId: user.id, expiresAt });
    return token;
  });
}

export async function consumeResetToken(
  token: string,
  newPasswordHash: string
): Promise<boolean> {
  return withWriteLock((db) => {
    const entry = db.resetTokens.find((t) => t.token === token);
    if (!entry || new Date(entry.expiresAt).getTime() < Date.now()) {
      return false;
    }
    const idx = db.users.findIndex((u) => u.id === entry.userId);
    if (idx === -1) return false;
    db.users[idx].passwordHash = newPasswordHash;
    db.resetTokens = db.resetTokens.filter((t) => t.token !== token);
    return true;
  });
}

// Projects (strictly tenant-isolated by userId)
export async function listProjectsForUser(userId: string): Promise<Project[]> {
  const db = await readDb();
  return db.projects
    .filter((p) => p.userId === userId)
    .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export async function getProjectForUser(
  userId: string,
  projectId: string
): Promise<Project | null> {
  const db = await readDb();
  return db.projects.find((p) => p.userId === userId && p.id === projectId) ?? null;
}

export async function upsertProjectForUser(
  userId: string,
  name: string,
  type: string,
  description?: string
): Promise<Project> {
  return withWriteLock((db) => {
    const trimmed = name.trim();
    const existing = db.projects.find(
      (p) => p.userId === userId && p.name.toLowerCase() === trimmed.toLowerCase()
    );
    const now = new Date().toISOString();
    if (existing) {
      existing.type = type || existing.type;
      if (description) existing.description = description;
      existing.updatedAt = now;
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
    return project;
  });
}

export async function deleteProjectForUser(
  userId: string,
  projectId: string
): Promise<boolean> {
  return withWriteLock(async (db) => {
    const target = db.projects.find((p) => p.userId === userId && p.id === projectId);
    if (!target) return false;
    for(const a of db.auditEngagements.filter(a=>a.userId===userId&&a.projectId===projectId&&a.approval))await revokeApprovalIndex(a.approval!,true);
    db.projects = db.projects.filter((p) => !(p.userId === userId && p.id === projectId));
    db.auditEngagements = db.auditEngagements.filter(a => !(a.userId === userId && a.projectId === projectId));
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
    return true;
  });
}

// Verification Runs (strictly tenant-isolated by userId)
export async function saveRun(run: VerificationRun): Promise<VerificationRun> {
  return withWriteLock((db) => {
    db.runs.unshift(run);
    // Keep storage compact across large workspaces (up to 250 runs)
    if (db.runs.length > 250) {
      db.runs = db.runs.slice(0, 250);
    }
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
      detail: `Verified "${run.projectName}" via ${run.inputMethod} (${run.checksTotal} checks, ${run.findings.length} findings, score ${run.readinessScore}%)`,
      createdAt: run.createdAt,
    });
    return run;
  });
}

export async function listRunsForUser(
  userId: string,
  projectId?: string
): Promise<VerificationRun[]> {
  const db = await readDb();
  return db.runs
    .filter((r) => r.userId === userId && (!projectId || r.projectId === projectId))
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function getRunForUser(
  userId: string,
  runId: string
): Promise<VerificationRun | null> {
  const db = await readDb();
  return db.runs.find((r) => r.userId === userId && r.id === runId) ?? null;
}

export async function updateFindingState(
  userId: string,
  runId: string,
  findingId: string,
  patch: { confidence?: FindingConfidence; sentToAgent?: boolean }
): Promise<VerificationRun | null> {
  return withWriteLock((db) => {
    const run = db.runs.find((r) => r.userId === userId && r.id === runId);
    if (!run) return null;
    const finding = run.findings.find((f) => f.id === findingId);
    if (!finding) return null;
    if (patch.confidence) finding.confidence = patch.confidence;
    if (patch.sentToAgent !== undefined) finding.sentToAgent = patch.sentToAgent;
    return run;
  });
}

export async function deleteRunForUser(
  userId: string,
  runId: string
): Promise<boolean> {
  return withWriteLock((db) => {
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
    return true;
  });
}

// API Keys (stored strictly as SHA-256 hash; never stored in plaintext)
export async function listApiKeysForUser(userId: string): Promise<ApiKeyRecord[]> {
  const db = await readDb();
  return db.apiKeys
    .filter((k) => k.userId === userId)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function createApiKeyForUser(
  userId: string,
  name: string
): Promise<{ record: ApiKeyRecord; plaintextKey: string }> {
  const rawSecret = crypto.randomBytes(24).toString('hex');
  const plaintextKey = `vt_live_${rawSecret}`;
  const keyHash = crypto.createHash('sha256').update(plaintextKey).digest('hex');

  const record = await withWriteLock((db) => {
    const created: ApiKeyRecord = {
      id: crypto.randomUUID(),
      userId,
      name: name.trim() || 'CLI / MCP Token',
      prefix: plaintextKey.slice(0, 14) + '…',
      keyHash,
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
    };
    db.apiKeys.unshift(created);
    db.auditLogs.unshift({
      id: crypto.randomUUID(),
      userId,
      action: 'apikey.created',
      resourceType: 'api_key',
      resourceId: created.id,
      detail: `Created API key "${created.name}" (${created.prefix})`,
      createdAt: created.createdAt,
    });
    return created;
  });

  return { record, plaintextKey };
}

export async function revokeApiKeyForUser(
  userId: string,
  keyId: string
): Promise<boolean> {
  return withWriteLock((db) => {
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
    return true;
  });
}

export async function findUserByApiKey(plaintextKey: string): Promise<User | null> {
  const hash = crypto.createHash('sha256').update(plaintextKey).digest('hex');
  const db = await readDb();
  const key = db.apiKeys.find((k) => k.keyHash === hash);
  if (!key) return null;
  const user = db.users.find((u) => u.id === key.userId) ?? null;
  if (!user) return null;
  // Best-effort lastUsedAt update without blocking fast API checks if concurrent
  void withWriteLock((latestDb) => {
    const target = latestDb.apiKeys.find((k) => k.keyHash === hash);
    if (target) target.lastUsedAt = new Date().toISOString();
  }).catch(() => {});
  return user;
}

export async function listAuditLogsForUser(userId: string): Promise<AuditLogEntry[]> {
  const db = await readDb();
  return db.auditLogs.filter((l) => l.userId === userId).slice(0, 100);
}

export async function listSecurityAudits(userId: string) {
  const db = await readDb();
  return db.auditEngagements.filter(a => a.userId === userId).sort((a,b) => b.createdAt.localeCompare(a.createdAt));
}
export async function getSecurityAudit(userId: string, id: string) {
  const db = await readDb();
  return db.auditEngagements.find(a => a.userId === userId && a.id === id) ?? null;
}
export async function startSecurityAudit(userId: string, input: CreateInput) {
  return withWriteLock(db => {
    const run = db.runs.find(r => r.userId === userId && r.id === input.runId);
    if (!run || !db.projects.some(p => p.userId === userId && p.id === run.projectId)) throw new AuditError('Source scan not found.');
    if (db.auditEngagements.filter(a => a.userId === userId).length >= 20) throw new AuditError('Engagement limit reached. Export and delete an existing engagement first.');
    const result = createEngagement(userId, run, input);
    db.auditEngagements.push(result);
    return result;
  });
}
export async function progressSecurityAudit(userId: string, id: string, input: AdvanceInput) {
  return withWriteLock(db => {
    const index = db.auditEngagements.findIndex(a => a.userId === userId && a.id === id);
    if (index === -1) return null;
    const retestId = input.stage.step === 8 ? input.stage.retestRunId : null;
    const retest = retestId ? db.runs.find(r => r.userId === userId && r.id === retestId) : undefined;
    const result = advanceEngagement(db.auditEngagements[index], userId, input, retest);
    db.auditEngagements[index] = result;
    return result;
  });
}
export async function deleteSecurityAudit(userId: string, id: string) {
  return withWriteLock(async db => {
    const index = db.auditEngagements.findIndex(a => a.userId === userId && a.id === id);
    if (index === -1) return false;
    if(db.auditEngagements[index].approval)await revokeApprovalIndex(db.auditEngagements[index].approval!,true);
    db.auditEngagements.splice(index, 1);
    return true;
  });
}

export async function issueSecurityApproval(userId:string,id:string,input:{reviewerProof:ReviewerProof;publicConsent:true}){
  const a=await withWriteLock(db=>{
    const a=db.auditEngagements.find(x=>x.id===id&&x.userId===userId);
    if(!a)return null;
    a.approval=issueApproval(a,input,approvalConfig());
    return a;
  });
  // Persist private approval first; publication failures leave no public seal.
  if(a?.approval)await publishApprovalIndex(a.approval);
  return a;
}
export async function publishSecurityApproval(userId:string,id:string){
  const a=await getSecurityAudit(userId,id);
  if(!a?.approval)return null;
  const config=approvalConfig();
  if(!config.enabled||verifyApproval(a.approval,config.issuerPublicKey)!=='active')throw new AuditError('Approval is not eligible for publication.');
  await publishApprovalIndex(a.approval);
  return a;
}
export async function revokeSecurityApproval(userId:string,id:string){
  return withWriteLock(async db=>{
    const a=db.auditEngagements.find(x=>x.id===id&&x.userId===userId);
    if(!a?.approval)return null;
    a.approval.revokedAt??=new Date().toISOString();
    await revokeApprovalIndex(a.approval);
    return a;
  });
}
export async function getPublicSecurityApproval(id:string){
  return readApprovalIndex(id);
}
