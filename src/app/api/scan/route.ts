import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import { SAMPLE_FIXTURE_V1, SAMPLE_FIXTURE_V2 } from '@/lib/fixtures';
import { MAX_UPLOAD, scanVirtualFiles, scanZipBuffer } from '@/lib/scanner';
import { saveRun, upsertProjectForUser } from '@/lib/store';
import { ALL_AGENTS, type AgentName } from '@/lib/types';

function parseScope(raw: unknown): AgentName[] {
  if (!Array.isArray(raw)) return ALL_AGENTS;
  const valid = raw.filter(
    (item): item is AgentName =>
      typeof item === 'string' && (ALL_AGENTS as string[]).includes(item)
  );
  return valid.length > 0 ? valid : ALL_AGENTS;
}

export async function POST(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json(
      { error: 'Authentication required. Please sign in or pass an API key.' },
      { status: 401 }
    );
  }

  if (user.verificationsUsed >= user.monthlyLimit) {
    return NextResponse.json(
      {
        error: `Monthly verification quota reached (${user.verificationsUsed}/${user.monthlyLimit}). Upgrade your plan in Settings.`,
      },
      { status: 429 }
    );
  }

  const contentType = request.headers.get('content-type') || '';

  try {
    // 1. Direct binary application/zip (CLI / V0.1 contract compatible)
    if (contentType.includes('application/zip')) {
      const arrayBuf = await request.arrayBuffer();
      const buf = Buffer.from(arrayBuf);
      if (buf.length === 0 || buf.length > MAX_UPLOAD) {
        return NextResponse.json(
          { error: 'ZIP must be between 1 byte and 12 MiB.' },
          { status: 400 }
        );
      }
      const projectName =
        request.headers.get('x-veritask-project')?.trim() || 'CLI Uploaded Project';
      const projectType =
        request.headers.get('x-veritask-type')?.trim() || 'Web App';
      const projectVersion =
        request.headers.get('x-veritask-version')?.trim() || 'v1.0.0';

      const project = upsertProjectForUser(user.id, projectName, projectType);
      const run = await scanZipBuffer(buf, {
        userId: user.id,
        projectId: project.id,
        projectName: project.name,
        projectType: project.type,
        projectVersion,
        inputMethod: 'zip',
      });
      saveRun(run);
      return NextResponse.json({ run });
    }

    // 2. Multipart form upload (Browser ZIP upload)
    if (contentType.includes('multipart/form-data')) {
      const formData = await request.formData();
      const file = formData.get('archive');
      const projectName = String(formData.get('projectName') || '').trim();
      const projectType = String(formData.get('projectType') || 'Web App').trim();
      const projectVersion = String(formData.get('projectVersion') || 'v1.0.0').trim();
      const specText = String(formData.get('specText') || '');
      const scopeRaw = String(formData.get('scope') || '');

      if (!projectName) {
        return NextResponse.json(
          { error: 'Project name is required.' },
          { status: 400 }
        );
      }
      if (!(file instanceof File)) {
        return NextResponse.json(
          { error: 'Please select a ZIP archive to verify.' },
          { status: 400 }
        );
      }

      let selectedScope: AgentName[] = ALL_AGENTS;
      if (scopeRaw) {
        try {
          selectedScope = parseScope(JSON.parse(scopeRaw));
        } catch {
          selectedScope = ALL_AGENTS;
        }
      }

      const buf = Buffer.from(await file.arrayBuffer());
      const project = upsertProjectForUser(user.id, projectName, projectType);
      const run = await scanZipBuffer(buf, {
        userId: user.id,
        projectId: project.id,
        projectName: project.name,
        projectType: project.type,
        projectVersion,
        inputMethod: 'zip',
        selectedScope,
        specText,
      });
      saveRun(run);
      return NextResponse.json({ run });
    }

    // 3. JSON payload (Paste Code, Local Folder files, or Synthetic Sample Fixture)
    if (contentType.includes('application/json')) {
      const body = (await request.json()) as {
        mode?: 'paste' | 'folder' | 'fixture_v1' | 'fixture_v2';
        projectName?: string;
        projectType?: string;
        projectVersion?: string;
        specText?: string;
        scope?: AgentName[];
        files?: { path: string; content: string }[];
      };

      const selectedScope = parseScope(body.scope);

      if (body.mode === 'fixture_v1' || body.mode === 'fixture_v2') {
        const fixture =
          body.mode === 'fixture_v1' ? SAMPLE_FIXTURE_V1 : SAMPLE_FIXTURE_V2;
        const name = (body.projectName || fixture.projectName).trim();
        const project = upsertProjectForUser(
          user.id,
          name,
          fixture.projectType,
          'Synthetic test fixture for validating the VeriTask verification & re-verification loop.'
        );
        const run = await scanVirtualFiles(fixture.files, {
          userId: user.id,
          projectId: project.id,
          projectName: project.name,
          projectType: fixture.projectType,
          projectVersion: fixture.projectVersion,
          inputMethod: 'fixture',
          isSampleFixture: true,
          selectedScope,
          specText: body.specText || fixture.specText,
        });
        saveRun(run);
        return NextResponse.json({ run });
      }

      const projectName = (body.projectName || '').trim();
      if (!projectName) {
        return NextResponse.json(
          { error: 'Project name is required.' },
          { status: 400 }
        );
      }
      if (!Array.isArray(body.files) || body.files.length === 0) {
        return NextResponse.json(
          { error: 'Provide at least one source file to verify.' },
          { status: 400 }
        );
      }

      const project = upsertProjectForUser(
        user.id,
        projectName,
        body.projectType || 'Web App'
      );
      const run = await scanVirtualFiles(body.files, {
        userId: user.id,
        projectId: project.id,
        projectName: project.name,
        projectType: project.type,
        projectVersion: body.projectVersion || 'v1.0.0',
        inputMethod: body.mode === 'folder' ? 'folder' : 'paste',
        selectedScope,
        specText: body.specText,
      });
      saveRun(run);
      return NextResponse.json({ run });
    }

    return NextResponse.json(
      { error: 'Unsupported Content-Type. Use multipart/form-data, application/zip, or application/json.' },
      { status: 415 }
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Verification failed.';
    return NextResponse.json({ error: message }, { status: 400 });
  }
}

function methodNotAllowed() {
  return NextResponse.json(
    { error: 'Method not allowed. Use POST /api/scan.' },
    { status: 405, headers: { Allow: 'POST' } }
  );
}

export const GET = methodNotAllowed;
export const PUT = methodNotAllowed;
export const PATCH = methodNotAllowed;
export const DELETE = methodNotAllowed;
