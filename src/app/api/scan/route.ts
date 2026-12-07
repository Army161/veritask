import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import { SAMPLE_FIXTURE_V1, SAMPLE_FIXTURE_V2 } from '@/lib/fixtures';
import {
  MAX_UPLOAD,
  scanGitHubRepo,
  scanLiveUrl,
  scanScreenshots,
  scanStandaloneSpec,
  scanVirtualFiles,
  scanZipBuffer,
} from '@/lib/scanner';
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
      { error: 'Authentication required. Please sign in or pass a valid Bearer API key.' },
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
    // 1. Direct binary application/zip (CLI / API upload)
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

      const project = await upsertProjectForUser(user.id, projectName, projectType);
      const run = await scanZipBuffer(buf, {
        userId: user.id,
        projectId: project.id,
        projectName: project.name,
        projectType: project.type,
        projectVersion,
        inputMethod: 'zip',
      });
      await saveRun(run);
      return NextResponse.json({ run });
    }

    // 2. Multipart form upload (Browser ZIP upload)
    if (contentType.includes('multipart/form-data')) {
      const formData = await request.formData();
      const file = formData.get('archive');
      const projectName = String(formData.get('projectName') || '').trim();
      const projectType = String(
        formData.get('projectType') || 'Auto-detect (Recommended)'
      ).trim();
      const projectVersion = String(formData.get('projectVersion') || 'v1.0.0').trim();
      const specText = String(formData.get('specText') || '');
      const scopeRaw = String(formData.get('scope') || '');

      if (!projectName) {
        return NextResponse.json({ error: 'Project name is required.' }, { status: 400 });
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
      const project = await upsertProjectForUser(user.id, projectName, projectType);
      const run = await scanZipBuffer(buf, {
        userId: user.id,
        projectId: project.id,
        projectName: project.name,
        projectType,
        projectVersion,
        inputMethod: 'zip',
        selectedScope,
        specText,
      });
      await upsertProjectForUser(user.id, project.name, run.projectType);
      await saveRun(run);
      return NextResponse.json({ run });
    }

    // 3. JSON payload supporting ALL intake modes:
    //    paste | folder | url | preview | github | screenshots | spec | fixture_v1 | fixture_v2
    if (contentType.includes('application/json')) {
      const body = (await request.json()) as {
        mode?:
          | 'paste'
          | 'folder'
          | 'url'
          | 'preview'
          | 'github'
          | 'screenshots'
          | 'spec'
          | 'fixture_v1'
          | 'fixture_v2';
        projectName?: string;
        projectType?: string;
        projectVersion?: string;
        specText?: string;
        scope?: AgentName[];
        files?: { path: string; content: string }[];
        url?: string;
        crawlLinks?: boolean;
        probeSensitive?: boolean;
        previewUrl?: string;
        productionUrl?: string;
        expectedRoutes?: string[];
        authHeaderName?: string;
        authHeaderValue?: string;
        githubRepo?: string;
        githubBranch?: string;
        githubToken?: string;
        screenshots?: { name: string; base64: string; viewportLabel?: string }[];
      };

      const selectedScope = parseScope(body.scope);

      // Synthetic Sample Fixtures
      if (body.mode === 'fixture_v1' || body.mode === 'fixture_v2') {
        const fixture =
          body.mode === 'fixture_v1' ? SAMPLE_FIXTURE_V1 : SAMPLE_FIXTURE_V2;
        const name = (body.projectName || fixture.projectName).trim();
        const project = await upsertProjectForUser(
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
        await saveRun(run);
        return NextResponse.json({ run });
      }

      // Live Website URL
      if (body.mode === 'url') {
        const targetUrl = (body.url || '').trim();
        if (!targetUrl) {
          return NextResponse.json(
            { error: 'Please enter a website URL to verify (e.g. https://example.com).' },
            { status: 400 }
          );
        }
        const name =
          (body.projectName || '').trim() ||
          targetUrl.replace(/^https?:\/\//i, '').split('/')[0];
        const project = await upsertProjectForUser(
          user.id,
          name,
          body.projectType || 'Live Website'
        );
        const run = await scanLiveUrl(
          {
            url: targetUrl,
            crawlLinks: body.crawlLinks !== false,
            probeSensitive: body.probeSensitive !== false,
            isPreview: false,
          },
          {
            userId: user.id,
            projectId: project.id,
            projectName: project.name,
            projectType: project.type,
            projectVersion: body.projectVersion || 'live',
            selectedScope,
            specText: body.specText,
          }
        );
        await saveRun(run);
        return NextResponse.json({ run });
      }

      // Preview / Staging Environment
      if (body.mode === 'preview') {
        const previewUrl = (body.previewUrl || body.url || '').trim();
        if (!previewUrl) {
          return NextResponse.json(
            { error: 'Please enter your staging or preview environment URL.' },
            { status: 400 }
          );
        }
        const customHeaders: Record<string, string> = {};
        if (body.authHeaderName?.trim() && body.authHeaderValue?.trim()) {
          customHeaders[body.authHeaderName.trim()] = body.authHeaderValue.trim();
        }
        const name =
          (body.projectName || '').trim() ||
          previewUrl.replace(/^https?:\/\//i, '').split('/')[0];
        const project = await upsertProjectForUser(
          user.id,
          name,
          body.projectType || 'Preview Environment'
        );
        const run = await scanLiveUrl(
          {
            url: previewUrl,
            crawlLinks: true,
            probeSensitive: true,
            customHeaders,
            expectedRoutes: body.expectedRoutes,
            productionUrl: body.productionUrl,
            isPreview: true,
          },
          {
            userId: user.id,
            projectId: project.id,
            projectName: project.name,
            projectType: project.type,
            projectVersion: body.projectVersion || 'preview',
            selectedScope,
            specText: body.specText,
          }
        );
        await saveRun(run);
        return NextResponse.json({ run });
      }

      // GitHub Repository
      if (body.mode === 'github') {
        const repoInput = (body.githubRepo || '').trim();
        if (!repoInput) {
          return NextResponse.json(
            { error: 'Enter a GitHub repository (e.g. Army161/veritask).' },
            { status: 400 }
          );
        }
        const name = (body.projectName || '').trim() || repoInput;
        const project = await upsertProjectForUser(
          user.id,
          name,
          body.projectType || 'GitHub Repository'
        );
        const run = await scanGitHubRepo(
          {
            repoInput,
            branch: body.githubBranch,
            token: body.githubToken,
          },
          {
            userId: user.id,
            projectId: project.id,
            projectName: project.name,
            projectType: project.type,
            projectVersion: body.projectVersion,
            selectedScope,
            specText: body.specText,
          }
        );
        await saveRun(run);
        return NextResponse.json({ run });
      }

      // Screenshots Upload
      if (body.mode === 'screenshots') {
        const shots = body.screenshots || [];
        if (shots.length === 0) {
          return NextResponse.json(
            { error: 'Upload at least one PNG, JPEG, or WebP screenshot.' },
            { status: 400 }
          );
        }
        const name = (body.projectName || '').trim() || 'UI Design Screenshots';
        const project = await upsertProjectForUser(
          user.id,
          name,
          body.projectType || 'UI / Design Review'
        );
        const run = await scanScreenshots(shots, {
          userId: user.id,
          projectId: project.id,
          projectName: project.name,
          projectType: project.type,
          projectVersion: body.projectVersion || 'design-v1',
          selectedScope,
          specText: body.specText,
        });
        await saveRun(run);
        return NextResponse.json({ run });
      }

      // Standalone Project Specification / PRD Audit
      if (body.mode === 'spec') {
        const spec = (body.specText || '').trim();
        if (spec.length < 20) {
          return NextResponse.json(
            { error: 'Enter a project specification or PRD (at least 20 characters).' },
            { status: 400 }
          );
        }
        const name = (body.projectName || '').trim() || 'Project Specification Audit';
        const project = await upsertProjectForUser(
          user.id,
          name,
          body.projectType || 'Specification / PRD'
        );
        const run = await scanStandaloneSpec(spec, {
          userId: user.id,
          projectId: project.id,
          projectName: project.name,
          projectType: project.type,
          projectVersion: body.projectVersion || 'spec-v1',
          selectedScope,
        });
        await saveRun(run);
        return NextResponse.json({ run });
      }

      // Paste Code / Local Folder
      const projectName = (body.projectName || '').trim();
      if (!projectName) {
        return NextResponse.json({ error: 'Project name is required.' }, { status: 400 });
      }
      if (!Array.isArray(body.files) || body.files.length === 0) {
        return NextResponse.json(
          { error: 'Provide at least one source file to verify.' },
          { status: 400 }
        );
      }

      const requestedType = body.projectType || 'Auto-detect (Recommended)';
      const project = await upsertProjectForUser(
        user.id,
        projectName,
        requestedType
      );
      const run = await scanVirtualFiles(body.files, {
        userId: user.id,
        projectId: project.id,
        projectName: project.name,
        projectType: requestedType,
        projectVersion: body.projectVersion || 'v1.0.0',
        inputMethod: body.mode === 'folder' ? 'folder' : 'paste',
        selectedScope,
        specText: body.specText,
      });
      await upsertProjectForUser(user.id, project.name, run.projectType);
      await saveRun(run);
      return NextResponse.json({ run });
    }

    return NextResponse.json(
      {
        error:
          'Unsupported Content-Type. Use multipart/form-data, application/zip, or application/json.',
      },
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
