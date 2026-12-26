# VeriTask AI — V1 Web Application

Independent AI work verification platform built with **Next.js (App Router) + TypeScript + Tailwind CSS**, following the canonical VeriTask emerald & deep navy design direction (`#0B111D`, `#131E2D`, `#2D3B4D`, `#25E3A2`, `#A2AFC0`) and security invariants from `PLAN.md`, `SPEC.md`, `DESIGN.md`, `ARCH.md`, and `BUILD.md`.

## Quick Start

```powershell
npm install
npm run dev
```

Open http://localhost:3000 in your browser.

## Verification Tests & Build

```powershell
npx tsx tests/scanner.test.ts
npm run build
```

## Key Capabilities Implemented in V1
- **Authentication & Tenant Isolation**: Salted `scrypt` password hashing, HMAC-SHA256 signed HTTP-only sessions, account recovery, onboarding, per-user tenant isolation, API keys, audit log, and explicit project/run/account deletion.
- **Safe Bounded Static Verification Engine**: In-memory ZIP archive reader (12 MiB upload limit, 1,500 entry cap, 32 MiB expanded cap, 256 KiB per file), path traversal / symlink / case-duplicate rejection, zero disk extraction, zero code execution, and strict secret redaction.
- **12-Module Agent Registry**: Active deterministic static checks across `VeriSecurity`, `VeriDatabase`, `VeriAPI`, `VeriCode`, `VeriDesign`, `VeriArchitecture`, `VeriDeploy`, `VeriSpec`, `VeriFix` (paste-ready AI correction prompts), and `VeriProof` (SHA-256 + HMAC-SHA256 signed scoped verification receipts). Dynamic-only modules (`VeriFunction`, `VeriPerformance`) are transparently reported as `not_run` (worker required).
- **Full 6-Step Loop**: Build → Verify (ZIP, local folder, paste code, or synthetic sample fixture) → Diagnose → Correct (Correction Workspace) → Re-verify (Before/After Diff Comparison) → Record (JSON Evidence, Markdown Report, and Signed Scoped Receipt).

## Security Audit Workspace (eight-stage review)

Open **Security Audits** in the authenticated sidebar. Begin with an actual ZIP,
folder or commit-pinned GitHub verification, then record written authority and
scope. Each accepted stage is append-only, bound to the baseline archive digest,
revision checked, and linked by SHA-256. The eight stages cover baseline/build,
inventory, threat model, scanner evidence, human triage, isolated lab validation,
peer reporting and remediation/retest. No phase is silently credited as executed.
A report is a scoped record of provided evidence, not a certification or a
guarantee. The native 15 scanner modules are preserved; their new review playbooks
and eight specialty roles describe guided work, not 23 autonomous model workers.

### Evidence preparation (local, no execution)
From an isolated authorized workstation with Python 3:

```sh
# The exact ZIP submitted to VeriTask must be used.
python scripts/audit-worker.py --zip authorized-source.zip > inventory.json
# After running an approved SAST tool offline/isolated and exporting SARIF 2.1.0:
python scripts/audit-worker.py --zip authorized-source.zip --sarif scan.sarif > evidence.json
# Hash inventory.json (or any build/test/report artifact):
python -c "import hashlib; print(hashlib.sha256(open('inventory.json','rb').read()).hexdigest())"
```

Record the inventory digest and baseline target SHA in stage 2, with kind
`sbom` only if it actually includes appropriate SBOM evidence. The worker
inventories archive entries and npm lockfile v2/v3 packages; it does not resolve
CVEs or build dependency graphs. For a wider SBOM use Syft or CycloneDX tooling.
Stage 4 accepts normalized SARIF candidates; the helper requires explicit
successful tool invocations, drops source snippets, and does not infer CVSS from
SARIF levels. Other external tool results may be referenced by digest with
manually normalized candidates; e.g. OpenGrep/Semgrep, CodeQL, OSV-Scanner,
Gitleaks, Trivy, language-specific tools. Their installation, licensing,
execution and coverage are not provided by the web app. Record evidence kind
(`build`, `tests`, `coverage`, `sbom`, `threat_model`, `sast`, `sca`,
`secrets`, `iac`, `review`, `lab`, `peer_review`, `retest`, or `other`).
Keep raw evidence in a private vault; don't submit credentials or client secrets.
External digests, results and reviewer names are operator assertions, not
independently authenticated tool or reviewer identities.

### Deployment and integrity
**Before a production or Vercel deployment**, configure distinct high-entropy
`VERITASK_SESSION_SECRET` and `VERITASK_RECEIPT_SECRET` (at least 32 characters;
generate independently with a secure random generator). The old public
hardcoded fallbacks are removed; deployed runtimes fail closed without secrets.
Changing session secrets invalidates existing sessions. Local development without
configured keys uses ephemeral random keys, so sessions may expire on restart.
Use private Vercel Blob with `BLOB_READ_WRITE_TOKEN` and conditional ETag writes.
Do not use ephemeral /tmp storage in production. This still is a small pilot
store, not an enterprise multi-tenant evidence vault. Production should migrate
to a transactional tenant-scoped database, immutable object storage, authenticated
reviewer roles/approvals, retention policy and independent key management.
Concurrent conditional-write conflicts must be reloaded and retried.

Optional `VERITASK_AUDIT_SIGNING_PRIVATE_KEY` is an Ed25519 PKCS#8 PEM managed
as a server secret. It signs the report SHA-256; the report includes its public
key but verification must use a separately trusted/publicly pinned key. Without
the key, the export is explicitly unsigned. Do not reuse signing or session
keys. Every final report contains the baseline, evidence ledger, finding reviews,
validation and remediation records, and limitations. No mandatory universal 90%
test threshold and no automatic "pass" from tool failures. Native live URL
verification no longer automatically probes sensitive files or follows redirects;
a separately authorized, network-isolated runner is required for active testing.
Legacy URL verification still requires a dedicated egress/DNS-rebinding review
before offering it to untrusted multi-tenant clients.

Run `node --import tsx tests/audit.test.ts` and `npx tsc --noEmit` before review.

## Phase 2: security tool worker, professional reports and scoped approval
See [Security audit operations](docs/SECURITY-AUDIT-OPERATIONS.md) for the five
opt-in isolated static tool adapters, external lab imports, optional local AI
advisory assistant, Markdown/PDF/DOCX and signed export package, and the separate
disabled-by-default, version-specific approval policy. No tool runs in the
Vercel request path. Production deployment, qualified policy review, real
isolated-worker compatibility testing and separate trust-key enrollment are
required before public issuance; this is not accreditation.
