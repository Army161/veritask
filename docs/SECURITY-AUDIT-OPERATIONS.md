# VeriTask Security — Audit worker, reports and approval pilot

This is an additive upgrade to the eight-stage workspace. The existing 15 native
verification modules, normal verification routes, HMAC receipts, MCP, projects,
and JSON exports remain. Genesis Architect Protocol is not integrated. This is a
pilot, not an accredited certification scheme or an independent audit firm.

## 1. Toolchain and isolation

| Tool | Stage | Integration | Upstream |
| --- | --- | --- | --- |
| OpenGrep | 4 | fixed-command SAST / SARIF | https://github.com/opengrep/opengrep |
| OSV-Scanner v2 | 4 | offline SCA / SARIF | https://github.com/google/osv-scanner |
| Gitleaks v8 (`dir` command) | 4 | redacted secret scan / SARIF | https://github.com/gitleaks/gitleaks |
| Trivy | 4 | offline IaC misconfiguration / SARIF | https://github.com/aquasecurity/trivy |
| Syft | 2 + 4 | CycloneDX SBOM | https://github.com/anchore/syft |
| Slither | 4 | external SARIF → candidate + evidence intake | https://github.com/crytic/slither |
| Echidna | 6 (or candidate intake before 5) | external JSON campaign evidence | https://github.com/crytic/echidna |
| OWASP ZAP | 6 (or candidate intake before 5) | external JSON alert evidence | https://github.com/zaproxy/zaproxy |
| OWASP Threat Dragon | 3 | external JSON model evidence | https://github.com/OWASP/threat-dragon |

For the five static adapters, use a **disposable, resource-limited Linux VM**,
unprivileged account (Python 3.11+, bubblewrap, user/network namespaces) and a
dedicated job directory. No Docker dependency. For Windows use a separate Linux
VM, or WSL only if the required isolation is verified; don't run on your
credential-bearing trading or development host. The worker refuses to run as
root and has no unsandboxed fallback. It cannot ensure a VM is actually
disposable merely from a command-line acknowledgement. Operators remain
responsible for host/VM hardening, egress denial, capacity, license obligations,
tool binary/rule verification, local DB freshness, and raw evidence retention.

Install upstream releases using their official release channels. Verify their
publisher signatures/checksums and exact versions before installing. Place the
five executable entry points in a dedicated `tools/` directory, named exactly
`opengrep`, `osv-scanner`, `gitleaks`, `trivy`, and `syft`. Some distributions
require supporting runtime files; install those in the isolated VM/toolchain
as documented by their upstream project. Never download or execute tool bundles
from an audited customer's repository. Review each upstream license, including
rule packs, and maintain notices for distributed tools. No tools or their rule
packs are bundled or redistributed in this app.

Use a trusted offline OpenGrep rule directory `rules/opengrep/` and a reviewed
Gitleaks config `rules/gitleaks.toml` (not customer-controlled rules). Prepare
OSV offline vulnerability databases and Trivy's checks cache outside the scan
with approved network access, then copy to dedicated `cache/` for this job.
OSV uses `XDG_CACHE_HOME`; Trivy uses `cache/trivy`. Record database versions/
update times in evidence. See https://google.github.io/osv-scanner/usage/offline-mode/
and https://trivy.dev/latest/docs/configuration/ for the pinned releases' flags.
The runner does not fetch dependencies, install packages, compile code, execute
project scripts, or accept arbitrary commands/targets. It mounts source and
rules read-only, unshares network/PID namespaces, clears environment, caps input
and output sizes, applies per-tool CPU/time and total execution-time bounds. Raw
stdout/stderr/reports stay in the private evidence directory. VM-level memory,
CPU, disk, and process limits are still essential.

Create `pins.json` privately from independently verified installed binary SHA-256
values and observed version labels (not from untrusted source). Example shape
without fabricated hashes:

```json
{
  "opengrep": {"version": "<verified version>", "sha256": "<64-hex executable SHA-256>"},
  "osv-scanner": {"version": "<verified version>", "sha256": "<64-hex executable SHA-256>"},
  "gitleaks": {"version": "<verified version>", "sha256": "<64-hex executable SHA-256>"},
  "trivy": {"version": "<verified version>", "sha256": "<64-hex executable SHA-256>"},
  "syft": {"version": "<verified version>", "sha256": "<64-hex executable SHA-256>"}
}
```

Verify each checksum with the release instructions and `sha256sum`. Archive
**exactly the same ZIP bytes as the VeriTask baseline**. Folder/commit scans
continue to work as before, but a trusted worker pack requires the byte-exact
archive used by that scan. If the archive is unavailable, create a fresh ZIP
verification rather than fabricating a digest.

```sh
python scripts/audit-tool-runner.py --zip authorized-source.zip \
  --tools ./tools --rules ./rules --cache ./cache --pins ./pins.json \
  --output ./private-evidence --authorized --isolated-vm
```

The output directory must not already exist. Exit 0 means selected tools ran
and their formats parsed, exit 2 means one or more incomplete scans, exit 1
means worker setup/refusal. OSV exit 128 (no packages found) is not clean.
Gitleaks and OSV can exit 1 for findings; parsing is required before treating a
tool report as complete. Reported SARIF errors and unsupported formats do not
produce a completed result. Severity is a candidate, not CVSS. Tool-level
filters/coverage and any exclusions must be assessed by the reviewer. Never
treat a worker report as exhaustive.

The worker avoids retaining snippets, result messages and credential values in
normalized output; nevertheless, inspect for sensitive path/identifier values
before sharing. This repo's automated test fixtures exercise parsing,
serialization, safe extraction, signatures, and failure handling, NOT real
external tool binaries. The development environment denied bubblewrap network
namespace creation and had no external scanner binaries; actual tool/version
compatibility must be smoke-tested in the target VM before onboarding clients.

## 2. Sign and import evidence

Generate dedicated Ed25519 keypairs only in the controlled key-management
environment. Do not commit, upload, or place private keys inside the scanner
VM's tool or source mounts. A trusted worker operator must check actual private
evidence/logs and the exact archive before signing the bundle. A signature
proves the operator key signed the metadata — not hardware remote attestation
or independent authenticity of the underlying raw lab artifacts.

```sh
# On the trusted worker signing station:
node --import tsx scripts/sign-audit-evidence.ts worker private-evidence/worker-payload.json worker-private.pem worker-envelope.json
# Optional unsigned import (cannot qualify for approval):
node --import tsx scripts/sign-audit-evidence.ts unsigned-worker private-evidence/worker-payload.json - worker-envelope-unsigned.json
```

Use the new Import Worker controls in phases 2/4/8. Phase 2 retains Syft SBOM
references; phase 4 retains all tool references, candidates and coverage.
Stage 5 triages **every** candidate. Phase 8 only accepts a retest bundle for
the changed source archive. No scanner output is automatically confirmed or
declared fixed. Retain raw files privately, including the exact SHA-256 digest.
The separate worker runs only when requested by the operator; the Vercel
scanner never waits for tool processes.

Use the external lab intake helper for authorized work already completed in
a separate test environment. Do not auto-run Slither compilation, Echidna
campaigns, or ZAP against customer systems: compilers, fuzzers and live app
tests can run untrusted code or access third-party systems. ZAP is only used
in a separately authorized isolated environment. Supply actual version and
operator outcome:

```sh
python scripts/audit-lab-intake.py --tool threat-dragon --report private-threat-model.json \
  --target-sha256 <exact-archive-digest> --version <actual-version> --operator-status completed --authorized > model-reference.json
```

Choose `--tool slither` for SARIF, `echidna` for campaign JSON or `zap` for JSON
report. Import the result through external evidence in the workspace. Candidate
intake is available at phase 4 (prior to triage); newly discovered findings
are recorded at phase 6/8 and automatically prevent an approval; review them in a subsequent scoped engagement.
An unsuccessful fuzz property is not an exploit, and a successful campaign is
not formal proof. Authorize and document actual lab actions separately.

## 3. Local optional AI review assistant

The standalone assistant supports the Apache-2.0
[Qwen2.5-Coder-7B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct)
model via a locally installed Ollama-compatible `qwen2.5-coder:7b` model.
Check the model provenance, digest, and license before installing; no weights
are redistributed or downloaded automatically. It only calls the loopback
Ollama endpoint, rejects redirects, never sends source, user IDs, paths or raw
secrets, and limits input/output/time. Execution is entirely optional and outside
the application. Output is unverified advisory text, not a finding or approval.

```sh
python scripts/audit-assistant.py --worker-envelope worker-envelope.json --authorized > advisory-review.json
```

## 4. Real documents and signatures

Both the original verification receipt tab and finalized Audit Workspace now
offer Markdown, PDF, DOCX and a ZIP containing each plus canonical JSON and an
exact-byte SHA-256 export manifest. The original JSON buttons are retained.
PDF is generated by MIT-licensed pdf-lib, DOCX by MIT-licensed docx; versions
are locked. Rendering happens only on explicit authenticated download. The
report contains audit scope, exact version, candidate vs reviewer-confirmed
severity, evidence ledger, validation, fix and residual risk, limitations and
signature. A standard PDF font renders unsupported Unicode as visible
`[U+...]` notation; Markdown, DOCX and JSON preserve original characters
except XML-invalid controls are visibly encoded in DOCX. Huge exports fail
closed rather than silently truncating the audit; canonical JSON remains.

Ed25519 signs the canonical JSON report and (if configured) the export package's
manifest; the PDF/DOCX do not claim native Adobe/MS Office document signatures.
The previous HMAC receipt remains HMAC, not a publicly verifiable signature.
Use a separately trusted issuer key, not a key copied from the untrusted
download itself. Extract the ZIP from the trusted service into its own directory,
then verify all four exact-byte hashes:

```sh
node --import tsx scripts/verify-audit-export.ts ./received-report report-public.pem
```

The report output does not independently authenticate external evidence contents.
The CSV/JSON/receipt format and existing verification process remain available.

## 5. Approval policy — disabled by default

A dashboard says only **Approval not issued** until the distinct approval
workflow is activated. The approval is a VeriTask-owned, expressly scoped
attestation, not government authorization, professional accreditation, ISO,
SOC 2, a regulatory compliance certificate, or a security guarantee. Do not use
another firm's marks or imply their endorsement. Before public issuance,
obtain qualified independent auditor review of the policy, testing quality,
validation environment, evidence retention, key/revocation operations, claims,
contracts, permissions, and liabilities; consult qualified counsel regarding
marketing and company/brand use. See the FTC's
[truth-in-advertising guidance](https://www.ftc.gov/business-guidance/resources/advertising-faqs-guide-small-business)
and [ISO's certification guidance](https://www.iso.org/certification.html).
These references are not legal clearance.

Configure **four separate** Ed25519 trust roles: audit report signer, trusted
worker operator signer, independent reviewer signer, and approval issuer signer.
Use strong existing session/receipt secrets and private Blob storage. Suggested
production configuration (no secrets are included in this repository):

- `VERITASK_APPROVAL_ENABLED=0` until qualified policy authorization.
- `VERITASK_APPROVAL_AUTHORIZATION_REFERENCE`: internal written policy sign-off
  reference, not proof of accreditation.
- `VERITASK_AUDIT_SIGNING_PRIVATE_KEY` and
  `VERITASK_AUDIT_TRUSTED_PUBLIC_KEY`: report signer/trust anchor.
- `VERITASK_TRUSTED_WORKER_PUBLIC_KEYS`: JSON array of enrolled Ed25519 SPKI
  public PEM strings. Worker private key stays separate from web service.
- `VERITASK_TRUSTED_REVIEWER_PUBLIC_KEYS`: JSON array of separately enrolled
  independent reviewer keys. Verify reviewers' qualifications, identity and
  independence out of band; never enroll the engagement owner's own key as a
  substitute for independent review.
- `VERITASK_APPROVAL_SIGNING_PRIVATE_KEY` and
  `VERITASK_APPROVAL_TRUSTED_PUBLIC_KEY`: distinct approval keypair. Use
  independently trusted/pinned public keys. Establish secure rotation, backups,
  revocation policy and auditability before release.

Initial policy v1 is deliberately conservative: a recent signed eight-stage
complete report, no skipped source files, build/test/coverage record, matching
trusted Syft SBOM, trusted complete five-tool pack, documented threat model,
manual review, isolated lab evidence even when no candidates, a separate
peer review, no unresolved or accepted residual risk, and changed versions
require a complete trusted final retest with passing build/test/lab evidence
and no new unreviewed native or imported candidates. Unsupported/unavailable
tools, nonapplicable stages and partial coverage are not currently waived for
seal issuance. A limited report remains useful and downloadable, never receives
a green approval. A future independently reviewed policy may implement
documented language-specific applicability without representing omitted tests
as performed. No universal test-coverage percentage is treated as proof.

The enrolled independent reviewer must inspect the report and the original
evidence and exact version, then create the signed decision separately:

```sh
node --import tsx scripts/sign-audit-evidence.ts reviewer original-report.json reviewer-private.pem reviewer-proof.json
```

If both eligibility and separately trusted signature validate, the owner can
explicitly consent to publishing the limited certificate metadata. The
platform signs a distinct approval bound to the exact final source SHA-256,
manifest, commit if applicable, report digest, scope digest, reviewer proof
commitment, issuer fingerprint, and expiration (90 days). The reviewer proof
is stored privately. The original report is not rewritten to imply approval.
The owner may download the separate approval statement as Markdown/PDF/DOCX/ZIP
and original VeriTask badge (SVG); public verification is under
`/security-approvals/<approval-id>`. Public visitors see only verification
metadata and signed statement, not findings, scope text or private identity.
The public badge is generated only while the approval is active. Publish it
only with the verification link and version/scope limitation. A changed
artifact requires a new engagement; do not reuse a cached badge on other code.

A tiny per-ID private Blob index avoids public requests reading the global
tenant DB. A create-only publication follows private persistence; if it fails,
retry publication in the panel. Revocation and account/project/engagement
deletion write a minimal public tombstone FIRST; no later publication can
overwrite it. Public verification returns inactive/not available for a
revoked/removed record. Key rotation, independent review credential management,
rate limits/WAF, backups, durable transactional tenant storage, immutable raw
evidence vault, production VM tool execution and preview end-to-end validation
remain required before high-volume commercial use.

## QA commands

```sh
node --import tsx tests/audit.test.ts
node --import tsx tests/audit-phase2.test.ts
node --import tsx tests/approval-index.test.ts
python tests/audit-worker-test.py
node --import tsx tests/bench.test.ts
node --import tsx tests/recovery.test.ts
npx tsc --noEmit
npm run build
npm audit --omit=dev
```

All test approval keys/records are synthetic and ephemeral. No public approval
was issued, no production settings were changed, and the external workers
were not launched against customer or third-party systems.
