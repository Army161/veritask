import type { AgentDefinition, AgentName } from '../types';

export const AGENT_REGISTRY: Record<AgentName, AgentDefinition> = {
  VeriCode: {
    name: 'VeriCode',
    role: 'Code Quality, Type Safety & Maintainability Auditor',
    category: 'Code quality',
    version: '2.0.0',
    description:
      'Audits code correctness, exception handling hygiene, type safety, debug artifacts, and maintainable module structure.',
    systemInstructions:
      'Inspect all source files deterministically for silent error suppression, TypeScript type-safety bypasses, leftover debugger statements, unsafe code smells, and inline runtime script defects. Cite exact file paths and line numbers without fabricating issues.',
    skills: [
      {
        id: 'error-handling-hygiene',
        name: 'Error Handling Hygiene',
        description: 'Detects empty catch/except blocks that swallow runtime failures silently.',
      },
      {
        id: 'type-safety-audit',
        name: 'Type Safety & Strictness',
        description: 'Flags @ts-ignore, @ts-nocheck, and unsafe debugger statements in production code.',
      },
      {
        id: 'live-markup-hygiene',
        name: 'Live Document Script Integrity',
        description: 'Inspects rendered HTML/JS bundles for inline runtime error boundaries and console leaks.',
      },
    ],
    tools: ['Static AST/Pattern Rules', 'Type Hygiene Scanner', 'Live Markup Inspector'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'mcp', 'fixture'],
  },

  VeriSecurity: {
    name: 'VeriSecurity',
    role: 'AppSec, Secrets & OWASP Vulnerability Hunter',
    category: 'Security',
    version: '2.0.0',
    description:
      'Detects hardcoded credentials, SQLi/XSS/RCE/shell injection sinks, weak cryptography, exposed sensitive files, and missing HTTP security headers.',
    systemInstructions:
      'Enforce strict secret redaction—never echo raw matched credentials or private keys. Inspect source code for OWASP Top 10 sinks and live URLs for TLS, HSTS, CSP, X-Content-Type-Options, X-Frame-Options, cookie flags, and exposed dotfiles.',
    skills: [
      {
        id: 'secret-redaction-scan',
        name: 'Redacted Secret & Key Detection',
        description: 'Matches AWS, Stripe, GitHub, AI API keys, and PEM private keys with full output redaction.',
      },
      {
        id: 'owasp-injection-audit',
        name: 'OWASP Injection Sink Analysis',
        description: 'Detects SQL string interpolation, eval/exec/new Function, shell=True, and DOM XSS sinks.',
      },
      {
        id: 'live-http-security-headers',
        name: 'Live HTTP Security Header & Exposure Audit',
        description: 'Verifies HTTPS, HSTS, CSP, X-Content-Type-Options, X-Frame-Options, and probes /.env & /.git exposure.',
      },
      {
        id: 'binary-integrity-check',
        name: 'Upload Magic-Byte Verification',
        description: 'Validates binary file headers to reject spoofed or corrupted media uploads.',
      },
    ],
    tools: ['Redacted Secret Scanner', 'OWASP Static Rules', 'HTTP Security Header Auditor'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'screenshots', 'mcp', 'fixture'],
  },

  VeriDesign: {
    name: 'VeriDesign',
    role: 'UI/UX, WCAG 2.1 AA Accessibility & Visual Screenshot Auditor',
    category: 'UI / UX design',
    version: '2.0.0',
    description:
      'Audits WCAG 2.1 AA markup accessibility, semantic landmarks, responsive viewports, and visual screenshot resolution/aspect coverage.',
    systemInstructions:
      'Verify accessible semantics across JSX/HTML/live DOM (img alt tags, html lang, title, viewport meta, h1 hierarchy, labeled form inputs) and parse uploaded screenshot binary headers for exact pixel dimensions, retina readiness, and responsive mobile+desktop coverage.',
    skills: [
      {
        id: 'wcag-accessibility',
        name: 'WCAG 2.1 AA Static & DOM Audit',
        description: 'Checks missing img alt attributes, document lang, page title, h1 landmarks, and input labels.',
      },
      {
        id: 'responsive-viewport',
        name: 'Responsive Viewport & Overflow Check',
        description: 'Verifies meta viewport configuration and detects fixed wide pixel layouts risking mobile overflow.',
      },
      {
        id: 'screenshot-visual-audit',
        name: 'Screenshot Binary & Viewport Inspector',
        description: 'Parses PNG/JPEG/WebP headers for resolution, aspect ratio, density, and mobile/desktop coverage.',
      },
    ],
    tools: ['WCAG Markup Auditor', 'Live DOM A11y Inspector', 'Binary Image Header Parser'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'screenshots', 'mcp', 'fixture'],
  },

  VeriFunction: {
    name: 'VeriFunction',
    role: 'Workflow Availability, Link Integrity & Functional Coverage Verifier',
    category: 'Functionality',
    version: '2.0.0',
    description:
      'Crawls live routes and internal links for 4xx/5xx failures, detects dead UI handlers and unimplemented stubs, and audits automated test coverage.',
    systemInstructions:
      'On live URLs and preview environments, verify primary HTTP status, non-empty rendered content, and crawl discovered same-origin routes for broken pages. On source code, detect no-op click handlers, dead href="#" links, unimplemented stubs, and verify test suite presence.',
    skills: [
      {
        id: 'live-route-crawler',
        name: 'Live Route & Link Availability Crawler',
        description: 'Fetches target URL and probes up to 6 discovered internal links for HTTP 4xx/5xx errors or blank error boundaries.',
      },
      {
        id: 'interactive-handler-audit',
        name: 'Interactive Control & Stub Detection',
        description: 'Detects empty onClick={() => {}} handlers, placeholder href="#" links, and 501 stub routes.',
      },
      {
        id: 'preview-route-matrix',
        name: 'Preview Route Checklist Verifier',
        description: 'Probes custom staging/preview endpoints and compares route availability against production.',
      },
    ],
    tools: ['SSRF-Safe Route Crawler', 'Handler & Stub Analyzer', 'Preview Parity Checker'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'mcp', 'fixture'],
  },

  VeriDatabase: {
    name: 'VeriDatabase',
    role: 'Schema Design, SQL Migrations, RLS & Tenant Isolation Guard',
    category: 'Database integrity',
    version: '2.0.0',
    description:
      'Enforces Row-Level Security (RLS) policies on SQL tables, guards against destructive DDL migrations, and checks schema key integrity.',
    systemInstructions:
      'Analyze SQL migrations and Prisma/ORM schemas for missing ENABLE ROW LEVEL SECURITY and CREATE POLICY statements, irreversible DROP/TRUNCATE commands, and tables lacking primary keys.',
    skills: [
      {
        id: 'rls-policy-audit',
        name: 'Row-Level Security (RLS) Verification',
        description: 'Ensures CREATE TABLE migrations declare ENABLE ROW LEVEL SECURITY and explicit ownership policies.',
      },
      {
        id: 'destructive-ddl-guard',
        name: 'Destructive DDL Guardrail',
        description: 'Flags unguarded DROP TABLE and TRUNCATE TABLE statements in migration scripts.',
      },
      {
        id: 'schema-integrity',
        name: 'Primary Key & Query Hygiene',
        description: 'Checks SQL table definitions for primary keys and unsafe unbounded queries.',
      },
    ],
    tools: ['SQL Migration Analyzer', 'RLS Policy Checker', 'Schema Integrity Scanner'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'mcp', 'fixture'],
  },

  VeriAPI: {
    name: 'VeriAPI',
    role: 'REST/Webhook Auth, CORS & Endpoint Contract Verifier',
    category: 'API & Integrations',
    version: '2.0.0',
    description:
      'Verifies webhook signature checks, CORS origin restrictions, HTTPS transport, and probes live API health and exposure boundaries.',
    systemInstructions:
      'Inspect webhook/payment routes for cryptographic signature validation (constructEvent, HMAC, timingSafeEqual), flag wildcard CORS and plaintext HTTP external calls, and probe live endpoints for CORS and JSON API contract compliance.',
    skills: [
      {
        id: 'webhook-signature-check',
        name: 'Webhook Cryptographic Signature Audit',
        description: 'Verifies Stripe and webhook handlers validate HMAC/provider signatures before mutating state.',
      },
      {
        id: 'cors-transport-audit',
        name: 'CORS & Transport Security',
        description: 'Flags wildcard Access-Control-Allow-Origin and unencrypted external http:// endpoints.',
      },
      {
        id: 'live-api-probe',
        name: 'Live API Health & Contract Probe',
        description: 'Tests live /api/health availability, response Content-Type, and live CORS headers.',
      },
    ],
    tools: ['Webhook Auth Analyzer', 'CORS Policy Inspector', 'Live HTTP API Prober'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'mcp', 'fixture'],
  },

  VeriPerformance: {
    name: 'VeriPerformance',
    role: 'TTFB Latency, Payload Budget & Asset Efficiency Analyzer',
    category: 'Performance',
    version: '2.0.0',
    description:
      'Measures real HTTP TTFB and payload size on live URLs, checks compression and caching headers, and detects blocking scripts and heavy assets.',
    systemInstructions:
      'On live URLs, measure real network TTFB, total response time, HTML payload weight, Content-Encoding compression, Cache-Control headers, and render-blocking head scripts. On source/screenshots, flag blocking script tags and oversized uncompressed media.',
    skills: [
      {
        id: 'live-ttfb-measurement',
        name: 'Live TTFB & Payload Profiling',
        description: 'Measures real HTTP TTFB (ms), total load time, HTML payload size, and compression (gzip/br).',
      },
      {
        id: 'render-blocking-audit',
        name: 'Render-Blocking Script Analysis',
        description: 'Detects synchronous external <script src> tags in HTML lacking defer or async.',
      },
      {
        id: 'asset-weight-budget',
        name: 'Image & Screenshot Weight Budget',
        description: 'Flags oversized uncompressed images (> 1.5 MiB) that degrade LCP and mobile bandwidth.',
      },
    ],
    tools: ['Live HTTP Timing Profiler', 'Compression/Cache Auditor', 'Asset Budget Scanner'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'screenshots', 'mcp', 'fixture'],
  },

  VeriArchitecture: {
    name: 'VeriArchitecture',
    role: 'System Modularity, Repo Hygiene & Secret Boundary Auditor',
    category: 'Architecture',
    version: '2.0.0',
    description:
      'Checks repository hygiene, bundled .env files, monolithic source modules, TypeScript strictness, and server technology fingerprinting.',
    systemInstructions:
      'Detect committed .env files, oversized monolithic files (>600 lines), non-strict tsconfig settings, and exposed live X-Powered-By/Server architecture headers.',
    skills: [
      {
        id: 'env-boundary-guard',
        name: 'Environment Secret Boundary Check',
        description: 'Flags committed .env, .env.local, or .env.production files bundled inside project snapshots.',
      },
      {
        id: 'modularity-complexity',
        name: 'Modularity & Strict Config Audit',
        description: 'Flags monolithic files (>600 lines) and tsconfig.json files lacking strict mode.',
      },
      {
        id: 'live-stack-fingerprint',
        name: 'Live Header Fingerprint Check',
        description: 'Detects exposed X-Powered-By server banners on live deployments.',
      },
    ],
    tools: ['Repo Hygiene Scanner', 'Complexity Analyzer', 'Stack Header Inspector'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'mcp', 'fixture'],
  },

  VeriSpec: {
    name: 'VeriSpec',
    role: 'Requirements Traceability, PRD Audit & Completeness Verifier',
    category: 'Requirements coverage',
    version: '2.0.0',
    description:
      'Maps PRD/specification requirements against source code or live pages, audits standalone specs for gaps, and detects unfinished TODO/FIXME markers.',
    systemInstructions:
      'Extract requirement statements from user-provided specifications and map keyword evidence across scanned files or rendered web copy. In standalone spec mode, check for missing security, auth, error-handling, and acceptance-test definitions. Flag TODO/FIXME/NotImplementedError markers.',
    skills: [
      {
        id: 'prd-requirement-mapping',
        name: 'PRD-to-Implementation Coverage',
        description: 'Maps each requirement bullet in your specification against source code or live page content.',
      },
      {
        id: 'standalone-spec-audit',
        name: 'Standalone Specification Quality Audit',
        description: 'Checks standalone PRDs for missing security, auth, data model, error handling, and test criteria.',
      },
      {
        id: 'unfinished-marker-audit',
        name: 'Unfinished Work Marker Detection',
        description: 'Flags TODO, FIXME, HACK, and NotImplementedError markers across source files.',
      },
    ],
    tools: ['Spec Requirement Matcher', 'PRD Completeness Auditor', 'TODO/FIXME Scanner'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'screenshots', 'spec', 'mcp', 'fixture'],
  },

  VeriDeploy: {
    name: 'VeriDeploy',
    role: 'Build Reproducibility, Container & Production Hosting Readiness Auditor',
    category: 'Deployment readiness',
    version: '2.0.0',
    description:
      'Validates dependency lockfiles, debug mode flags, Dockerfile security, HTTPS hosting, SEO/OpenGraph metadata, and robots.txt readiness.',
    systemInstructions:
      'Check package.json manifests for sibling lockfiles, detect unconditional debug=True flags, audit Dockerfiles for root execution, and inspect live deployments for HTTPS, meta descriptions, OpenGraph tags, and robots.txt.',
    skills: [
      {
        id: 'lockfile-reproducibility',
        name: 'Lockfile & Build Reproducibility',
        description: 'Verifies package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock beside package.json.',
      },
      {
        id: 'debug-container-audit',
        name: 'Debug Flag & Container Hardening',
        description: 'Detects debug=True in configs and Dockerfile root-user or missing HEALTHCHECK issues.',
      },
      {
        id: 'live-release-readiness',
        name: 'Live Hosting, TLS & SEO Meta Check',
        description: 'Checks live deployments for HTTPS, meta description, og:title, favicon, and robots.txt.',
      },
    ],
    tools: ['Manifest & Lockfile Checker', 'Container Config Auditor', 'Live Release Inspector'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'mcp', 'fixture'],
  },

  VeriFix: {
    name: 'VeriFix',
    role: 'Precision AI Remediation Prompt Architect',
    category: 'Remediation',
    version: '2.0.0',
    description:
      'Synthesizes evidence-linked, guardrail-hardened AI correction prompts for every finding across all verification agents.',
    systemInstructions:
      'For every confirmed or suspected finding, generate a clear, actionable remediation prompt naming the exact file/line/URL, root cause, fix requirement, negative regression test requirement, and non-regression guardrail.',
    skills: [
      {
        id: 'evidence-prompt-synthesis',
        name: 'Evidence-Linked Prompt Generation',
        description: 'Generates targeted paste-ready fix prompts grounded in exact paths, lines, or live endpoints.',
      },
      {
        id: 'agent-handoff-formatting',
        name: 'Multi-Agent Handoff Templates',
        description: 'Formats prompts for Claude Code, Cursor, ChatGPT, and MCP automated workflows.',
      },
    ],
    tools: ['Remediation Prompt Synthesizer', 'Regression Guardrail Builder'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'screenshots', 'spec', 'mcp', 'fixture'],
  },

  VeriProof: {
    name: 'VeriProof',
    role: 'Cryptographic Attestation & Scoped Verification Receipt Signer',
    category: 'Verification Proof',
    version: '2.0.0',
    description:
      'Produces canonical SHA-256 evidence commitments and HMAC-SHA256 signed verification receipts scoped strictly to measured checks.',
    systemInstructions:
      'Hash the canonical verification scope, target digest, manifest digest, and evaluator status into a deterministic SHA-256 commitment, sign with HMAC-SHA256, and attach an explicit non-guarantee scope disclaimer.',
    skills: [
      {
        id: 'sha256-evidence-commitment',
        name: 'SHA-256 Canonical Evidence Commitment',
        description: 'Computes deterministic SHA-256 digest binding project version, scope, and measured evidence.',
      },
      {
        id: 'hmac-receipt-signing',
        name: 'HMAC-SHA256 Tamper-Evident Receipt',
        description: 'Signs scoped verification receipts with verifiable integrity metadata and transparent disclaimers.',
      },
    ],
    tools: ['SHA-256 Commitment Engine', 'HMAC-SHA256 Receipt Signer'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'url', 'preview', 'screenshots', 'spec', 'mcp', 'fixture'],
  },

  VeriDeps: {
    name: 'VeriDeps',
    role: 'Dependency & Supply-Chain Vulnerability Auditor',
    category: 'Dependencies & supply chain',
    version: '1.0.0',
    description:
      'Reads dependency manifests (package.json, requirements.txt, go.mod, Cargo.toml, Gemfile) and flags pinned versions with known published advisories (CVEs) and missing lockfiles.',
    systemInstructions:
      'Parse declared dependency versions deterministically and compare each against a curated table of first-fixed versions for known advisories. Report only when the declared version resolves below the first-fixed version; cite the package, declared version, CVE id, and remediation version. Never claim a dependency is safe — absence of a match means "no known advisory in the bundled table", not "no vulnerability".',
    skills: [
      {
        id: 'known-cve-dependency-scan',
        name: 'Known-CVE Dependency Version Check',
        description: 'Compares declared dependency versions against first-fixed versions for published CVEs.',
      },
      {
        id: 'manifest-lockfile-coverage',
        name: 'Manifest & Lockfile Coverage',
        description: 'Confirms a dependency manifest ships with a reproducible lockfile for pinned installs.',
      },
      {
        id: 'transitive-risk-note',
        name: 'Transitive Risk Annotation',
        description: 'Flags direct dependencies whose advisory also propagates to common transitive installs.',
      },
      {
        id: 'remediation-guidance',
        name: 'Upgrade Remediation Guidance',
        description: 'Emits the exact first-fixed version and upgrade path for each flagged dependency.',
      },
    ],
    tools: ['Manifest Parser', 'CVE Version-Range Matcher', 'Lockfile Presence Check'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'mcp', 'fixture'],
  },

  VeriChain: {
    name: 'VeriChain',
    role: 'Smart Contract & Web3 Security Auditor',
    category: 'Blockchain & smart contracts',
    version: '1.0.0',
    description:
      'Audits Solidity and Web3 code for the common on-chain vulnerability classes: reentrancy, tx.origin auth, block-data randomness, unchecked low-level calls, delegatecall, and selfdestruct.',
    systemInstructions:
      'Inspect Solidity (.sol) and Web3 client code deterministically for the well-known smart-contract vulnerability patterns. Cite the exact file and line. Static pattern checks catch known shapes only; they do not prove a contract is safe, and economic/logic exploits still require manual review and on-chain fuzzing.',
    skills: [
      {
        id: 'reentrancy-detection',
        name: 'Reentrancy & External-Call Ordering',
        description: 'Flags state changes after value-transferring external calls (checks-effects-interactions).',
      },
      {
        id: 'tx-origin-auth',
        name: 'tx.origin Authorization Misuse',
        description: 'Detects authorization decisions based on tx.origin instead of msg.sender.',
      },
      {
        id: 'onchain-randomness',
        name: 'Predictable On-Chain Randomness',
        description: 'Flags block.timestamp/blockhash/block.number used as a source of randomness.',
      },
      {
        id: 'unsafe-primitives',
        name: 'Unsafe Low-Level Primitives',
        description: 'Flags unchecked low-level call, delegatecall, and unguarded selfdestruct.',
      },
    ],
    tools: ['Solidity Pattern Rules', 'Web3 Client Inspector'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'mcp', 'fixture'],
  },

  VeriQuantum: {
    name: 'VeriQuantum',
    role: 'Post-Quantum Cryptography Readiness Auditor',
    category: 'Quantum readiness',
    version: '1.0.0',
    description:
      'Scans a digital product for quantum-vulnerable cryptography (RSA, ECDSA/ECDH, Diffie-Hellman, secp256k1/P-256), grades migration urgency, and recommends NIST PQC standards (ML-KEM / ML-DSA / SLH-DSA). Treats SHA-256 as still acceptable, not deprecated.',
    systemInstructions:
      'Detect cryptographic primitives that a cryptographically relevant quantum computer would break under Shor’s algorithm: RSA, finite-field Diffie-Hellman, and elliptic-curve schemes (ECDSA, ECDH, EdDSA, secp256k1, P-256). Recommend the NIST-standardized replacements — ML-KEM (FIPS 203) for key exchange, ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures. Do NOT flag SHA-256 or SHA-3 as quantum-broken; Grover’s algorithm only halves their effective strength, so SHA-256 remains acceptable. State that NIST deprecates classical signatures after 2030 and disallows them after 2035, and that this is a readiness check, not a certification.',
    skills: [
      {
        id: 'quantum-vulnerable-algo-scan',
        name: 'Quantum-Vulnerable Algorithm Detection',
        description: 'Flags RSA, ECDSA/ECDH/EdDSA, Diffie-Hellman, and named vulnerable curves (secp256k1, P-256).',
      },
      {
        id: 'pqc-migration-guidance',
        name: 'PQC Migration Guidance (ML-KEM / ML-DSA)',
        description: 'Maps each flagged primitive to its NIST FIPS 203/204/205 post-quantum replacement.',
      },
      {
        id: 'hash-strength-assessment',
        name: 'Hash Strength Assessment',
        description: 'Confirms SHA-256/SHA-3 remain acceptable under Grover and separates them from broken primitives.',
      },
      {
        id: 'quantum-posture-receipt',
        name: 'Quantum Posture Receipt',
        description: 'Summarizes the product’s post-quantum posture for the signed verification receipt.',
      },
    ],
    tools: ['PQC Algorithm Rules', 'FIPS 203/204/205 Mapper', 'Hash Strength Classifier'],
    supportedInputs: ['zip', 'folder', 'paste', 'github', 'mcp', 'fixture'],
  },
};
