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
