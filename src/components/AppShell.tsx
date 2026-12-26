'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import {
  Activity,
  Bot,
  ChevronDown,
  Crown,
  FileBarChart2,
  FolderKanban,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  PlayCircle,
  Plug,
  Search,
  Settings,
  ShieldCheck,
  X,
} from 'lucide-react';
import { VeriTaskLogo } from './VeriTaskLogo';
import { useAuth } from './AuthProvider';

const NAV_ITEMS = [
  { href: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { href: '/verify', label: 'Verify Project', icon: PlayCircle },
  { href: '/projects', label: 'Projects', icon: FolderKanban },
  { href: '/history', label: 'Verification History', icon: History },
  { href: '/security-audits', label: 'Security Audits', icon: ShieldCheck },
  { href: '/agents', label: 'Verification Agents', icon: Bot },
  { href: '/integrations', label: 'Integrations & MCP', icon: Plug },
  { href: '/settings', label: 'Settings & Billing', icon: Settings },
];

export function AppShell({
  children,
  breadcrumb,
}: {
  children: React.ReactNode;
  breadcrumb?: React.ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, loading, logout } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0B111D]">
        <div className="flex flex-col items-center gap-3">
          <VeriTaskLogo size="md" />
          <p className="text-sm text-[#A2AFC0]">Loading workspace…</p>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0B111D] p-6">
        <div className="vt-card max-w-md w-full p-8 text-center">
          <div className="flex justify-center mb-4">
            <VeriTaskLogo subtitle="AI Work Verification" />
          </div>
          <h1 className="text-xl font-bold text-white mb-2">Sign in to your workspace</h1>
          <p className="text-sm text-[#A2AFC0] mb-6">
            Your verification runs, projects, and signed receipts are tenant-isolated to your account.
          </p>
          <div className="flex gap-3 justify-center">
            <Link href="/auth/login" className="vt-btn-secondary px-5 py-2.5 text-sm font-semibold">
              Sign in
            </Link>
            <Link href="/auth/signup" className="vt-btn-primary px-5 py-2.5 text-sm">
              Create account
            </Link>
          </div>
        </div>
      </div>
    );
  }

  const usedPct = Math.min(
    100,
    Math.round((user.verificationsUsed / Math.max(1, user.monthlyLimit)) * 100)
  );
  const remaining = Math.max(0, user.monthlyLimit - user.verificationsUsed);
  const initials = user.fullName
    .split(' ')
    .map((n) => n[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (searchQuery.trim()) {
      router.push(`/projects?q=${encodeURIComponent(searchQuery.trim())}`);
    }
  };

  const sidebarContent = (
    <div className="flex h-full flex-col bg-[#0E1725] border-r border-[#2D3B4D]/80">
      <div className="px-5 py-5 border-b border-[#2D3B4D]/60">
        <Link href="/dashboard">
          <VeriTaskLogo subtitle="AI Work Verification" size="sm" />
        </Link>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-4 overflow-y-auto" aria-label="Workspace navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active =
            pathname === item.href ||
            (item.href !== '/dashboard' && pathname.startsWith(item.href));
          return (
            <Link
              key={item.href}
              href={item.href}
              onClick={() => setMobileOpen(false)}
              className={`flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition-colors ${
                active
                  ? 'bg-[#10382F] text-[#25E3A2] border border-[#25E3A2]/30'
                  : 'text-[#A2AFC0] hover:bg-[#152234] hover:text-white border border-transparent'
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{item.label}</span>
            </Link>
          );
        })}
      </nav>

      {/* Bottom Plan / Quota card matching emerald references */}
      <div className="p-3.5 border-t border-[#2D3B4D]/60">
        <div className="rounded-xl bg-[#131E2D] border border-[#2D3B4D]/80 p-3.5">
          <div className="flex items-center justify-between mb-1.5">
            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-white">
              <Crown className="h-3.5 w-3.5 text-[#F4D06B]" />
              {user.plan} Plan
            </span>
            <span className="rounded-full bg-[#10382F] px-2 py-0.5 text-[10px] font-semibold text-[#25E3A2]">
              Local V1
            </span>
          </div>
          <p className="text-xs text-[#A2AFC0]">
            <strong className="text-white">{remaining}</strong> verifications left
          </p>
          <div className="mt-2 h-1.5 w-full rounded-full bg-[#0B111D] overflow-hidden">
            <div
              className="h-full rounded-full bg-[#25E3A2]"
              style={{ width: `${Math.max(4, 100 - usedPct)}%` }}
            />
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px] text-[#A2AFC0]">
            <span>
              {user.verificationsUsed} / {user.monthlyLimit} used
            </span>
            <Link href="/settings" className="text-[#25E3A2] hover:underline font-medium">
              Manage
            </Link>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#0B111D] text-[#EEF3FA] flex">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 max-w-[80vw] h-full relative z-10">{sidebarContent}</div>
          <div
            className="flex-1 bg-black/60 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="fixed top-4 right-4 z-20 rounded-lg bg-[#131E2D] p-2 text-white border border-[#2D3B4D]"
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
      )}

      {/* Main area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top bar */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-4 border-b border-[#2D3B4D]/70 bg-[#0B111D]/90 backdrop-blur-md px-4 lg:px-7 py-3">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden rounded-lg border border-[#2D3B4D] bg-[#131E2D] p-2 text-[#A2AFC0] hover:text-white"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>

            {breadcrumb ? (
              <div className="text-xs sm:text-sm text-[#A2AFC0] truncate">{breadcrumb}</div>
            ) : (
              <div className="hidden sm:flex items-center gap-2 rounded-lg border border-[#2D3B4D]/80 bg-[#131E2D] px-3 py-1.5 text-xs font-medium text-[#EEF3FA]">
                <Activity className="h-3.5 w-3.5 text-[#25E3A2]" />
                <span>My Workspace</span>
                <ChevronDown className="h-3.5 w-3.5 text-[#A2AFC0]" />
              </div>
            )}
          </div>

          <form
            onSubmit={handleSearchSubmit}
            className="hidden md:flex flex-1 max-w-md relative"
          >
            <Search className="h-4 w-4 text-[#A2AFC0] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search projects, runs, or reports..."
              className="vt-input w-full pl-9 pr-3 py-1.5 text-xs"
            />
          </form>

          <div className="flex items-center gap-2.5">
            <Link
              href="/verify"
              className="hidden sm:inline-flex items-center gap-1.5 vt-btn-primary px-3.5 py-1.5 text-xs"
            >
              <FileBarChart2 className="h-3.5 w-3.5" />
              <span>New Verification</span>
            </Link>

            <div className="flex items-center gap-2 rounded-full border border-[#2D3B4D] bg-[#131E2D] pl-1.5 pr-3 py-1">
              <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#10382F] text-[11px] font-bold text-[#25E3A2]">
                {initials}
              </span>
              <span className="hidden sm:inline text-xs font-medium text-white max-w-[110px] truncate">
                {user.fullName}
              </span>
            </div>

            <button
              type="button"
              onClick={async () => {
                await logout();
                router.push('/');
              }}
              className="rounded-lg border border-[#2D3B4D] bg-[#131E2D] p-2 text-[#A2AFC0] hover:text-white hover:border-[#FF6977]/60"
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-7 max-w-[1440px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
