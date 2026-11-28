"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition, type ReactNode } from "react";

export type ShellTab = {
  id: string;
  label: string;
  group: string;
  description: string;
  node: ReactNode;
};

type Props = {
  tabs: ShellTab[];
  activeId: string;
  banner?: ReactNode;
};

export default function AppShell({ tabs, activeId, banner }: Props) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [target, setTarget] = useState<string | null>(null);
  const current = tabs.find((tab) => tab.id === activeId) ?? tabs[0];
  const highlighted = pending && target ? target : current.id;
  const open = (id: string) => {
    setTarget(id);
    startTransition(() => router.push(`/?tab=${id}`, { scroll: false }));
  };
  const groups = Array.from(new Set(tabs.map((tab) => tab.group)));

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 lg:flex">
      <aside className="border-b border-slate-800 bg-slate-900/70 lg:sticky lg:top-0 lg:h-screen lg:w-64 lg:shrink-0 lg:overflow-y-auto lg:border-b-0 lg:border-r">
        <div className="flex items-center gap-3 px-5 py-5">
          <span className="grid h-9 w-9 place-items-center rounded-lg bg-red-500/15 text-sm font-bold text-red-400 ring-1 ring-red-500/40">
            RF
          </span>
          <div>
            <p className="text-sm font-semibold leading-tight">RedForge X</p>
            <p className="text-xs text-slate-400">Fix-first security triage</p>
          </div>
        </div>

        <nav aria-label="Dashboard sections" className="px-3 pb-4">
          {groups.map((group) => (
            <div key={group} className="mb-3">
              <p className="px-2 pb-1 pt-2 text-[11px] font-semibold uppercase tracking-widest text-slate-500">
                {group}
              </p>
              <ul className="flex gap-1 overflow-x-auto lg:flex-col">
                {tabs
                  .filter((tab) => tab.group === group)
                  .map((tab) => {
                    const isActive = tab.id === highlighted;
                    return (
                      <li key={tab.id} className="shrink-0">
                        <button
                          type="button"
                          onClick={() => open(tab.id)}
                          aria-current={isActive ? "page" : undefined}
                          className={`w-full rounded-lg px-3 py-2 text-left text-sm transition-colors ${
                            isActive
                              ? "bg-slate-800 font-medium text-white ring-1 ring-slate-700"
                              : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
                          }`}
                        >
                          {tab.label}
                        </button>
                      </li>
                    );
                  })}
              </ul>
            </div>
          ))}
        </nav>
      </aside>

      <main
        aria-busy={pending}
        className={`min-w-0 flex-1 px-5 py-6 transition-opacity md:px-10 md:py-8 ${pending ? "opacity-50" : ""}`}
      >
        <header className="mb-6 border-b border-slate-800 pb-5">
          <h1 className="text-2xl font-semibold tracking-tight md:text-3xl">{current.label}</h1>
          <p className="mt-1 text-sm text-slate-400">{current.description}</p>
        </header>
        {banner}
        <div className="space-y-6">{current.node}</div>
        <footer className="mt-12 border-t border-slate-800 pt-4 text-xs text-slate-500">
          RedForge X is open source and is not a certified security product. Only scan systems you
          own or are authorized to test.
        </footer>
      </main>
    </div>
  );
}
