import type { ReactNode } from "react";

export function Placeholder(props: { title: string; titleAr: string; task: string; children?: ReactNode }) {
  return (
    <section className="space-y-4">
      <header>
        <h1 className="text-2xl font-semibold">{props.title}</h1>
        <p className="text-lg opacity-70" dir="rtl" lang="ar">
          {props.titleAr}
        </p>
      </header>
      <div className="rounded-lg border border-dashed border-ink/30 p-6 text-sm">
        {props.children}
        <p className="mt-3 font-mono text-xs opacity-60">Scaffold placeholder · {props.task}</p>
      </div>
    </section>
  );
}
