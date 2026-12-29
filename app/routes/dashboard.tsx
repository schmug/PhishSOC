// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { WarningIcon } from "@phosphor-icons/react";
import { Loader } from "@cloudflare/kumo";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { statusLabel } from "~/components/phishsoc/verdict";
import Sparkline from "~/components/phishsoc/Sparkline";
import { useDashboardSummary } from "~/queries/dashboard";
import type { DashboardCase, DashboardSummary } from "~/types";

export default function DashboardRoute() {
	const { mailboxId } = useParams<{ mailboxId: string }>();
	const { data, isLoading, isError, refetch } = useDashboardSummary(mailboxId);

	return (
		<div className="pp-page space-y-6">
			<DashboardHeader />

			{isLoading ? (
				<div className="flex justify-center py-20">
					<Loader size="lg" />
				</div>
			) : isError ? (
				<DashboardError onRetry={() => refetch()} />
			) : data ? (
				<DashboardBody mailboxId={mailboxId!} data={data} />
			) : null}
		</div>
	);
}

function greetingFor(hour: number): string {
	if (hour < 5 || hour >= 18) return "Good evening";
	return hour < 12 ? "Good morning" : "Good afternoon";
}

function DashboardHeader() {
	// The server doesn't know the reader's clock, so settle this after mount.
	const [greeting, setGreeting] = useState("Good morning");
	useEffect(() => setGreeting(greetingFor(new Date().getHours())), []);
	return (
		<div>
			<div className="pp-eyebrow mb-1">
				This mailbox · last 24 hours
			</div>
			<h1 className="pp-title mb-2">
				{greeting}
			</h1>
			<p className="text-[15px] leading-snug text-ink-3 max-w-2xl">
				What the pipeline caught, and what still needs you.
			</p>
		</div>
	);
}

function DashboardError({ onRetry }: { onRetry: () => void }) {
	return (
		<div className="pp-card p-6 flex items-start gap-3">
			<span className="flex h-8 w-8 items-center justify-center rounded-full bg-paper-2 text-ink-3 shrink-0">
				<WarningIcon size={18} />
			</span>
			<div>
				<div className="text-[14px] font-medium text-ink mb-1">
					Couldn't load the dashboard
				</div>
				<p className="text-[13px] text-ink-3 leading-relaxed mb-2">
					The dashboard endpoint didn't respond. Check the worker logs and retry.
				</p>
				<button
					type="button"
					onClick={onRetry}
					className="text-[12px] underline text-accent hover:opacity-80"
				>
					Retry
				</button>
			</div>
		</div>
	);
}

function DashboardBody({
	mailboxId,
	data,
}: { mailboxId: string; data: DashboardSummary }) {
	return (
		<>
			<KpiGrid data={data} />

			<div className="grid gap-4 lg:grid-cols-3">
				<ThreatPressureCard values={data.threatPressure} />
				<RecentCasesCard mailboxId={mailboxId} cases={data.recentCases} />
			</div>
		</>
	);
}

interface Kpi {
	label: string;
	value: string;
}

function KpiGrid({ data }: { data: DashboardSummary }) {
	const kpis: Kpi[] = [
		{ label: "Threats blocked · 24h", value: String(data.threatsBlocked) },
		{ label: "Open cases", value: String(data.openCases) },
		{
			label: "Pipeline success · 24h",
			value:
				data.pipelineSuccess === null
					? "—"
					: `${Math.round(data.pipelineSuccess * 100)}%`,
		},
		{
			label: "Pipeline p95 · 24h",
			value: data.p95Ms === null ? "—" : formatLatency(data.p95Ms),
		},
		{
			label: "Hub contributions · 24h",
			value: String(data.hubContributions),
		},
		{
			// Issue #72: own attributes that received ≥1 additional contributor
			// on the hub in the last 24h. `null` = hub unreachable / no config;
			// render an em-dash so the card stays visible without misleading 0.
			label: "Hub corroboration · 24h",
			value: data.corroboration === null ? "—" : String(data.corroboration),
		},
	];

	return (
		<div className="pp-stats md:grid-cols-3 xl:grid-cols-6">
			{kpis.map((k) => (
				<div key={k.label}>
					<div className="text-[13px] text-ink-3 mb-1.5">
						{k.label}
					</div>
					<div className="pp-serif text-[32px] md:text-[36px] leading-none text-ink">
						{k.value}
					</div>
				</div>
			))}
		</div>
	);
}

function formatLatency(ms: number): string {
	if (ms < 1000) return `${ms}ms`;
	const seconds = ms / 1000;
	return seconds >= 10 ? `${Math.round(seconds)}s` : `${seconds.toFixed(1)}s`;
}

function ThreatPressureCard({ values }: { values: number[] }) {
	const total = values.reduce((a, b) => a + b, 0);
	return (
		<div className="pp-card p-5 lg:col-span-2 flex flex-col gap-3">
			<div className="flex items-baseline justify-between gap-3">
				<div className="text-[13px] font-medium text-ink-2">
					Threat pressure · 24h
				</div>
				<div className="text-[13px] text-ink-3">
					{total} actioned
				</div>
			</div>
			<Sparkline values={values} height={64} />
			<p className="text-[13px] text-ink-3">
				Per-2-hour count of emails the pipeline tagged, quarantined, or blocked.
			</p>
		</div>
	);
}

function RecentCasesCard({
	mailboxId,
	cases,
}: { mailboxId: string; cases: DashboardCase[] }) {
	return (
		<div className="pp-card p-4 md:p-5">
			<div className="text-[13px] font-medium text-ink-2 mb-3">
				Recent cases
			</div>
			{cases.length === 0 ? (
				<p className="text-[13px] text-ink-3">No cases yet.</p>
			) : (
				<ul className="-mx-2">
					{cases.map((c) => (
						<li key={c.id}>
							<Link
								to={`/mailbox/${mailboxId}/cases/${c.id}`}
								className="block group rounded-md px-2 py-2.5 md:py-2 hover:bg-paper-2 transition-colors"
							>
								<div className="text-[13px] text-ink truncate group-hover:text-accent">
									{c.title}
								</div>
								<div className="text-[13px] text-ink-3">
									{statusLabel(c.status)} · {formatRelative(c.updated_at)}
								</div>
							</Link>
						</li>
					))}
				</ul>
			)}
		</div>
	);
}

function formatRelative(iso: string): string {
	const t = Date.parse(iso);
	if (Number.isNaN(t)) return iso;
	const diffMs = Date.now() - t;
	const diffMin = Math.round(diffMs / 60_000);
	if (diffMin < 1) return "just now";
	if (diffMin < 60) return `${diffMin}m ago`;
	const diffHr = Math.round(diffMin / 60);
	if (diffHr < 24) return `${diffHr}h ago`;
	const diffDay = Math.round(diffHr / 24);
	return `${diffDay}d ago`;
}
