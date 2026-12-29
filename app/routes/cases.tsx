// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { CaretRightIcon, PlusIcon } from "@phosphor-icons/react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import CreateCaseModal from "~/components/CreateCaseModal";
import VerdictPill from "~/components/phishsoc/VerdictPill";
import { statusLabel, statusTone } from "~/components/phishsoc/verdict";

interface CaseRow {
	id: string;
	created_at: string;
	updated_at: string;
	status: string;
	title: string;
	shared_to_hub: number;
}

const STATUS_TABS: Array<{ id: string; label: string }> = [
	{ id: "open", label: "Open" },
	{ id: "closed-tp", label: "True positive" },
	{ id: "closed-fp", label: "False positive" },
	{ id: "all", label: "All" },
];

function relativeAge(iso: string): string {
	const now = Date.now();
	// ⚡ Bolt: Use Date.parse instead of new Date().getTime() to prevent
	// object allocation overhead in loops.
	const then = Date.parse(iso);
	if (Number.isNaN(then)) return "—";
	const ms = Math.max(0, now - then);
	const m = Math.floor(ms / 60_000);
	if (m < 1) return "now";
	if (m < 60) return `${m}m`;
	const h = Math.floor(m / 60);
	if (h < 24) return `${h}h`;
	const d = Math.floor(h / 24);
	return `${d}d`;
}

export default function CasesRoute() {
	const { mailboxId } = useParams<{ mailboxId: string }>();
	const [cases, setCases] = useState<CaseRow[] | null>(null);
	const [tab, setTab] = useState<string>("open");
	const [error, setError] = useState<string | null>(null);
	const [createOpen, setCreateOpen] = useState(false);
	// Bumped on successful manual-case create so both fetch effects re-run
	// without a route-level refactor to react-query (issue #190 — UI-only).
	const [refreshKey, setRefreshKey] = useState(0);

	useEffect(() => {
		if (!mailboxId) return;
		setError(null);
		const q = tab === "all" ? "" : `?status=${tab}`;
		fetch(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/cases${q}`)
			.then((r) => {
				if (!r.ok) throw new Error(`${r.status}`);
				return r.json() as Promise<{ cases: CaseRow[] }>;
			})
			.then((r) => setCases(r.cases))
			.catch((e) => {
				console.error("cases fetch failed", e);
				setError("Failed to load cases");
				setCases([]);
			});
	}, [mailboxId, tab, refreshKey]);

	// Counts for the tab strip — derived from a separate fetch of the full list
	// so the counts don't drop to zero when the user filters.
	const [allCases, setAllCases] = useState<CaseRow[]>([]);
	useEffect(() => {
		if (!mailboxId) return;
		fetch(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/cases`)
			.then((r) => r.json() as Promise<{ cases: CaseRow[] }>)
			.then((r) => setAllCases(r.cases))
			.catch(() => setAllCases([]));
	}, [mailboxId, cases]);

	const handleCreated = useCallback(() => {
		// New cases land at status "open" (DO hardcodes it). Flip the
		// active tab so the just-created case is visible no matter which
		// tab the user was on, then bump the refresh key so the list and
		// counts effects both re-run.
		setTab("open");
		setRefreshKey((k) => k + 1);
	}, []);

	const counts = useMemo(() => {
		const out: Record<string, number> = {
			open: 0,
			"closed-tp": 0,
			"closed-fp": 0,
			all: allCases.length,
		};
		for (const c of allCases) {
			if (c.status in out) out[c.status] = (out[c.status] ?? 0) + 1;
		}
		return out;
	}, [allCases]);

	return (
		<div className="pp-page">
			<div className="flex items-start justify-between gap-4 mb-5">
				<div className="flex-1 min-w-0">
					<div className="pp-eyebrow mb-1">
						Triage
					</div>
					<h1 className="pp-title mb-2">
						Cases
					</h1>
					<p className="text-[13px] text-ink-3 max-w-xl">
						Every quarantine, block, and tag verdict opens a case. Confirm or
						release.
					</p>
				</div>
				<button
					type="button"
					onClick={() => setCreateOpen(true)}
					className="inline-flex h-11 md:h-9 shrink-0 items-center gap-1.5 rounded-md bg-raised border border-line px-3.5 text-[13px] font-medium text-ink hover:bg-paper-2 transition-colors"
				>
					<PlusIcon size={14} />
					Manual case
				</button>
			</div>

			<CreateCaseModal
				open={createOpen}
				mailboxId={mailboxId}
				onOpenChange={setCreateOpen}
				onCreated={handleCreated}
			/>

			{/* Filter bar — segmented status tabs. */}
			<div
				className="pp-scroll-x flex items-center gap-1 mb-4 border-b border-line max-md:-mx-4 max-md:px-2"
				role="tablist"
				aria-label="Filter cases by status"
				onKeyDown={(e) => {
					if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
						e.preventDefault();
						const tabs = STATUS_TABS.map((t) => t.id);
						const idx = tabs.indexOf(tab);
						const nextIdx =
							e.key === "ArrowRight"
								? (idx + 1) % tabs.length
								: (idx - 1 + tabs.length) % tabs.length;
						const nextTabId = tabs[nextIdx];
						if (nextTabId) {
							setTab(nextTabId);
							document.getElementById(`tab-${nextTabId}`)?.focus();
						}
					}
				}}
			>
				{STATUS_TABS.map((t) => {
					const active = tab === t.id;
					return (
						<button
							key={t.id}
							id={`tab-${t.id}`}
							type="button"
							role="tab"
							aria-selected={active}
							aria-controls="cases-tab-panel"
							tabIndex={active ? 0 : -1}
							onClick={() => setTab(t.id)}
							className={`relative h-11 md:h-9 shrink-0 whitespace-nowrap px-3 text-[14px] md:text-[13px] transition-colors ${
								active ? "text-ink" : "text-ink-3 hover:text-ink-2"
							}`}
						>
							{t.label}{" "}
							<span className="pp-mono text-[13px] text-ink-3 ml-0.5">
								{counts[t.id] ?? 0}
							</span>
							{active && (
								<span className="absolute left-2 right-2 bottom-0 h-[2px] bg-accent" />
							)}
						</button>
					);
				})}
			</div>

			<div id="cases-tab-panel" role="tabpanel" aria-labelledby={`tab-${tab}`}>
				{cases === null ? (
					<div className="pp-card p-10 text-center text-ink-3 text-[13px]">
						Loading…
					</div>
				) : error ? (
					<div className="pp-card p-10 text-center text-danger text-[13px]">
						{error}
					</div>
				) : cases.length === 0 ? (
					<div className="pp-card p-10 text-center text-ink-3 text-[13px]">
						No cases yet. Report a phish from any email in your inbox to open
						one.
					</div>
				) : (
					<>
						{/* Desktop: 5-column grid table. */}
						<div className="hidden md:block pp-card overflow-hidden">
							{/* Header row */}
							<div className="grid grid-cols-[140px_1fr_120px_110px_60px] items-center gap-4 px-4 py-2.5 border-b border-line bg-paper-2/60 text-[13px] text-ink-3">
								<span>Case</span>
								<span>Subject</span>
								<span>Status</span>
								<span>Age</span>
								<span />
							</div>
							<ul>
								{cases.map((c) => (
									<li key={c.id}>
										<Link
											to={`/mailbox/${encodeURIComponent(mailboxId ?? "")}/cases/${encodeURIComponent(c.id)}`}
											className="grid grid-cols-[140px_1fr_120px_110px_60px] items-center gap-4 px-4 py-3 border-b border-line last:border-b-0 hover:bg-paper-2 transition-colors"
										>
											<span className="pp-mono text-[12px] text-ink-2 truncate">
												{c.id.slice(0, 12)}
											</span>
											<span className="text-[13px] text-ink truncate">
												{c.title}
											</span>
											<VerdictPill tone={statusTone(c.status)}>
												{statusLabel(c.status)}
											</VerdictPill>
											<span className="pp-mono text-[13px] text-ink-3">
												{relativeAge(c.created_at)}
											</span>
											<CaretRightIcon
												size={14}
												className="text-ink-3 justify-self-end"
											/>
										</Link>
									</li>
								))}
							</ul>
						</div>

						{/* Mobile: stacked cards. The 5-column grid clips at 375px, so each
					    row becomes a card with title on top, status + age + id below. */}
						<ul className="md:hidden space-y-2">
							{cases.map((c) => (
								<li key={c.id}>
									<Link
										to={`/mailbox/${encodeURIComponent(mailboxId ?? "")}/cases/${encodeURIComponent(c.id)}`}
										className="pp-card flex items-start gap-3 p-4 hover:bg-paper-2 transition-colors"
									>
										<div className="flex-1 min-w-0">
											<div className="text-[15px] font-medium leading-snug text-ink line-clamp-2 mb-2">
												{c.title}
											</div>
											<div className="flex flex-wrap items-center gap-2 text-[13px] text-ink-3">
												<VerdictPill tone={statusTone(c.status)}>
													{statusLabel(c.status)}
												</VerdictPill>
												<span className="pp-mono">
													{relativeAge(c.created_at)}
												</span>
												<span className="pp-mono truncate">
													{c.id.slice(0, 12)}
												</span>
											</div>
										</div>
										<CaretRightIcon
											size={14}
											className="text-ink-3 mt-1 shrink-0"
										/>
									</Link>
								</li>
							))}
						</ul>
					</>
				)}
			</div>
		</div>
	);
}
