// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import {
	ArrowLeftIcon,
	BriefcaseIcon,
	CheckCircleIcon,
	ShieldWarningIcon,
	SparkleIcon,
	WarningIcon,
	XCircleIcon,
} from "@phosphor-icons/react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router";
import ScoreRing from "~/components/phishsoc/ScoreRing";
import VerdictPill from "~/components/phishsoc/VerdictPill";
import { statusLabel, statusTone } from "~/components/phishsoc/verdict";
import { useFeedback } from "~/lib/feedback";
import { useEmail } from "~/queries/emails";
import type { Email } from "~/types";
import { STAGE_LABELS, type StageRecord, type StageStatus } from "~/lib/stage-trace";

interface CaseEmail {
	case_id: string;
	email_id: string;
}
interface CaseObservable {
	id: string;
	kind: string;
	value: string;
}
type SummaryStatus = "pending" | "ready" | "failed" | null;

interface CaseRecord {
	id: string;
	created_at: string;
	updated_at: string;
	status: string;
	title: string;
	notes: string | null;
	shared_to_hub: number;
	hub_event_uuid: string | null;
	// Per-case verdict score (issue #126). Nullable: paths that don't
	// carry a scored verdict (manual API create without `score`, or
	// pre-#126 rows) leave it null — render a muted "—" instead of the
	// ring.
	score: number | null;
	// Aggregate pipeline confidence (issue #220). Optional: pre-#105
	// persisted verdicts don't carry this field; render "—" instead of 0%.
	confidence?: number | null;
	// AI co-pilot summary (issue #127). `summary_status` lifecycle:
	// 'pending' → 'ready' | 'failed'. NULL means no summary was
	// requested for this case (manual API create with no linked email,
	// or pre-#127 rows) — UI hides the card. Frontend polls while
	// status is 'pending' and stops on any terminal value.
	summary?: string | null;
	summary_status?: SummaryStatus;
	// Per-stage pipeline trace (issue #128). Backend returns either a
	// validated array or null. Empty array is treated the same as null
	// (timeline card hidden) so the frontend can't accidentally render
	// a bare-bones placeholder if the pipeline emitted nothing.
	stage_trace?: StageRecord[] | null;
	// Storage parse-error signal. Non-null only when the persisted JSON
	// failed validation (corrupted row, schema drift). Drives the
	// in-card error affordance — distinct from "no trace persisted at
	// all", which keeps the card hidden.
	stage_trace_error?: string | null;
	emails: CaseEmail[];
	observables: CaseObservable[];
	// Analyst-confirmed Cloudflare categorization (issue #755).
	cloudflare_submissions?: CloudflareSubmission[];
	cloudflare_submit_enabled?: boolean;
}

interface CloudflareSubmission {
	domain: string;
	submitted_at: string;
	category_id: number;
}

const CF_CATEGORIES: Array<{ id: number; label: string }> = [
	{ id: 131, label: "Phishing" },
	{ id: 191, label: "Scam" },
	{ id: 117, label: "Malware" },
];

// Polling cadence for the co-pilot summary card while
// `summary_status === 'pending'`. The summarizer is a single
// Workers AI call against a small instruct model — typically
// resolves in well under 30s. We cap at 60s to bound the
// polling cost on cases that get orphaned in 'pending' (e.g.
// the DO restarted between createCase and the waitUntil
// dispatch finishing).
const SUMMARY_POLL_INTERVAL_MS = 2500;
const SUMMARY_POLL_MAX_MS = 60_000;

const OBSERVABLE_TONE: Record<string, "danger" | "suspect" | "info" | "muted"> =
	{
		domain: "suspect",
		url: "suspect",
		email: "danger",
		ipv4: "info",
		ipv6: "info",
	};

function relativeAge(iso: string): string {
	// ⚡ Bolt: Use Date.parse instead of new Date().getTime() to prevent
	// object allocation overhead.
	const ms = Math.max(0, Date.now() - Date.parse(iso));
	const m = Math.floor(ms / 60_000);
	if (m < 1) return "just now";
	if (m < 60) return `${m}m ago`;
	const h = Math.floor(m / 60);
	if (h < 24) return `${h}h ago`;
	const d = Math.floor(h / 24);
	return `${d}d ago`;
}

export default function CaseDetailRoute() {
	const { mailboxId, caseId } = useParams<{
		mailboxId: string;
		caseId: string;
	}>();
	const feedback = useFeedback();
	const [data, setData] = useState<CaseRecord | null>(null);
	const [loading, setLoading] = useState(true);

	const load = useCallback(async () => {
		if (!mailboxId || !caseId) return;
		setLoading(true);
		try {
			const res = await fetch(
				`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/cases/${encodeURIComponent(caseId)}`,
			);
			if (!res.ok) {
				setData(null);
				return;
			}
			const body = (await res.json()) as { case: CaseRecord };
			setData(body.case);
		} finally {
			setLoading(false);
		}
	}, [mailboxId, caseId]);

	useEffect(() => {
		load();
	}, [load]);

	// Poll for the AI co-pilot summary (issue #127) while it's still
	// generating. Stops on any terminal status ('ready' / 'failed') or
	// when it's been pending past SUMMARY_POLL_MAX_MS (orphaned-row
	// safeguard). Restarts when caseId changes.
	const pollStartedAtRef = useRef<number | null>(null);
	useEffect(() => {
		pollStartedAtRef.current = null;
	}, [caseId]);
	useEffect(() => {
		if (data?.summary_status !== "pending") {
			pollStartedAtRef.current = null;
			return;
		}
		if (pollStartedAtRef.current === null) {
			pollStartedAtRef.current = Date.now();
		}
		const elapsed = Date.now() - pollStartedAtRef.current;
		if (elapsed >= SUMMARY_POLL_MAX_MS) return;
		const handle = setTimeout(load, SUMMARY_POLL_INTERVAL_MS);
		return () => clearTimeout(handle);
	}, [data?.summary_status, data?.updated_at, load]);

	const [cfDomain, setCfDomain] = useState("");
	const [cfCategory, setCfCategory] = useState(131);
	const [cfPending, setCfPending] = useState(false);

	const submitCloudflare = async () => {
		if (!mailboxId || !caseId || !cfDomain) return;
		if (
			!window.confirm(
				`Ask Cloudflare to categorize ${cfDomain} as ${CF_CATEGORIES.find((c) => c.id === cfCategory)?.label ?? "Phishing"}? If accepted, Cloudflare Gateway will block it for everyone. This counts against a shared monthly quota and cannot be undone.`,
			)
		) {
			return;
		}
		setCfPending(true);
		try {
			const res = await fetch(
				`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/cases/${encodeURIComponent(caseId)}/submit-cloudflare`,
				{
					method: "POST",
					headers: { "Content-Type": "application/json" },
					body: JSON.stringify({ domain: cfDomain, categoryId: cfCategory }),
				},
			);
			if (!res.ok) {
				const body = (await res.json().catch(() => null)) as { error?: unknown } | null;
				throw new Error(typeof body?.error === "string" ? body.error : `HTTP ${res.status}`);
			}
			feedback.success("Submitted to Cloudflare");
			await load();
		} catch (e) {
			feedback.error(`Could not submit: ${(e as Error).message}`);
		} finally {
			setCfPending(false);
		}
	};

	const updateStatus = async (status: string) => {
		if (!mailboxId || !caseId) return;
		await fetch(
			`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/cases/${encodeURIComponent(caseId)}`,
			{
				method: "PATCH",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ status }),
			},
		);
		feedback.success("Case updated");
		await load();
	};

	if (loading && !data) {
		return (
			<div className="pp-page text-ink-3 text-[13px]">Loading…</div>
		);
	}

	if (!data) {
		return (
			<div className="pp-page">
				<Link
					to={`/mailbox/${encodeURIComponent(mailboxId ?? "")}/cases`}
					className="inline-flex items-center gap-1.5 max-md:h-9 text-[13px] text-ink-3 hover:text-ink"
				>
					<ArrowLeftIcon size={12} /> All cases
				</Link>
				<div className="pp-card p-10 mt-4 text-center text-ink-3 text-[13px]">
					Case not found.
				</div>
			</div>
		);
	}

	const tone = statusTone(data.status);

	return (
		<div className="pp-page space-y-5">
			{/* Crumb */}
			<Link
				to={`/mailbox/${encodeURIComponent(mailboxId ?? "")}/cases`}
				className="inline-flex items-center gap-1.5 max-md:h-9 text-[13px] text-ink-3 hover:text-ink"
			>
				<ArrowLeftIcon size={12} /> Cases
			</Link>

			{/* Title bar — real verdict score (issue #126). `data.score` is
			    populated at case-creation time from the originating email's
			    FinalVerdict.score. When null/undefined (manual API create
			    without score, or pre-#126 rows) we render a muted "—" in the
			    same slot rather than fabricating a value. */}
			<div className="pp-card p-4 md:p-5 flex flex-wrap items-start gap-4 md:flex-nowrap md:gap-5">
				<div className="shrink-0 flex flex-col items-center gap-1">
					{data.score != null ? (
						<ScoreRing score={data.score} />
					) : (
						<div
							className="inline-flex items-center justify-center rounded-full border border-line text-ink-3 pp-serif"
							style={{ width: 80, height: 80, fontSize: 28 }}
							aria-label="No score"
							data-testid="case-score-empty"
						>
							—
						</div>
					)}
					<span
						className="text-[13px] text-ink-3 pp-mono"
						data-testid="case-confidence"
					>
						{data.confidence != null
							? `${Math.round(data.confidence * 100)}% conf.`
							: "— conf."}
					</span>
				</div>
				<div className="min-w-0 flex-1 basis-[180px]">
					<div className="flex flex-wrap items-center gap-2 mb-1.5">
						<VerdictPill tone={tone}>{statusLabel(data.status)}</VerdictPill>
						<span className="pp-mono text-[13px] text-ink-3">
							opened {relativeAge(data.created_at)}
						</span>
						{data.shared_to_hub === 1 && (
							<VerdictPill tone="info">shared to hub</VerdictPill>
						)}
					</div>
					<h1 className="pp-serif text-[24px] md:text-[28px] leading-tight text-ink mb-1.5 text-balance">
						{data.title}
					</h1>
					<div className="text-[13px] text-ink-3 pp-mono truncate">
						<BriefcaseIcon
							size={11}
							weight="regular"
							className="inline-block mr-1 align-[-1px]"
						/>
						{data.id}
					</div>
				</div>
				<div className="flex items-center gap-2 max-md:w-full md:shrink-0">
					{data.status !== "closed-fp" && (
						<button
							type="button"
							onClick={() => updateStatus("closed-fp")}
							className="inline-flex h-11 md:h-9 max-md:flex-1 items-center justify-center gap-1.5 rounded-md bg-raised border border-line px-4 text-[14px] md:text-[13px] font-medium text-ink hover:bg-paper-2 transition-colors"
						>
							Release
						</button>
					)}
					{data.status !== "closed-tp" && (
						<button
							type="button"
							onClick={() => updateStatus("closed-tp")}
							className="inline-flex h-11 md:h-9 max-md:flex-1 items-center justify-center gap-1.5 rounded-md border px-4 text-[14px] md:text-[13px] font-medium transition-colors text-danger border-[color-mix(in_oklch,var(--danger)_25%,transparent)] bg-danger-tint hover:bg-[color-mix(in_oklch,var(--danger-tint)_70%,var(--paper))]"
						>
							<ShieldWarningIcon size={13} weight="fill" /> Confirm threat
						</button>
					)}
				</div>
			</div>

			<div className="grid gap-5 grid-cols-1 lg:grid-cols-[1.4fr_1fr]">
				{/* Left column: emails + notes */}
				<div className="space-y-5">
					<div className="pp-card p-4 md:p-5">
						<div className="text-[13px] font-medium text-ink-2 mb-3">
							Linked emails
						</div>
						{data.emails.length === 0 ? (
							<div className="text-[13px] text-ink-3">No linked emails.</div>
						) : (
							<ul className="space-y-2">
								{data.emails.map((e) => (
									<li key={e.email_id}>
										<Link
											to={`/mailbox/${encodeURIComponent(mailboxId ?? "")}/emails/inbox?email=${encodeURIComponent(e.email_id)}`}
											className="block rounded-md border border-line bg-paper-2 px-3 py-2 text-[12.5px] hover:border-line-strong transition-colors"
										>
											<LinkedEmail mailboxId={mailboxId ?? ""} emailId={e.email_id} />
										</Link>
									</li>
								))}
							</ul>
						)}
					</div>

					{data.notes && (
						<div className="pp-card p-4 md:p-5">
							<div className="text-[13px] font-medium text-ink-2 mb-2">
								Notes
							</div>
							<div className="text-[13px] text-ink-2 whitespace-pre-wrap leading-relaxed">
								{data.notes}
							</div>
						</div>
					)}

					{/* AI co-pilot summary (issue #127). Renders when
					    summary_status is non-null (i.e. summary was requested
					    for this case). Hidden when null/undefined to preserve
					    the empty-state honesty: cases without a linked email
					    don't get a placeholder card. */}
					{data.summary_status && (
						<CoPilotSummaryCard
							status={data.summary_status}
							summary={data.summary ?? null}
							onRetry={load}
						/>
					)}
				</div>

				{/* Right column: observables / IOCs + status controls */}
				<div className="space-y-5">
					<div className="pp-card p-4 md:p-5">
						<div className="flex items-center justify-between mb-3">
							<div className="text-[13px] font-medium text-ink-2">
								Indicators of compromise
							</div>
							<span className="pp-mono text-[13px] text-ink-3">
								{data.observables.length}
							</span>
						</div>
						{data.observables.length === 0 ? (
							<div className="text-[13px] text-ink-3">
								No observables extracted.
							</div>
						) : (
							<ul className="space-y-2">
								{data.observables.map((o) => (
									<li
										key={o.id}
										className="flex items-center gap-3 rounded-md border border-line bg-paper-2 px-3 py-2"
									>
										<VerdictPill tone={OBSERVABLE_TONE[o.kind] ?? "muted"}>
											{o.kind}
										</VerdictPill>
										<span className="pp-mono text-[12px] text-ink break-all flex-1 min-w-0">
											{o.value}
										</span>
									</li>
								))}
							</ul>
						)}
					</div>

					<div className="pp-card p-5 space-y-2.5">
						<div className="text-[13px] font-medium text-ink-2">
							Resolution
						</div>
						<button
							type="button"
							onClick={() => updateStatus("open")}
							disabled={data.status === "open"}
							className="w-full text-left rounded-md border border-line px-3 py-2.5 text-[14px] md:text-[13px] hover:bg-paper-2 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
						>
							<span className="text-ink">Reopen</span>
							<span className="block text-[12px] text-ink-3">
								Mark this case as open for further triage.
							</span>
						</button>
						<button
							type="button"
							onClick={() => updateStatus("closed-dup")}
							disabled={data.status === "closed-dup"}
							className="w-full text-left rounded-md border border-line px-3 py-2.5 text-[14px] md:text-[13px] hover:bg-paper-2 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
						>
							<span className="text-ink">Mark duplicate</span>
							<span className="block text-[12px] text-ink-3">
								Close as duplicate of an existing case.
							</span>
						</button>
					</div>

					{(() => {
						const domains = [
							...new Set(
								data.observables.filter((o) => o.kind === "domain").map((o) => o.value),
							),
						];
						const enabled = data.cloudflare_submit_enabled === true;
						const confirmed = data.status === "closed-tp";
						const submissions = data.cloudflare_submissions ?? [];
						if (domains.length === 0 && submissions.length === 0) return null;
						return (
							<div className="pp-card p-5 space-y-2.5" data-testid="cloudflare-card">
								<div className="text-[13px] font-medium text-ink-2">
									Cloudflare categorization
								</div>
								{submissions.map((s) => (
									<div key={s.domain} className="text-[12.5px] text-ink-2" data-testid="cloudflare-submitted">
										Submitted to Cloudflare {new Date(s.submitted_at).toLocaleDateString()}
										<span className="pp-mono text-ink-3"> · {s.domain}</span>
									</div>
								))}
								{domains.length > 0 && (
									<>
										<select
											aria-label="Domain to submit"
											value={cfDomain}
											onChange={(e) => setCfDomain(e.target.value)}
											className="w-full rounded-md border border-line bg-paper px-2 py-1.5 text-[12px] pp-mono"
										>
											<option value="">Select a domain…</option>
											{domains.map((d) => (
												<option key={d} value={d}>{d}</option>
											))}
										</select>
										<select
											aria-label="Category"
											value={cfCategory}
											onChange={(e) => setCfCategory(Number(e.target.value))}
											className="w-full rounded-md border border-line bg-paper px-2 py-1.5 text-[12px]"
										>
											{CF_CATEGORIES.map((c) => (
												<option key={c.id} value={c.id}>{c.label}</option>
											))}
										</select>
										<button
											type="button"
											onClick={submitCloudflare}
											disabled={!enabled || !confirmed || !cfDomain || cfPending}
											title={
												!enabled
													? "Cloudflare Intel token is not configured"
													: !confirmed
														? "Confirm the threat first"
														: undefined
											}
											className="w-full text-left rounded-md border border-line px-3 py-2.5 text-[14px] md:text-[13px] hover:bg-paper-2 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
										>
											<span className="text-ink">Submit to Cloudflare</span>
											<span className="block text-[12px] text-ink-3">
												Ask Cloudflare to block this domain for everyone.
											</span>
										</button>
									</>
								)}
							</div>
						);
					})()}

					{/* Per-stage pipeline trace (issue #128). Mounted when the
					    case carries a non-empty trace — pre-#128 cases, cases
					    created before the pipeline ran, and cases on mailboxes
					    with security disabled all return null/empty and the
					    card stays hidden (empty space is honest; fabricated
					    stages are not — see PR #125). When the persisted JSON
					    is corrupted (`stage_trace_error`) the card renders a
					    one-line "unavailable" affordance instead of staying
					    silently hidden, so a real storage bug is visible. */}
					{data.stage_trace && data.stage_trace.length > 0 ? (
						<PipelineTraceCard trace={data.stage_trace} />
					) : data.stage_trace_error ? (
						<PipelineTraceErrorCard reason={data.stage_trace_error} />
					) : null}
				</div>
			</div>
		</div>
	);
}

interface CoPilotSummaryCardProps {
	status: Exclude<SummaryStatus, null>;
	summary: string | null;
	onRetry: () => void;
}

function CoPilotSummaryCard({
	status,
	summary,
	onRetry,
}: CoPilotSummaryCardProps) {
	return (
		<div className="pp-card p-4 md:p-5" data-testid="copilot-summary-card">
			<div className="flex items-center gap-1.5 text-[13px] font-medium text-ink-2 mb-2">
				<SparkleIcon size={12} weight="fill" />
				<span>Co-pilot summary</span>
			</div>
			{status === "ready" && summary ? (
				<div
					className="text-[13px] text-ink-2 whitespace-pre-wrap leading-relaxed"
					data-testid="copilot-summary-ready"
				>
					{summary}
				</div>
			) : status === "pending" ? (
				<div
					className="flex items-center gap-2 text-[13px] text-ink-3"
					data-testid="copilot-summary-pending"
					role="status"
					aria-live="polite"
				>
					<span
						className="inline-block h-2 w-2 rounded-full bg-ink-3 animate-pulse"
						aria-hidden="true"
					/>
					<span>Generating summary…</span>
				</div>
			) : (
				<div
					className="space-y-2 text-[13px] text-ink-3"
					data-testid="copilot-summary-failed"
				>
					<div className="flex items-start gap-1.5 text-danger">
						<WarningIcon
							size={13}
							weight="fill"
							className="mt-[2px] shrink-0"
						/>
						<span>Couldn't generate a summary for this case.</span>
					</div>
					<button
						type="button"
						onClick={onRetry}
						className="text-[12px] text-ink-2 underline underline-offset-2 hover:text-ink"
					>
						Refresh
					</button>
				</div>
			)}
		</div>
	);
}

interface PipelineTraceErrorCardProps {
	reason: string;
}

// Fallback when `cases.stage_trace` storage exists but failed to parse
// (corrupted row, schema drift). Distinct from "no trace at all" so a
// real bug doesn't silently look like an unscored case.
function PipelineTraceErrorCard({ reason }: PipelineTraceErrorCardProps) {
	return (
		<div className="pp-card p-4 md:p-5" data-testid="pipeline-trace-error">
			<div className="text-[13px] font-medium text-ink-2 mb-2">
				Pipeline trace
			</div>
			<div className="flex items-start gap-1.5 text-[13px] text-ink-3">
				<WarningIcon
					size={13}
					weight="fill"
					className="mt-[2px] shrink-0 text-danger"
				/>
				<span>
					Pipeline trace unavailable
					<span className="pp-mono text-ink-3"> ({reason})</span>
				</span>
			</div>
		</div>
	);
}

interface PipelineTraceCardProps {
	trace: StageRecord[];
}

// Vertical timeline of the 7 pipeline stages (auth → verdict). Renders one
// row per record in the order the backend returns them. Status pills
// distinguish ok / skipped / failed / short_circuited; score contribution
// and duration are surfaced inline so an analyst can see at a glance which
// stage drove the verdict and where time went.
function PipelineTraceCard({ trace }: PipelineTraceCardProps) {
	return (
		<div className="pp-card p-4 md:p-5" data-testid="pipeline-trace-card">
			<div className="text-[13px] font-medium text-ink-2 mb-3">
				Pipeline trace
			</div>
			<ol className="relative space-y-3">
				{trace.map((stage, idx) => (
					<PipelineStageRow
						key={stage.stage}
						stage={stage}
						isLast={idx === trace.length - 1}
					/>
				))}
			</ol>
		</div>
	);
}

interface PipelineStageRowProps {
	stage: StageRecord;
	isLast: boolean;
}

function PipelineStageRow({ stage, isLast }: PipelineStageRowProps) {
	const label = STAGE_LABELS[stage.stage] ?? stage.stage;
	return (
		<li
			className="relative flex items-start gap-3"
			data-testid={`pipeline-stage-${stage.stage}`}
			data-status={stage.status}
		>
			{/* Vertical connector — drawn from the icon centre down to the
			    next row. Skipped on the last row. */}
			{!isLast && (
				<span
					aria-hidden="true"
					className="absolute left-[7px] top-4 bottom-[-12px] w-px bg-line"
				/>
			)}
			<StageStatusGlyph status={stage.status} />
			<div className="flex-1 min-w-0">
				<div className="flex items-baseline justify-between gap-2">
					<span className="text-[12.5px] text-ink">{label}</span>
					<span className="pp-mono text-[13px] text-ink-3 shrink-0">
						{stage.duration_ms}ms
					</span>
				</div>
				<div className="flex items-baseline gap-2 text-[13px] text-ink-3">
					<StageStatusBadge status={stage.status} />
					{stage.score_contrib !== 0 && (
						<span className="pp-mono">
							{stage.stage === "verdict"
								? `score ${stage.score_contrib}`
								: `+${stage.score_contrib}`}
						</span>
					)}
					{stage.reason && (
						<span className="truncate" title={stage.reason}>
							{stage.reason}
						</span>
					)}
				</div>
			</div>
		</li>
	);
}

function StageStatusGlyph({ status }: { status: StageStatus }) {
	if (status === "ok") {
		return (
			<CheckCircleIcon
				size={15}
				weight="fill"
				className="mt-[1px] shrink-0 text-safe"
				aria-hidden="true"
			/>
		);
	}
	if (status === "failed") {
		return (
			<XCircleIcon
				size={15}
				weight="fill"
				className="mt-[1px] shrink-0 text-danger"
				aria-hidden="true"
			/>
		);
	}
	if (status === "short_circuited") {
		return (
			<ShieldWarningIcon
				size={15}
				weight="fill"
				className="mt-[1px] shrink-0 text-suspect"
				aria-hidden="true"
			/>
		);
	}
	return (
		<span
			aria-hidden="true"
			className="mt-[5px] shrink-0 inline-block h-[7px] w-[7px] rounded-full border border-line bg-paper"
		/>
	);
}

function StageStatusBadge({ status }: { status: StageStatus }) {
	const text =
		status === "ok"
			? "ok"
			: status === "skipped"
				? "skipped"
				: status === "failed"
					? "failed"
					: "short-circuited";
	return (
		<span className="pp-mono uppercase tracking-[0.04em] text-[10px]">
			{text}
		</span>
	);
}

/** A case stores only the message id, so look up what a person would call it. */
function LinkedEmail({ mailboxId, emailId }: { mailboxId: string; emailId: string }) {
	const { data } = useEmail(mailboxId, emailId) as { data?: Email };
	if (!data) return <span className="pp-mono text-[12px] text-ink-2 break-all">{emailId}</span>;
	return (
		<>
			<span className="block truncate text-[14px] font-medium text-ink">
				{data.subject || "(no subject)"}
			</span>
			<span className="block truncate text-[13px] text-ink-3">{data.sender}</span>
		</>
	);
}
