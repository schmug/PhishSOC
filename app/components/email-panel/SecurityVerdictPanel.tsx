// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import {
	CaretDownIcon,
	CaretUpIcon,
	FingerprintIcon,
	PaperPlaneTiltIcon,
	PauseCircleIcon,
	ProhibitIcon,
	ShieldCheckIcon,
	ShieldWarningIcon,
	WarningCircleIcon,
} from "@phosphor-icons/react";
import { type ReactNode, useState } from "react";
import { isUnscannedMail } from "~/components/phishsoc/verdict";
import { parseStageTrace, STAGE_LABELS, type StageRecord } from "~/lib/stage-trace";
import { type Email, parseSendRisk, parseVerdict, type RelayStatus } from "~/types";

/**
 * Renders the security pipeline's verdict for an email: action, score, auth
 * chips (SPF/DKIM/DMARC), classifier label, and a collapsible signals list
 * plus provenance (per-stage score contributions from `stage_trace`, auth
 * results source). The card renders for every verdict, allow included; only
 * mail the pipeline never scored (sent mail, drafts) shows no card. The
 * inline-gateway relay badge renders independently of the verdict card (#581).
 */
export default function SecurityVerdictPanel({
	email,
	inset = true,
	banner = false,
	actions,
}: {
	email: Email;
	/** Span the reading pane, with a headline that stays in view while scrolling. */
	banner?: boolean;
	/** What to do about flagged mail. Shown under the explanation. */
	actions?: ReactNode;
	/** Pad to the panel edge (SingleMessageView). ThreadMessage passes false
	 * because its message body is already padded. */
	inset?: boolean;
}) {
	const pad = inset ? "px-4 md:px-6 pt-3" : "pb-3";
	return (
		<>
			<VerdictCard email={email} pad={pad} banner={banner} actions={actions} />
			<BlockedByRuleBadge raw={email.blocked_by_rule} pad={pad} />
			<RelayStatusBadge status={email.relay_status} pad={pad} />
			<SendRiskBadge raw={email.send_risk} pad={pad} />
		</>
	);
}

/** Sender-blocklist `spam` rule that filed this message (spec
 *  2026-09-27-sender-blocklist). Rendered outside the verdict card so it is
 *  visible without expanding the card. */
function BlockedByRuleBadge({ raw, pad }: { raw: string | null | undefined; pad: string }) {
	if (!raw) return null;
	let rule: { match?: unknown; tier?: unknown };
	try {
		rule = JSON.parse(raw) as { match?: unknown; tier?: unknown };
	} catch {
		return null;
	}
	if (typeof rule.match !== "string" || typeof rule.tier !== "string") return null;
	return (
		<div className={pad}>
			<div className="rounded-lg border border-line bg-paper-2 px-3 py-2 text-xs text-ink-2">
				{`Blocked by rule: ${rule.match} (${rule.tier})`}
			</div>
		</div>
	);
}

function VerdictCard({
	email,
	pad,
	banner,
	actions,
}: { email: Email; pad: string; banner: boolean; actions?: ReactNode }) {
	const verdict = parseVerdict(email.security_verdict);
	const [expanded, setExpanded] = useState(false);

	if (!verdict) return null;
	const trace = parseStageTrace(email.stage_trace);

	// Once the deep scan has flagged the message, that result is shown instead.
	const notScanned = isUnscannedMail(email.security_verdict);
	const { flagged, boxClass, toneClass, icon, headline, outcome } = ui(
		verdict.action,
		verdict.classification.label,
	);
	const triageTag =
		verdict.triage === "hard_allow"
			? "allowlist fast-path"
			: verdict.triage === "hard_block"
				? "triage hard-block"
				: verdict.triage === "attachment_block"
					? "blocked attachment type"
					: null;

	const contentId = `security-verdict-content-${email.id}`;

	const isBanner = banner && flagged;
	const gutter = isBanner ? "pr-4 pl-[46px] md:pr-6 md:pl-[54px]" : "pr-3.5 pl-[42px]";

	const summary = (
		<button
			type="button"
			className={`flex w-full items-start gap-2.5 text-left ${isBanner ? "px-4 md:px-6" : "rounded-lg px-3.5"} ${flagged ? "py-2.5" : "py-2"}`}
			onClick={() => setExpanded((e) => !e)}
			aria-expanded={expanded}
			aria-controls={contentId}
		>
			<span className={`mt-px shrink-0 ${toneClass}`}>{icon}</span>
			<span className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
				<span
					className={flagged ? `text-[16px] font-semibold leading-tight ${toneClass}` : "text-[13px] text-ink-2"}
				>
					{notScanned ? "Not scanned" : headline}
				</span>
				{triageTag && <span className="text-[12px] text-ink-3">{triageTag}</span>}
				{!notScanned && (
					<span className="flex items-baseline gap-2.5 text-[12px] text-ink-3 tabular-nums">
						{outcome && <span className="font-medium text-ink-2">{outcome}</span>}
						<span>score {verdict.score}/100</span>
						<ConfidenceChip confidence={verdict.confidence} />
					</span>
				)}
			</span>
			<span className="mt-0.5 shrink-0 text-ink-3">
				{expanded ? <CaretUpIcon size={16} /> : <CaretDownIcon size={16} />}
			</span>
		</button>
	);
	const details = (
		<>
			{/* A warning has to say why without a tap. Allowed mail keeps its
			    reason folded away. */}
			{flagged && (
				<div className={`pb-3 text-[14px] leading-normal text-ink ${gutter}`}>
					<div className="max-w-[720px]">{verdict.explanation}</div>
					{actions && <div className="mt-3 flex flex-wrap gap-2">{actions}</div>}
				</div>
			)}
			{expanded && (
				<div
					id={contentId}
					className={`space-y-3 pb-3.5 ${gutter} ${flagged ? "" : "pt-0.5"}`}
				>
					{!flagged && <div className="text-ink">{verdict.explanation}</div>}

					{!verdict.scan_failed && (
						<div className="flex flex-wrap gap-1.5">
							<AuthChip label="SPF" value={verdict.auth.spf} />
							<AuthChip label="DKIM" value={verdict.auth.dkim} />
							<AuthChip label="DMARC" value={verdict.auth.dmarc} />
							<ClassifierChip
								label={verdict.classification.label}
								confidence={verdict.classification.confidence}
							/>
						</div>
					)}

					{verdict.classification.reasoning && (
						<div className="text-[13px] text-ink-2">
							Classifier: "{verdict.classification.reasoning}"
						</div>
					)}

					{verdict.auth.authservId && (
						<div className="text-xs text-ink-3">
							Auth results from {verdict.auth.authservId}
							{verdict.auth.trusted === true
								? " (trusted)"
								: verdict.auth.trusted === false
									? " (untrusted)"
									: ""}
						</div>
					)}

					{verdict.signals.length > 0 && (
						<div>
							<div className="text-xs font-medium text-ink-3 mb-1">
								Contributing signals
							</div>
							<ul className="text-xs text-ink list-disc ml-4 space-y-0.5">
								{verdict.signals.map((s, i) => (
									<li key={i}>{s}</li>
								))}
							</ul>
						</div>
					)}

					{trace && <ProvenanceList trace={trace} />}
				</div>
			)}
		</>
	);

	if (isBanner) {
		return (
			<>
				<div className={`sticky top-0 z-10 border-y text-sm ${boxClass} border-b-transparent`}>{summary}</div>
				<div className={`-mt-px border-b text-sm ${boxClass}`}>{details}</div>
			</>
		);
	}
	return (
		<div className={pad}>
			<div className={`rounded-lg border text-sm ${boxClass}`}>
				{summary}
				{details}
			</div>
		</div>
	);
}

/** Per-stage score contributions — where the verdict's score came from. */
function ProvenanceList({ trace }: { trace: StageRecord[] }) {
	return (
		<div>
			<div className="text-xs font-medium text-ink-3 mb-1">Provenance</div>
			<ul className="text-xs space-y-0.5" data-testid="verdict-provenance">
				{trace.map((s) => (
					<li
						key={s.stage}
						className="flex items-baseline gap-2"
						data-stage={s.stage}
						data-testid={`provenance-${s.stage}`}
					>
						<span className="text-ink w-28 md:w-32 shrink-0">
							{STAGE_LABELS[s.stage] ?? s.stage}
						</span>
						<span className="pp-mono text-ink-3 w-16 shrink-0">
							{s.stage === "verdict"
								? `score ${s.score_contrib}`
								: s.score_contrib > 0
									? `+${s.score_contrib}`
									: s.score_contrib < 0
										? `−${-s.score_contrib}`
										: "0"}
						</span>
						{s.status !== "ok" && (
							<span className="text-suspect shrink-0">{s.status.replace("_", " ")}</span>
						)}
						{s.reason && (
							<span className="text-ink-3 truncate" title={s.reason}>
								{s.reason}
							</span>
						)}
					</li>
				))}
			</ul>
		</div>
	);
}

/** Says what the mail is. What the pipeline did about it comes second. */
function flaggedHeadline(label: string, isSure: boolean): string {
	switch (label) {
		case "phishing":
			return isSure ? "This is likely phishing" : "This could be phishing";
		case "bec":
			return isSure ? "This is likely an impersonation scam" : "This could be an impersonation scam";
		case "spam":
			return "This looks like spam";
		default:
			return "Be careful with this message";
	}
}

function ui(action: string, label: string) {
	const danger = {
		flagged: true,
		boxClass: "border-danger/45 bg-danger-tint",
		toneClass: "text-danger",
		icon: <ShieldWarningIcon size={20} weight="fill" />,
		headline: flaggedHeadline(label, true),
	};
	const quiet = {
		flagged: false,
		boxClass: "border-line bg-transparent",
		toneClass: "text-ink-3",
		icon: <ShieldCheckIcon size={18} />,
		outcome: null,
	};
	switch (action) {
		case "block":
			return { ...danger, outcome: "Blocked" };
		case "quarantine":
			return { ...danger, outcome: "Quarantined" };
		case "tag":
			return {
				...danger,
				boxClass: "border-suspect/45 bg-suspect-tint",
				toneClass: "text-suspect",
				headline: flaggedHeadline(label, false),
				outcome: "Flagged",
			};
		case "allow":
			return { ...quiet, toneClass: "text-safe", headline: "Allowed by security pipeline" };
		default:
			return { ...quiet, headline: "Security verdict" };
	}
}

const RELAY_UI: Record<RelayStatus, { colorClass: string; icon: ReactNode; title: string }> = {
	relayed: {
		colorClass: "text-safe",
		icon: <PaperPlaneTiltIcon size={14} />,
		title: "Relayed to the backend mail server",
	},
	held: {
		colorClass: "text-suspect",
		icon: <PauseCircleIcon size={14} />,
		title: "Held in PhishSOC; not relayed to the backend",
	},
	dropped: {
		colorClass: "text-danger",
		icon: <ProhibitIcon size={14} />,
		title: "Dropped by the domain relay policy; not relayed to the backend",
	},
	failed: {
		colorClass: "text-danger",
		icon: <WarningCircleIcon size={14} />,
		title: "Relay to the backend failed permanently; the copy here was kept",
	},
};

/** Inline-gateway relay outcome (#581). Renders nothing for NULL or an
 * unrecognised value: NULL means the domain has no relay policy. */
function RelayStatusBadge({ status, pad }: { status?: RelayStatus | null; pad: string }) {
	const cfg = status ? RELAY_UI[status] : undefined;
	if (!status || !cfg) return null;
	return (
		<div className={pad}>
			<span
				className="inline-flex items-center gap-1 text-xs rounded border border-line px-1.5 py-0.5 bg-raised"
				title={cfg.title}
				data-testid="relay-status-badge"
			>
				<span className={cfg.colorClass}>{cfg.icon}</span>
				<span className="text-ink-3">gateway relay</span>
				<span className={`font-medium ${cfg.colorClass}`}>{status}</span>
			</span>
		</div>
	);
}

const SEND_TIER_UI = {
	0: { colorClass: "text-ink-3", label: "no step-up needed" },
	1: { colorClass: "text-suspect", label: "tier 1" },
	2: { colorClass: "text-danger", label: "tier 2" },
} as const;

/** Outbound send-risk gate decision recorded on sent mail. Renders nothing
 * for inbound mail or sends that predate the send_risk column. */
function SendRiskBadge({ raw, pad }: { raw?: string | null; pad: string }) {
	const record = parseSendRisk(raw);
	if (!record) return null;
	const cfg = SEND_TIER_UI[record.tier] ?? SEND_TIER_UI[0];
	return (
		<div className={pad} data-testid="send-risk-badge">
			<span className="inline-flex items-center gap-1 text-xs rounded border border-line px-1.5 py-0.5 bg-raised">
				<span className="text-ink-3">send risk</span>
				<span className={`font-medium ${cfg.colorClass}`}>{cfg.label}</span>
				{record.confirmed && (
					<span className="inline-flex items-center gap-0.5 text-safe" title="Step-up confirmation was verified for this send">
						<FingerprintIcon size={12} /> verified
					</span>
				)}
			</span>
			{record.approval && (
				<div className="mt-1 text-xs text-ink-3">
					Written by an MCP client. Approved by {record.approval.approved_by} on{" "}
					{new Date(record.approval.approved_at).toLocaleString()}.
				</div>
			)}
			{record.reasons.length > 0 && (
				<ul className="mt-1 text-xs text-ink-3 list-disc ml-4 space-y-0.5">
					{record.reasons.map((r, i) => (
						<li key={i}>{r}</li>
					))}
				</ul>
			)}
		</div>
	);
}

function AuthChip({ label, value }: { label: string; value: string }) {
	const color =
		value === "pass"
			? "text-safe"
			: value === "fail" || value === "softfail"
				? "text-danger"
				: "text-ink-3";
	return (
		<span className="text-xs rounded border border-line px-1.5 py-0.5 bg-raised">
			<span className="text-ink-3">{label} </span>
			<span className={`font-medium ${color}`}>{value}</span>
		</span>
	);
}

/** Aggregate pipeline confidence chip. Renders "—" when confidence is absent
 * (pre-#105 persisted verdicts) so operators can distinguish "unknown" from
 * "genuinely zero confidence". */
function ConfidenceChip({ confidence }: { confidence?: number }) {
	return (
		<span
			className="whitespace-nowrap"
			title="Aggregate pipeline confidence"
			data-testid="verdict-confidence-chip"
		>
			confidence{" "}
			<span className="font-medium text-ink-2">
				{confidence != null ? `${Math.round(confidence * 100)}%` : "—"}
			</span>
		</span>
	);
}

function ClassifierChip({
	label,
	confidence,
}: {
	label: string;
	confidence: number;
}) {
	const color =
		label === "phishing" || label === "bec"
			? "text-danger"
			: label === "suspicious" || label === "error"
				? "text-suspect"
				: label === "spam"
					? "text-ink-3"
					: "text-safe";
	return (
		<span className="text-xs rounded border border-line px-1.5 py-0.5 bg-raised">
			<span className="text-ink-3">LLM </span>
			<span className={`font-medium ${color}`}>{label}</span>
			<span className="text-ink-3"> ({Math.round(confidence * 100)}%)</span>
		</span>
	);
}
