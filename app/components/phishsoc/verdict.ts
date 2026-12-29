import { parseVerdict } from "~/types";

export type Verdict = "safe" | "tag" | "quarantine" | "block" | "pending";

export type VerdictTone = "safe" | "suspect" | "danger" | "info" | "muted" | "accent";

export const VERDICT_TONE: Record<Verdict, VerdictTone> = {
	safe: "safe",
	tag: "suspect",
	quarantine: "suspect",
	block: "danger",
	pending: "muted",
};

export const VERDICT_LABEL: Record<Verdict, string> = {
	safe: "Safe",
	tag: "Tagged",
	quarantine: "Quarantined",
	block: "Blocked",
	pending: "Pending",
};

// Cases use status strings (open, closed-tp, closed-fp, closed-dup) rather
// than verdict per email. Map them here so we keep the visual language
// consistent across both surfaces.
export function statusTone(status: string): VerdictTone {
	switch (status) {
		case "open": return "danger";
		case "closed-tp": return "danger";
		case "closed-fp": return "muted";
		case "closed-dup": return "muted";
		default: return "muted";
	}
}

export function statusLabel(status: string): string {
	switch (status) {
		case "open": return "Open";
		case "closed-tp": return "True positive";
		case "closed-fp": return "False positive";
		case "closed-dup": return "Duplicate";
		default: return status;
	}
}

// Returns the Tailwind text-color utility for a numeric score on a 0–100
// scale (≥80 danger, ≥70 suspect, ≥60 muted suspect, else neutral). Mirrors
// the threshold table in the design handoff.
export function scoreToneClass(score: number): string {
	if (score >= 80) return "text-danger";
	if (score >= 70) return "text-suspect";
	if (score >= 60) return "text-suspect/70";
	return "text-ink-3";
}

/**
 * Maps a security pipeline `verdict.action` to the tone + label used in the
 * email-list pill. Returns null for `allow` (the row stays clean — no pill)
 * and for unknown actions. `scanFailed` mail that nothing has flagged since
 * says so instead of claiming the message looked suspicious.
 */
export function verdictActionToPill(
	action: string | null | undefined,
	scanFailed = false,
): { tone: VerdictTone; label: string } | null {
	switch (action) {
		case "block":
			return { tone: "danger", label: "Blocked" };
		case "quarantine":
			return { tone: "danger", label: "Quarantined" };
		case "tag":
			return { tone: "suspect", label: scanFailed ? "Not scanned" : "Suspicious" };
		default:
			return null;
	}
}

/** True when the pipeline tagged, quarantined or blocked this mail. */
export function isFlaggedMail(rawVerdict: string | null | undefined): boolean {
	return verdictActionToPill(parseVerdict(rawVerdict)?.action) !== null;
}

/** Bar colour per verdict category, so a mix chart reads without its labels. */
export const VERDICT_BAR = {
	safe: "bg-safe",
	suspicious: "bg-suspect",
	phishing: "bg-danger",
	spam: "bg-ink-4",
	bec: "bg-danger",
} as const;

/** The scan failed and nothing has flagged the message since. */
export function isUnscannedMail(rawVerdict: string | null | undefined): boolean {
	const verdict = parseVerdict(rawVerdict);
	return verdict?.scan_failed === true && verdict.action === "tag";
}
