// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { Dialog as BaseDialog } from "@base-ui/react/dialog";
import { Badge } from "@cloudflare/kumo";
import { CopyIcon, LinkIcon, ShieldWarningIcon, XIcon } from "@phosphor-icons/react";
import type { ReactNode } from "react";
import { useBackLayer } from "~/hooks/useBackLayer";
import { useFeedback } from "~/lib/feedback";
import { useEmailUrls } from "~/queries/emails";
import type { EmailUrl } from "~/types";

interface SafeLinkInspectorProps {
	/** The raw href from the clicked anchor tag. */
	href: string;
	emailId: string;
	mailboxId: string;
	/** The message itself was flagged, so its links are suspect whatever the scan says. */
	isFlagged?: boolean;
	onClose: () => void;
}

function safeHostname(url: string): string | null {
	try {
		return new URL(url).hostname || null;
	} catch {
		return null;
	}
}

type LinkTone = "bad" | "warn" | "ok" | "unknown";

function toneOf(verdict: string | null | undefined): LinkTone {
	const v = verdict?.toLowerCase() ?? "";
	if (/phish|malicious|block/.test(v)) return "bad";
	if (/suspicious|suspect/.test(v)) return "warn";
	if (/clean|safe|allow/.test(v)) return "ok";
	return "unknown";
}

const TONE_UI: Record<LinkTone, { box: string; text: string; headline: string }> = {
	bad: {
		box: "border-danger/45 bg-danger-tint",
		text: "text-danger",
		headline: "Do not open this link",
	},
	warn: {
		box: "border-suspect/45 bg-suspect-tint",
		text: "text-suspect",
		headline: "Be careful with this link",
	},
	ok: { box: "border-line bg-paper-2", text: "text-safe", headline: "The scan found nothing bad" },
	unknown: { box: "border-line bg-paper-2", text: "text-ink-2", headline: "This link has not been scanned" },
};

/** Breaks a link so nothing it is pasted into can open it. */
function defang(url: string): string {
	return url.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
}

/**
 * Where a clicked link goes. Links in mail never open, so this is the whole
 * answer: the real host first and large, then the scan, then the raw address.
 */
export default function SafeLinkInspector({
	href,
	emailId,
	mailboxId,
	isFlagged = false,
	onClose,
}: SafeLinkInspectorProps) {
	const { data, isLoading } = useEmailUrls(mailboxId, emailId);
	const feedback = useFeedback();
	useBackLayer(true, onClose);

	const urlData = data?.urls.find((u) => {
		try {
			// Normalise both sides before comparing so trailing slashes and
			// minor encoding differences don't produce false misses.
			return new URL(u.url).href === new URL(href).href;
		} catch {
			return u.url === href;
		}
	}) as EmailUrl | undefined;

	const scanned = urlData?.is_homograph ? "bad" : toneOf(urlData?.verdict);
	const tone: LinkTone = isFlagged && scanned !== "bad" ? "warn" : scanned;
	const ui = TONE_UI[tone];

	const startHost = safeHostname(href);
	const finalUrl =
		urlData?.resolved_url && urlData.resolved_url !== urlData.url ? urlData.resolved_url : null;
	const endHost = finalUrl ? safeHostname(finalUrl) : null;
	const host = endHost ?? startHost;

	return (
		<BaseDialog.Root open onOpenChange={(open) => !open && onClose()}>
			<BaseDialog.Portal>
				<BaseDialog.Backdrop className="fixed inset-0 z-40 bg-black/55 pp-fade-in" />
				<BaseDialog.Popup className="fixed z-50 flex flex-col overflow-y-auto border border-line bg-raised text-ink shadow-[var(--shadow-pop)] outline-none pp-rise max-md:inset-x-0 max-md:bottom-0 max-md:max-h-[85dvh] max-md:rounded-t-2xl max-md:pp-safe-b md:left-1/2 md:top-[18vh] md:max-h-[70vh] md:w-[520px] md:-ml-[260px] md:rounded-xl">
					<div className="flex h-13 shrink-0 items-center justify-between pl-5 pr-1.5">
						<BaseDialog.Title className="text-[14px] font-medium text-ink-2">
							Link inspector
						</BaseDialog.Title>
						<BaseDialog.Close
							aria-label="Close link inspector"
							className="flex h-11 w-11 items-center justify-center rounded-md text-ink-3 transition-colors hover:bg-paper-3 hover:text-ink"
						>
							<XIcon size={18} />
						</BaseDialog.Close>
					</div>

					<div className="space-y-4 px-5 pb-5">
						<div className={`rounded-lg border px-4 py-3.5 ${ui.box}`}>
							<div className={`flex items-center gap-2 text-[14px] font-semibold ${ui.text}`}>
								{tone === "bad" || tone === "warn" ? (
									<ShieldWarningIcon size={18} weight="fill" />
								) : (
									<LinkIcon size={18} />
								)}
								{isLoading ? "Checking the scan…" : ui.headline}
							</div>
							<div className="mt-2 text-[13px] text-ink-2">It goes to</div>
							<div
								className="break-all text-[22px] font-semibold leading-tight text-ink"
								data-testid="link-host"
							>
								{host ?? "an address that can't be read"}
							</div>
							{endHost && startHost && endHost !== startHost && (
								<div className="mt-1.5 text-[13px] text-ink-2">
									The link says <span className="break-all font-medium text-ink">{startHost}</span>,
									then redirects.
								</div>
							)}
						</div>

						{(urlData?.verdict || urlData?.is_homograph || urlData?.is_shortener) && (
							<div className="flex flex-wrap items-center gap-2">
								{urlData.verdict && (
									<Badge
										variant={
											scanned === "bad" ? "destructive" : scanned === "ok" ? "success" : "secondary"
										}
									>
										Scan: {urlData.verdict}
									</Badge>
								)}
								{!!urlData.is_homograph && <Badge variant="destructive">Lookalike letters</Badge>}
								{!!urlData.is_shortener && <Badge variant="secondary">Link shortener</Badge>}
							</div>
						)}

						{urlData?.page_title && <Field label="Page title">{urlData.page_title}</Field>}
						{finalUrl && (
							<Field label="Ends at" mono>
								{finalUrl}
							</Field>
						)}
						<Field label="Full address" mono>
							{href}
						</Field>

						<div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3.5">
							<p className="max-w-[260px] text-[13px] leading-snug text-ink-3">
								Links in mail never open from here.
							</p>
							<button
								type="button"
								onClick={() => {
									navigator.clipboard
										.writeText(defang(href))
										.then(() => feedback.success("Copied with the dots broken, so it can't open."))
										.catch(() => feedback.error("Couldn't copy the link."));
								}}
								className="flex h-11 items-center gap-2 rounded-md border border-line px-3 text-[13px] font-medium text-ink transition-colors hover:border-line-strong hover:bg-paper-2 md:h-9"
							>
								<CopyIcon size={16} />
								Copy defused link
							</button>
						</div>
					</div>
				</BaseDialog.Popup>
			</BaseDialog.Portal>
		</BaseDialog.Root>
	);
}

function Field({ label, mono, children }: { label: string; mono?: boolean; children: ReactNode }) {
	return (
		<div>
			<div className="mb-1 text-[12px] font-medium text-ink-3">{label}</div>
			<div
				className={`max-h-32 overflow-y-auto break-all text-ink ${mono ? "pp-mono rounded-md bg-paper-2 p-2.5 text-[12px]" : "text-[14px]"}`}
			>
				{children}
			</div>
		</div>
	);
}
