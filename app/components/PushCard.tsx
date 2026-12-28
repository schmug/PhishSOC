// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Button, Switch } from "@cloudflare/kumo";
import { BellIcon } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useFeedback } from "~/lib/feedback";
import { currentPushEndpoint, enablePush, enablePushForAll, pushSupport, type PushSupport } from "~/lib/push";
import { queryKeys } from "~/queries/keys";
import { useMailboxes } from "~/queries/mailboxes";
import api from "~/services/api";

const HELP: Record<Exclude<PushSupport, "ok">, string> = {
	blocked: "Notifications are blocked for this site. Allow them in your browser settings, then reload this page.",
	"needs-home-screen":
		"On iPhone and iPad, first add PhishSOC to your Home Screen: tap Share, then Add to Home Screen. Then open it from there and come back to this page.",
	unsupported: "This browser doesn't support notifications.",
};

/** Turn on notifications on this device: new mail, and emails that need approval. */
export function PushCard({ mailboxId }: { mailboxId: string }) {
	const feedback = useFeedback();
	const queryClient = useQueryClient();
	// Read in an effect: the server render doesn't know the device.
	const [support, setSupport] = useState<PushSupport | null>(null);
	const [endpoint, setEndpoint] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);
	const { data } = useQuery({
		queryKey: queryKeys.push(mailboxId),
		queryFn: () => api.getPush(mailboxId),
		enabled: !!mailboxId,
	});

	useEffect(() => {
		setSupport(pushSupport());
		currentPushEndpoint().then(setEndpoint, () => {});
	}, []);

	const run = async (change: () => Promise<void>) => {
		setBusy(true);
		try {
			await change();
		} catch (err) {
			feedback.error(err instanceof Error ? err.message : "Something went wrong.");
		} finally {
			setSupport(pushSupport());
			await queryClient.invalidateQueries({ queryKey: ["push"] });
			setBusy(false);
		}
	};

	if (!support || !data?.publicKey) return null;
	const publicKey = data.publicKey;
	const on = !!endpoint && data.endpoints.includes(endpoint);
	const newMail = on && data.newMail.includes(endpoint);

	const turnOn = () => run(async () => setEndpoint(await enablePush(mailboxId, publicKey, { newMail: true })));
	const setNewMail = (checked: boolean) =>
		run(async () => setEndpoint(await enablePush(mailboxId, publicKey, { newMail: checked, quiet: true })));
	const turnOff = () => run(async () => void (await api.disablePush(mailboxId, endpoint!)));
	const turnOnAll = (all: string[]) =>
		run(async () => {
			const { endpoint: current, failed } = await enablePushForAll(all, publicKey);
			setEndpoint(current);
			if (failed.length > 0) throw new Error(`Notifications didn't turn on for ${failed.join(", ")}. Try again.`);
			feedback.success(`Notifications are on for all ${all.length} mailboxes.`);
		});

	return (
		<div className="pp-card p-4 space-y-3">
			<div className="flex flex-wrap items-center gap-3">
				<BellIcon size={16} weight="duotone" className="text-ink-3 shrink-0" />
				<div className="flex-1 min-w-[200px]">
					<div className="text-sm font-medium text-ink">Notifications on this device</div>
					<p className="text-xs text-ink-3">
						{support !== "ok"
							? HELP[support]
							: on
								? "On. You'll hear when an email from this mailbox needs your approval."
								: "Off. Turn them on to hear about new mail in this mailbox, and emails from it that need your approval."}
					</p>
				</div>
				{support === "ok" && (
					<Button
						variant={on ? "secondary" : "primary"}
						size="sm"
						loading={busy}
						disabled={busy}
						onClick={on ? turnOff : turnOn}
					>
						{on ? "Turn off" : "Turn on"}
					</Button>
				)}
			</div>
			{support === "ok" && on && (
				<div className="flex flex-wrap items-center justify-between gap-3 pl-7">
					<Switch label="New mail in the inbox" checked={newMail} disabled={busy} onCheckedChange={setNewMail} />
					<AllMailboxesButton disabled={busy} onClick={turnOnAll} />
				</div>
			)}
		</div>
	);
}

function AllMailboxesButton({ disabled, onClick }: { disabled: boolean; onClick: (mailboxIds: string[]) => void }) {
	const { data: mailboxes } = useMailboxes();
	// Sidecar mailboxes have no inbox here.
	const all = (mailboxes ?? []).filter((m) => !m.sidecar).map((m) => m.id);
	if (all.length < 2) return null;
	return (
		<Button variant="secondary" size="sm" disabled={disabled} onClick={() => onClick(all)}>
			Turn on new mail for all {all.length} mailboxes
		</Button>
	);
}
