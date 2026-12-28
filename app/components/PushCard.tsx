// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Button } from "@cloudflare/kumo";
import { BellIcon } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useFeedback } from "~/lib/feedback";
import { currentPushEndpoint, pushSupport, enablePush, type PushSupport } from "~/lib/push";
import { queryKeys } from "~/queries/keys";
import api from "~/services/api";

const HELP: Record<Exclude<PushSupport, "ok">, string> = {
	blocked: "Notifications are blocked for this site. Allow them in your browser settings, then reload this page.",
	"needs-home-screen":
		"On iPhone and iPad, first add PhishSOC to your Home Screen: tap Share, then Add to Home Screen. Then open it from there and come back to this page.",
	unsupported: "This browser doesn't support notifications.",
};

/** Turn on notifications on this device when mail from one mailbox needs approval. */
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

	const on = !!endpoint && !!data?.endpoints.includes(endpoint);
	const toggle = async () => {
		setBusy(true);
		try {
			if (on) {
				await api.disablePush(mailboxId, endpoint);
			} else {
				setEndpoint(await enablePush(mailboxId, data!.publicKey!));
			}
		} catch (err) {
			feedback.error(err instanceof Error ? err.message : "Something went wrong.");
		} finally {
			setSupport(pushSupport());
			await queryClient.invalidateQueries({ queryKey: queryKeys.push(mailboxId) });
			setBusy(false);
		}
	};

	if (!support || !data?.publicKey) return null;
	return (
		<div className="pp-card p-4 flex flex-wrap items-center gap-3">
			<BellIcon size={16} weight="duotone" className="text-ink-3 shrink-0" />
			<div className="flex-1 min-w-[200px]">
				<div className="text-sm font-medium text-ink">Notifications on this device</div>
				<p className="text-xs text-ink-3">
					{support === "ok"
						? on
							? "On. You'll hear when an email from this mailbox needs your approval."
							: "Off. Turn them on to hear when an email from this mailbox needs your approval."
						: HELP[support]}
				</p>
			</div>
			{support === "ok" && (
				<Button variant={on ? "secondary" : "primary"} size="sm" loading={busy} disabled={busy} onClick={toggle}>
					{on ? "Turn off" : "Turn on"}
				</Button>
			)}
		</div>
	);
}
