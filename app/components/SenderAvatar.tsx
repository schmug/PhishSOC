// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { ShieldWarningIcon } from "@phosphor-icons/react";
import type { VerdictTone } from "~/components/phishsoc/verdict";

interface SenderAvatarProps {
	sender: string;
	/** Set for flagged mail: a warning shield replaces the letter. */
	flagged?: VerdictTone | null;
	size?: "sm" | "md";
}

// A stable tint per sender address, so the eye can group a list by sender.
function hueFor(sender: string): number {
	let h = 0;
	for (let i = 0; i < sender.length; i++) h = (h * 31 + sender.charCodeAt(i)) | 0;
	return Math.abs(h) % 360;
}

export default function SenderAvatar({ sender, flagged, size = "md" }: SenderAvatarProps) {
	const box = size === "sm" ? "h-8 w-8 text-[13px]" : "h-10 w-10 text-[15px]";
	if (flagged) {
		return (
			<span
				aria-hidden
				className={`flex shrink-0 items-center justify-center rounded-full ${box} ${
					flagged === "danger" ? "bg-danger-tint text-danger" : "bg-suspect-tint text-suspect"
				}`}
			>
				<ShieldWarningIcon size={size === "sm" ? 17 : 21} weight="fill" />
			</span>
		);
	}
	return (
		<span
			aria-hidden
			className={`pp-avatar flex shrink-0 select-none items-center justify-center rounded-full font-semibold ${box}`}
			style={{ ["--avatar-hue" as string]: hueFor(sender.toLowerCase()) }}
		>
			{(sender.match(/[a-z0-9]/i)?.[0] ?? "?").toUpperCase()}
		</span>
	);
}
