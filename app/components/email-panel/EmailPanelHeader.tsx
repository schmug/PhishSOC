// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

interface EmailPanelHeaderProps {
	subject: string;
	messageCount: number;
	showThreadCount: boolean;
}

export default function EmailPanelHeader({
	subject,
	messageCount,
	showThreadCount,
}: EmailPanelHeaderProps) {
	return (
		<div className="px-4 pt-3 pb-3 shrink-0 md:px-6 md:pt-5 md:pb-3">
			<h2 className="text-[20px] font-semibold leading-snug text-ink break-words text-pretty">{subject}</h2>
			{showThreadCount && (
				<span className="text-[13px] text-ink-3 mt-1 block">
					{messageCount} messages in this thread
				</span>
			)}
		</div>
	);
}
