// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Dialog } from "@cloudflare/kumo";

const GROUPS: Array<{ title: string; keys: Array<[string, string]> }> = [
	{
		title: "Mail list",
		keys: [
			["j  k", "Next, previous"],
			["Enter", "Open"],
			["e", "Archive"],
			["#", "Move to Trash"],
			["u", "Read or unread"],
			["s", "Star"],
		],
	},
	{
		title: "Open message",
		keys: [
			["r", "Reply"],
			["a", "Reply all"],
			["f", "Forward"],
			["Esc", "Close"],
		],
	},
	{
		title: "Anywhere",
		keys: [
			["/", "Search or go to"],
			["c", "New message (on a mail page)"],
			["?", "This list"],
		],
	},
];

export default function ShortcutsDialog({
	open,
	onOpenChange,
}: { open: boolean; onOpenChange: (open: boolean) => void }) {
	return (
		<Dialog.Root open={open} onOpenChange={onOpenChange}>
			<Dialog size="lg" className="p-6">
				<Dialog.Title className="mb-4 text-[17px] font-semibold">Keyboard shortcuts</Dialog.Title>
				<div className="grid gap-x-10 gap-y-5 sm:grid-cols-2">
					{GROUPS.map((g) => (
						<section key={g.title}>
							<h3 className="mb-1.5 text-[13px] font-medium text-ink-3">{g.title}</h3>
							<dl>
								{g.keys.map(([key, what]) => (
									<div key={key} className="flex h-8 items-center justify-between gap-4 text-[14px]">
										<dt className="text-ink">{what}</dt>
										<dd className="flex gap-1">
											{key.split(/\s+/).map((k) => (
												<kbd
													key={k}
													className="min-w-6 rounded border border-line-strong bg-paper-2 px-1.5 py-0.5 text-center font-sans text-[12px] text-ink-2"
												>
													{k}
												</kbd>
											))}
										</dd>
									</div>
								))}
							</dl>
						</section>
					))}
				</div>
			</Dialog>
		</Dialog.Root>
	);
}
