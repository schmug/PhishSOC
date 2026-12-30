// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import type { AgentAction, FollowUpItem } from "shared/follow-up";
import { getFolderDisplayName } from "shared/folders";
import { intentLabel } from "shared/intent";

const HOUR_MS = 60 * 60 * 1000;

/** 9 AM local time, `days` from now. */
export function morningIn(days: number, now = new Date()): Date {
	return new Date(now.getFullYear(), now.getMonth(), now.getDate() + days, 9);
}

export function reminderChoices(now = new Date()): Array<{ label: string; at: Date }> {
	const laterToday = new Date(now.getTime() + 3 * HOUR_MS);
	return [
		...(laterToday.getDate() === now.getDate() ? [{ label: "In 3 hours", at: laterToday }] : []),
		{ label: "Tomorrow", at: morningIn(1, now) },
		{ label: "Next Monday", at: morningIn((8 - now.getDay()) % 7 || 7, now) },
	];
}

export function formatDue(iso: string, now = new Date()): string {
	const d = new Date(iso);
	const time = d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
	if (d.toDateString() === now.toDateString()) return `today, ${time}`;
	return `${d.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" })}, ${time}`;
}

export function reasonText(item: FollowUpItem): string {
	switch (item.reason) {
		case "replied":
			return "They replied";
		case "asked":
			return intentLabel(item.intent) ?? "New message";
		case "due":
			return "Reminder due";
		case "no_reply":
			return "No reply yet";
		case "flagged":
			return "To do";
		case "scheduled":
			return `Back ${item.due_at ? formatDue(item.due_at) : "later"}`;
		case "waiting":
			return item.due_at ? `Waiting until ${formatDue(item.due_at)}` : "Waiting for them";
	}
}

export type TaggedAction = AgentAction & { mailbox: string };

/** Agents mark mail read by the dozen, so neighbours that say the same thing share a line. */
export function groupActions(actions: TaggedAction[]): TaggedAction[][] {
	const groups: TaggedAction[][] = [];
	for (const a of actions) {
		const last = groups.at(-1);
		const p = last?.[0];
		const same =
			p &&
			(a.action === "mark" || a.action === "move") &&
			p.action === a.action &&
			p.detail === a.detail &&
			p.actor === a.actor &&
			p.undone === a.undone;
		if (same) last.push(a);
		else groups.push([a]);
	}
	return groups;
}

const FOLLOW_UP_TEXT: Record<string, string> = {
	todo: "Added to Today:",
	waiting: "Set to waiting:",
	done: "Marked done:",
};

export function actionText(group: TaggedAction[]): string {
	const [a] = group;
	const what = group.length > 1 ? `${group.length} emails` : a.subject || "(no subject)";
	switch (a.action) {
		case "draft":
			return `Wrote a draft: ${what}`;
		case "move":
			return `Moved to ${getFolderDisplayName(a.detail ?? "")}: ${what}`;
		case "mark":
			return `Marked ${a.detail}: ${what}`;
		case "delete":
			return `Deleted: ${what}`;
		case "send":
			return `Sent: ${what}`;
		case "follow_up":
			return `${FOLLOW_UP_TEXT[a.detail ?? ""] ?? "Changed:"} ${what}`;
	}
}
