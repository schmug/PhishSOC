// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import {
	ArrowRightIcon,
	KeyboardIcon,
	MagnifyingGlassIcon,
	MoonIcon,
	SparkleIcon,
	SunIcon,
	ListChecksIcon,
	TrayIcon,
} from "@phosphor-icons/react";
import { type FormEvent, type KeyboardEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { getFolderDisplayName } from "shared/folders";
import { FolderIcon } from "~/components/phishsoc/folder-icon";
import { useUIStore } from "~/hooks/useUIStore";
import type { Folder, Mailbox } from "~/types";

interface Command {
	id: string;
	label: string;
	/** Shown dimmed after the label. */
	hint?: string;
	icon?: ReactNode;
	/** Extra words that should find it. */
	also?: string;
	run: () => void;
}

interface CommandBarProps {
	mailboxId: string | undefined;
	mailboxes: Mailbox[] | undefined;
	folders: Folder[] | undefined;
	onShowShortcuts: () => void;
}

const MAX_SHOWN = 8;

/**
 * The search field, and the fastest way around the app: Ctrl K, a few letters,
 * Enter. Mail search is always the first answer, so plain searching still works
 * without looking at the list.
 */
export default function CommandBar({
	mailboxId,
	mailboxes,
	folders,
	onShowShortcuts,
}: CommandBarProps) {
	const navigate = useNavigate();
	const { theme, toggleTheme, openAgentPanel } = useUIStore();
	const inputRef = useRef<HTMLInputElement>(null);
	const [query, setQuery] = useState("");
	const [isOpen, setIsOpen] = useState(false);
	const [active, setActive] = useState(-1);
	const [keysLabel, setKeysLabel] = useState("Ctrl K");

	useEffect(() => {
		if (/Mac|iPhone|iPad/.test(navigator.platform)) setKeysLabel("⌘K");
		const onKey = (e: globalThis.KeyboardEvent) => {
			const isSlash =
				e.key === "/" &&
				!e.ctrlKey &&
				!e.metaKey &&
				!e.altKey &&
				!(e.target as HTMLElement).closest?.("input, textarea, select, [contenteditable='true']");
			if (isSlash || ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k")) {
				e.preventDefault();
				inputRef.current?.focus();
				inputRef.current?.select();
			}
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, []);

	const q = query.trim();
	const go = (to: string) => () => navigate(to);
	const search = () =>
		navigate(
			// On a mailbox page, search that mailbox. Anywhere else, search all of
			// them (#197).
			mailboxId
				? `/mailbox/${encodeURIComponent(mailboxId)}/search?q=${encodeURIComponent(q)}`
				: `/search?q=${encodeURIComponent(q)}`,
		);

	const commands: Command[] = [];
	const add = (label: string, run: () => void, rest: Partial<Command> = {}) =>
		commands.push({ id: `${label} ${rest.hint ?? ""}`, label, run, ...rest });

	add("Today", go("/today"), { icon: <ListChecksIcon size={16} />, also: "follow-ups reminders to do agents approve" });
	add("All inboxes", go("/inbox"), { icon: <TrayIcon size={16} />, also: "mail" });
	if (mailboxId) {
		const base = `/mailbox/${encodeURIComponent(mailboxId)}`;
		for (const f of folders ?? []) {
			add(getFolderDisplayName(f.id), go(`${base}/emails/${f.id}`), {
				icon: <FolderIcon folderId={f.id} />,
				hint: f.unreadCount > 0 ? `${f.unreadCount} unread` : undefined,
				also: `folder ${f.name}`,
			});
		}
		add("Cases", go(`${base}/cases`), { also: "phishing reports" });
		add("Waiting for your approval", go(`${base}/send-requests`), { also: "send requests agents approve" });
		add("Mailbox dashboard", go(`${base}/dashboard`), { also: "security" });
		add("Mailbox settings", go(`${base}/settings`), { also: "signature agent rules" });
	}
	for (const m of mailboxes ?? []) {
		if (m.id !== mailboxId)
			add(m.email, go(`/mailbox/${encodeURIComponent(m.id)}/emails/inbox`), {
				hint: "Mailbox",
				also: `${m.name ?? ""} switch`,
			});
	}
	add("Overview", go("/"), { also: "home security" });
	add("Domains", go("/domains"), { also: "dmarc spf dkim dns" });
	add("Mailboxes", go("/mailboxes"));
	add("Settings for all mailboxes", go("/settings"), { also: "org" });
	add("Ask co-pilot", openAgentPanel, { icon: <SparkleIcon size={16} />, also: "agent ai chat" });
	add(theme === "dark" ? "Light mode" : "Dark mode", toggleTheme, {
		icon: theme === "dark" ? <SunIcon size={16} /> : <MoonIcon size={16} />,
		also: "theme",
	});
	add("Keyboard shortcuts", onShowShortcuts, { icon: <KeyboardIcon size={16} />, also: "keys help" });

	const words = q.toLowerCase().split(/\s+/).filter(Boolean);
	const matches = commands
		.filter((c) => {
			const text = `${c.label} ${c.hint ?? ""} ${c.also ?? ""}`.toLowerCase();
			return words.every((w) => text.includes(w));
		})
		.slice(0, MAX_SHOWN);
	const items: Command[] = q
		? [
				{
					id: "search",
					label: `Search mail for “${q}”`,
					icon: <MagnifyingGlassIcon size={16} />,
					run: search,
				},
				...matches,
			]
		: matches;

	const close = () => {
		setIsOpen(false);
		setActive(-1);
	};
	const runItem = (c: Command) => {
		close();
		// A picked command is done with; a search stays, so it can be refined.
		if (c.id !== "search") setQuery("");
		inputRef.current?.blur();
		c.run();
	};

	const onSubmit = (e: FormEvent) => {
		e.preventDefault();
		const picked = items[active];
		if (picked) runItem(picked);
		else if (q) {
			close();
			search();
		}
	};
	const onKeyDown = (e: KeyboardEvent) => {
		if (e.key === "ArrowDown" || e.key === "ArrowUp") {
			e.preventDefault();
			setIsOpen(true);
			const step = e.key === "ArrowDown" ? 1 : -1;
			setActive((i) => (i + step + items.length + (i < 0 && step < 0 ? 1 : 0)) % items.length);
		} else if (e.key === "Escape") {
			e.preventDefault();
			close();
			inputRef.current?.blur();
		}
	};

	return (
		<div className="relative min-w-0 flex-1 lg:w-[360px] lg:flex-none">
			<form
				role="search"
				onSubmit={onSubmit}
				className="flex h-11 items-center gap-2 rounded-full border border-line bg-raised px-3.5 transition-colors focus-within:border-accent md:h-9 md:rounded-md md:px-3"
			>
				<MagnifyingGlassIcon size={16} className="shrink-0 text-ink-3" />
				<input
					ref={inputRef}
					type="search"
					enterKeyHint="search"
					autoComplete="off"
					value={query}
					onFocus={() => setIsOpen(true)}
					onBlur={close}
					onChange={(e) => {
						setQuery(e.target.value);
						setActive(-1);
						setIsOpen(true);
					}}
					onKeyDown={onKeyDown}
					className="min-w-0 flex-1 border-0 bg-transparent text-[13px] text-ink outline-none placeholder:text-ink-3"
					placeholder={mailboxId ? "Search this mailbox" : "Search all mail"}
					aria-label="Search"
					aria-controls={isOpen ? "command-list" : undefined}
					aria-activedescendant={active >= 0 ? `command-${active}` : undefined}
				/>
				<kbd className="hidden shrink-0 rounded border border-line px-1.5 py-px font-sans text-[12px] text-ink-3 md:block">
					{keysLabel}
				</kbd>
			</form>
			{isOpen && (
				<ul
					id="command-list"
					role="listbox"
					aria-label="Go to"
					// Keep focus in the field, or blur would close the list before the click.
					onMouseDown={(e) => e.preventDefault()}
					className="absolute inset-x-0 top-full z-40 mt-1.5 max-h-[60dvh] overflow-y-auto rounded-xl border border-line bg-raised p-1.5 shadow-[var(--shadow-pop)] pp-fade-in md:rounded-lg"
				>
					{items.map((c, i) => (
						<li
							key={c.id}
							id={`command-${i}`}
							role="option"
							aria-selected={i === active}
							onClick={() => runItem(c)}
							onMouseMove={() => active !== i && setActive(i)}
							className={`flex h-11 cursor-pointer items-center gap-3 rounded-md px-3 text-[14px] text-ink md:h-9 md:text-[13px] ${
								i === active ? "bg-paper-3" : ""
							}`}
						>
							<span className="flex w-4 shrink-0 justify-center text-ink-3">
								{c.icon ?? <ArrowRightIcon size={14} />}
							</span>
							<span className="min-w-0 truncate">{c.label}</span>
							{c.hint && <span className="ml-auto shrink-0 text-[12px] text-ink-3">{c.hint}</span>}
						</li>
					))}
				</ul>
			)}
		</div>
	);
}
