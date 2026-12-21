// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Button, Input } from "@cloudflare/kumo";
import { useState } from "react";
import api from "~/services/api";
import {
	CLAUDE_TRIGGER_MAX_PER_HOUR_LIMIT,
	CLAUDE_TRIGGER_SECRET_PREFIX,
	ClaudeTriggerSettings,
	DEFAULT_CLAUDE_TRIGGER_MAX_PER_HOUR,
} from "shared/claude-trigger";

type Tier = "mailbox" | "domain" | "org";
type Mode = "inherit" | "off" | "on";

function modeOf(value: ClaudeTriggerSettings | undefined): Mode {
	if (!value || Object.keys(value).length === 0) return "inherit";
	return value.enabled === true ? "on" : "off";
}

/** Error to show before saving, or null when the block can be saved. */
export function claudeTriggerError(value: ClaudeTriggerSettings | undefined): string | null {
	if (modeOf(value) !== "on") return null;
	const name = value?.secretName ?? "";
	if (!name.startsWith(CLAUDE_TRIGGER_SECRET_PREFIX) || name === CLAUDE_TRIGGER_SECRET_PREFIX) {
		return `Claude trigger secret name must start with ${CLAUDE_TRIGGER_SECRET_PREFIX}, plus a name of your own.`;
	}
	if (!ClaudeTriggerSettings.safeParse(value).success) {
		return `Claude runs per hour must be a whole number from 1 to ${CLAUDE_TRIGGER_MAX_PER_HOUR_LIMIT}.`;
	}
	return null;
}

const INHERIT_COPY: Record<Tier, string> = {
	mailbox: "Use the domain's setting, or the org's if the domain has none.",
	domain: "Use the org's setting.",
	org: "Off, unless a domain or mailbox turns it on.",
};

const SCOPE_COPY: Record<Tier, string> = {
	mailbox: "this mailbox",
	domain: "mailboxes under this domain, unless a mailbox has its own setting",
	org: "every mailbox, unless a domain or mailbox has its own setting",
};

/**
 * "Start Claude on new mail", shown on the org, domain and mailbox settings
 * pages. `undefined` means inherit, and the page leaves the key out on save.
 */
export function ClaudeTriggerCard(props: {
	value: ClaudeTriggerSettings | undefined;
	onChange: (next: ClaudeTriggerSettings | undefined) => void;
	tier: Tier;
}) {
	const { value, onChange, tier } = props;
	// Kept while the user looks at Inherit or Off, so switching back restores it.
	const [lastOn, setLastOn] = useState<ClaudeTriggerSettings | undefined>(undefined);
	const [testing, setTesting] = useState(false);
	const [result, setResult] = useState<
		{ ok: true; sessionUrl: string | null } | { ok: false; error: string } | null
	>(null);

	const mode = modeOf(value);
	const error = claudeTriggerError(value);

	const update = (patch: Partial<ClaudeTriggerSettings>) => {
		// A result next to an edited value would vouch for something untested.
		setResult(null);
		onChange({ ...value, enabled: true, ...patch });
	};

	const selectMode = (next: Mode) => {
		setResult(null);
		if (mode === "on") setLastOn(value);
		if (next === "inherit") onChange(undefined);
		else if (next === "off") onChange({ enabled: false });
		else onChange(lastOn ?? { ...value, enabled: true, secretName: value?.secretName ?? CLAUDE_TRIGGER_SECRET_PREFIX });
	};

	const runTest = async () => {
		setTesting(true);
		setResult(null);
		try {
			const data = await api.testClaudeTrigger({ secretName: value?.secretName ?? "" });
			setResult(
				data.ok
					? { ok: true, sessionUrl: data.sessionUrl ?? null }
					: { ok: false, error: data.error ?? "The test failed." },
			);
		} catch (e) {
			setResult({ ok: false, error: (e as Error).message });
		} finally {
			setTesting(false);
		}
	};

	const radio = (
		group: string,
		key: string,
		checked: boolean,
		onSelect: () => void,
		title: string,
		description: string,
	) => (
		<label
			key={key}
			htmlFor={`claude-trigger-${tier}-${group}-${key}`}
			className="flex items-start gap-3 cursor-pointer"
		>
			<input
				id={`claude-trigger-${tier}-${group}-${key}`}
				type="radio"
				name={`claude-trigger-${tier}-${group}`}
				checked={checked}
				onChange={onSelect}
				className="mt-1 h-4 w-4 accent-accent shrink-0"
			/>
			<span className="flex flex-col">
				<span className="text-sm text-ink">{title}</span>
				<span className="text-xs text-ink-3 mt-0.5 max-w-md">{description}</span>
			</span>
		</label>
	);

	return (
		<div className="pp-card p-5">
			<div className="text-sm font-medium text-ink mb-2">Start Claude on new mail</div>
			<p className="text-xs text-ink-3 mb-4 max-w-xl">
				Start one of your Claude scheduled tasks when mail arrives. Claude is told which message
				arrived, then reads it through the PhishSOC connector. Mailboxes set to "No access" for
				Claude never start it. This runs alongside any webhook for new mail.
			</p>

			<div className="space-y-3" role="radiogroup" aria-label="Start Claude on new mail">
				{radio("mode", "inherit", mode === "inherit", () => selectMode("inherit"), tier === "org" ? "Not set" : "Use the wider setting", INHERIT_COPY[tier])}
				{radio("mode", "off", mode === "off", () => selectMode("off"), "Don't start Claude", `Off for ${SCOPE_COPY[tier]}.`)}
				{radio("mode", "on", mode === "on", () => selectMode("on"), "Start a Claude scheduled task", `On for ${SCOPE_COPY[tier]}.`)}
			</div>

			{mode === "on" && (
				<div className="border-t border-line mt-4 pt-4 space-y-4">
					<div className="space-y-2">
						<Input
							label="Claude trigger secret name"
							value={value?.secretName ?? ""}
							onChange={(e) => update({ secretName: e.target.value })}
							placeholder={`${CLAUDE_TRIGGER_SECRET_PREFIX}MAIL`}
						/>
						<p className="text-xs text-ink-3 max-w-xl">
							The Worker Secret that holds the scheduled task's fire URL and token, as{" "}
							<code className="pp-mono">{'{"url": "...", "token": "..."}'}</code>. Setup steps are in{" "}
							<a
								href="https://github.com/schmug/PhishSOC/blob/main/docs/claude-trigger.md"
								target="_blank"
								rel="noreferrer"
								className="underline"
							>
								the guide
							</a>
							.
						</p>
					</div>

					<div className="space-y-3" role="radiogroup" aria-label="Which mail starts Claude">
						{radio("mail", "inbox", value?.mail !== "all", () => update({ mail: undefined }), "Inbox only", "Skip mail that lands in Spam or Quarantine.")}
						{radio("mail", "all", value?.mail === "all", () => update({ mail: "all" }), "All mail", "Include Spam and Quarantine, for example to have Claude review phishing.")}
					</div>

					<div className="space-y-2">
						<Input
							label="Most Claude runs per hour, per mailbox"
							type="number"
							min={1}
							max={CLAUDE_TRIGGER_MAX_PER_HOUR_LIMIT}
							value={
								value?.maxPerHour === undefined || Number.isNaN(value.maxPerHour)
									? ""
									: String(value.maxPerHour)
							}
							onChange={(e) =>
								update({ maxPerHour: e.target.value === "" ? undefined : Number(e.target.value) })
							}
							placeholder={String(DEFAULT_CLAUDE_TRIGGER_MAX_PER_HOUR)}
						/>
						<p className="text-xs text-ink-3 max-w-xl">
							Mail past the limit doesn't start Claude. Anthropic accepts up to{" "}
							{CLAUDE_TRIGGER_MAX_PER_HOUR_LIMIT} an hour for each scheduled task, and every run uses
							your Claude plan.
						</p>
					</div>

					{error && (
						<p role="alert" className="text-xs text-red-600 dark:text-red-400">
							{error}
						</p>
					)}

					<div className="flex items-center gap-2 border-t border-line pt-3">
						<Button
							variant="secondary"
							size="sm"
							type="button"
							onClick={runTest}
							loading={testing}
							disabled={error !== null}
						>
							Start a test run
						</Button>
						{result?.ok && (
							<span role="status" className="text-xs text-ink-3">
								Claude started.{" "}
								{result.sessionUrl && (
									<a href={result.sessionUrl} target="_blank" rel="noreferrer" className="underline">
										Open the run
									</a>
								)}
							</span>
						)}
						{result && !result.ok && (
							<span role="alert" className="text-xs text-red-600 dark:text-red-400">
								{result.error}
							</span>
						)}
					</div>
				</div>
			)}
		</div>
	);
}
