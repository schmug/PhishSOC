// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Badge, Button, Loader } from "@cloudflare/kumo";
import { RobotIcon, ArrowCounterClockwiseIcon } from "@phosphor-icons/react";
import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router";
import Shell from "~/components/phishsoc/Shell";
import { useFeedback } from "~/lib/feedback";
import {
	useDomainSettings,
	useUpdateDomainSettings,
} from "~/queries/domain-settings";
import { useOrgSettings } from "~/queries/org-settings";
import { useTextModels } from "~/queries/text-models";
import { SecuritySettingsPanel } from "~/components/SecuritySettingsPanel";
import { BlockedSendersPanel } from "~/components/BlockedSendersPanel";
import {
	HubSettingsPanel,
	normalizeHubConfig,
	validateHubConfig,
	type HubFieldErrors,
} from "~/components/HubSettingsPanel";
import type { HubConfigSettings, SecuritySettings } from "~/types";
import {
	NEW_EMAIL_WEBHOOK_SECRET_PREFIX,
	DEFAULT_AGENT_MODEL,
	liveAgentModel,
} from "shared/mailbox-settings";
import type { NewEmailWebhookSettings } from "shared/mailbox-settings";
import type { McpAccess } from "shared/mcp-access";
import { McpAccessCard, inheritedMcpAccess } from "~/components/McpAccessCard";
import {
	NewEmailWebhookCard,
	isNewEmailWebhookValid,
} from "~/components/NewEmailWebhookCard";
import { ClaudeTriggerCard, claudeTriggerError } from "~/components/ClaudeTriggerCard";
import type { ClaudeTriggerSettings } from "shared/claude-trigger";

const PROMPT_PLACEHOLDER = `(Leave empty to inherit from org-wide /settings)`;

interface DomainSettingsShape {
	agentSystemPrompt?: string;
	agentModel?: string;
	autoDraft?: { enabled?: boolean };
	security?: SecuritySettings;
	intel?: { hub?: HubConfigSettings; feeds?: unknown[] };
	catchall_intel?: {
		enabled?: boolean;
		retention_days?: number;
		sample_limit?: number;
	};
	relay?: {
		enabled?: boolean;
		target?: { host?: string; port?: number; implicitTls?: boolean };
		credentialsSecret?: string;
		actions?: { quarantine?: "relay" | "hold" | "drop" };
	};
	newEmailWebhook?: NewEmailWebhookSettings;
	mcpAccess?: McpAccess | null;
	claudeTrigger?: ClaudeTriggerSettings;
}

function InheritanceBadge({
	override,
	testId,
}: {
	override: boolean;
	testId?: string;
}) {
	if (override) {
		return (
			<span data-testid={testId ?? "override-badge"}>
				<Badge variant="primary">Override</Badge>
			</span>
		);
	}
	return (
		<span data-testid={testId ?? "inherited-badge"}>
			<Badge variant="secondary">Inherited from org</Badge>
		</span>
	);
}

/**
 * Domain-level settings page (#142). Sits between mailbox and org in the
 * inheritance hierarchy: mailbox > domain > org > system default.
 *
 * Mirrors the org-settings page minus the three security-critical model
 * fields (those stay org-only — per-tier override of the prompt-injection
 * scanner is the same foot-gun without UI guardrails; tracked as #151).
 */
export default function DomainSettingsRoute() {
	const { domain: rawDomain } = useParams<{ domain: string }>();
	const domain = rawDomain?.toLowerCase();
	const feedback = useFeedback();
	const { data, isLoading } = useDomainSettings(domain);
	const { data: orgData, isLoading: isOrgLoading } = useOrgSettings();
	const updateDomain = useUpdateDomainSettings(domain);
	const { models: availableModels } = useTextModels();
	const orgSettings = (orgData?.settings ?? {}) as DomainSettingsShape;

	const [agentPrompt, setAgentPrompt] = useState("");
	const [security, setSecurity] = useState<SecuritySettings | undefined>(
		undefined,
	);
	const [securityOverride, setSecurityOverride] = useState(false);
	const [hub, setHub] = useState<HubConfigSettings | undefined>(undefined);
	const [hubOverride, setHubOverride] = useState(false);
	const [hubErrors, setHubErrors] = useState<HubFieldErrors | undefined>(
		undefined,
	);
	const [autoDraftEnabled, setAutoDraftEnabled] = useState(true);
	const [modelChoice, setModelChoice] = useState<string>(DEFAULT_AGENT_MODEL);
	const [customModel, setCustomModel] = useState("");
	const [catchallIntelEnabled, setCatchallIntelEnabled] = useState<
		boolean | undefined
	>(undefined);
	const [relayEnabled, setRelayEnabled] = useState(false);
	const [relayHost, setRelayHost] = useState("");
	const [relayPort, setRelayPort] = useState("587");
	const [relayImplicitTls, setRelayImplicitTls] = useState(false);
	const [relayCredentialsSecret, setRelayCredentialsSecret] = useState("");
	const [relayActionQuarantine, setRelayActionQuarantine] = useState<
		"relay" | "hold" | "drop"
	>("hold");
	// New-mail webhook (#694). undefined = inherit (key omitted on save),
	// {enabled:false} = muted, {enabled:true, urlSecret} = configured.
	const [newEmailWebhook, setNewEmailWebhook] = useState<
		NewEmailWebhookSettings | undefined
	>(undefined);
	// undefined = inherit; saved as null, which drops the stored level.
	const [mcpAccess, setMcpAccess] = useState<McpAccess | undefined>(undefined);
	const [claudeTrigger, setClaudeTrigger] = useState<ClaudeTriggerSettings | undefined>(undefined);
	const [isSaving, setIsSaving] = useState(false);

	// Initialise once per domain (same useRef pattern as the per-mailbox
	// settings page — protects against query-result identity churn that
	// would otherwise clobber edits on every re-render).
	const initialisedFor = useRef<string | null>(null);
	useEffect(() => {
		if (!data?.settings || !orgData?.settings || !domain) return;
		if (initialisedFor.current === domain) return;
		initialisedFor.current = domain;
		const s = data.settings as DomainSettingsShape;
		setAgentPrompt(s.agentSystemPrompt ?? "");
		if (s.security) {
			setSecurityOverride(true);
			setSecurity(s.security);
		} else {
			setSecurityOverride(false);
			setSecurity(orgSettings.security);
		}
		if (s.intel?.hub) {
			setHubOverride(true);
			setHub(s.intel.hub);
		} else {
			setHubOverride(false);
			setHub(orgSettings.intel?.hub);
		}
		setHubErrors(undefined);
		setAutoDraftEnabled(
			s.autoDraft?.enabled === undefined ? true : s.autoDraft.enabled,
		);
		setCatchallIntelEnabled(s.catchall_intel?.enabled);
		setRelayEnabled(s.relay?.enabled ?? false);
		setRelayHost(s.relay?.target?.host ?? "");
		setRelayPort(String(s.relay?.target?.port ?? 587));
		setRelayImplicitTls(s.relay?.target?.implicitTls ?? false);
		setRelayCredentialsSecret(s.relay?.credentialsSecret ?? "");
		setRelayActionQuarantine(s.relay?.actions?.quarantine ?? "hold");
		// Absent key is the meaningful "inherit" state — load it through as-is.
		setNewEmailWebhook(s.newEmailWebhook);
		setMcpAccess(s.mcpAccess ?? undefined);
		setClaudeTrigger(s.claudeTrigger);

		const m = liveAgentModel(s.agentModel) ?? DEFAULT_AGENT_MODEL;
		if (availableModels.includes(m)) {
			setModelChoice(m);
			setCustomModel("");
		} else {
			setModelChoice("__custom__");
			setCustomModel(m);
		}
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [data, orgData, domain]);

	const resetSecurity = () => {
		setSecurityOverride(false);
		setSecurity(orgSettings.security);
	};

	const resetHub = () => {
		setHubOverride(false);
		setHub(orgSettings.intel?.hub);
		setHubErrors(undefined);
	};

	const handleSave = async () => {
		if (!domain) return;
		const resolvedModel =
			modelChoice === "__custom__" ? customModel.trim() : modelChoice;
		if (modelChoice === "__custom__" && !resolvedModel) {
			feedback.error("Custom model cannot be empty");
			return;
		}
		if (resolvedModel && !resolvedModel.startsWith("@cf/")) {
			feedback.error("Model must start with @cf/");
			return;
		}

		if (hubOverride) {
			const hubValidation = validateHubConfig(hub);
			setHubErrors(hubValidation ?? undefined);
			if (hubValidation) {
				feedback.error("Fix the threat-intel hub fields before saving.");
				return;
			}
		}

		const triggerError = claudeTriggerError(claudeTrigger);
		if (triggerError) {
			feedback.error(triggerError);
			return;
		}
		if (!isNewEmailWebhookValid(newEmailWebhook)) {
			feedback.error(
				`Webhook secret name must start with ${NEW_EMAIL_WEBHOOK_SECRET_PREFIX}`,
			);
			return;
		}

		const existing = (data?.settings ?? {}) as DomainSettingsShape;
		const normalizedHub = hubOverride ? normalizeHubConfig(hub) : undefined;

		let nextIntel: DomainSettingsShape["intel"];
		if (hubOverride) {
			if (normalizedHub) {
				nextIntel = { ...(existing.intel ?? {}), hub: normalizedHub };
			} else {
				const { hub: _hub, ...rest } = existing.intel ?? {};
				nextIntel = Object.keys(rest).length > 0 ? rest : undefined;
			}
		} else {
			// Preserve intel.feeds (and other intel.* keys) while dropping a
			// domain-level hub override when the operator reset to inherited.
			const { hub: _hub, ...rest } = existing.intel ?? {};
			nextIntel = Object.keys(rest).length > 0 ? rest : undefined;
		}

		const parsedRelayPort = Number.parseInt(relayPort, 10);
		const settings: DomainSettingsShape = {
			...existing,
			agentSystemPrompt: agentPrompt.trim() || undefined,
			autoDraft: { enabled: autoDraftEnabled },
			agentModel: resolvedModel || undefined,
			security: securityOverride ? security : undefined,
			intel: nextIntel,
			mcpAccess: mcpAccess ?? null,
			catchall_intel:
				catchallIntelEnabled !== undefined
					? {
							...(existing.catchall_intel ?? {}),
							enabled: catchallIntelEnabled,
						}
					: undefined,
			relay: relayEnabled
				? {
						enabled: true,
						target: {
							host: relayHost.trim(),
							// Only an unparseable port falls back; a typed "0" reaches
							// the server's min(1) check instead of silently becoming 587.
							port: Number.isNaN(parsedRelayPort) ? 587 : parsedRelayPort,
							implicitTls: relayImplicitTls,
						},
						...(relayCredentialsSecret.trim()
							? { credentialsSecret: relayCredentialsSecret.trim() }
							: {}),
						...(relayActionQuarantine !== "hold"
							? { actions: { quarantine: relayActionQuarantine } }
							: {}),
					}
				: { enabled: false },
		};

		// Inherit is expressed by omitting the key entirely; `...existing`
		// above would otherwise carry a stale block through. A mute
		// (`{enabled:false}`) is written, and stripDefaultEqual keeps it.
		if (newEmailWebhook) {
			settings.newEmailWebhook = newEmailWebhook;
		} else {
			delete settings.newEmailWebhook;
		}
		if (claudeTrigger) settings.claudeTrigger = claudeTrigger;
		else delete settings.claudeTrigger;

		setIsSaving(true);
		try {
			await updateDomain.mutateAsync(settings);
			feedback.success(`Domain settings saved for ${domain}!`);
		} catch {
			feedback.error("Failed to save domain settings");
		} finally {
			setIsSaving(false);
		}
	};

	if (!domain) {
		return (
			<Shell>
				<div className="px-4 py-4 md:px-8 md:py-6">
					<p className="text-sm text-ink-3">Missing domain in URL.</p>
				</div>
			</Shell>
		);
	}

	if (isLoading || isOrgLoading) {
		return (
			<Shell>
				<div className="flex justify-center py-20">
					<Loader size="lg" />
				</div>
			</Shell>
		);
	}

	const isCustomPrompt = agentPrompt.trim().length > 0;

	return (
		<Shell>
			<div className="max-w-3xl px-4 pt-3 pb-10 md:px-10 md:py-8 h-full overflow-y-auto">
				<h1 className="pp-title mb-2">Domain settings — {domain}</h1>
				<p className="text-[13px] text-ink-3 mb-6 max-w-xl">
					Defaults for every mailbox under{" "}
					<code className="pp-mono">{domain}</code>. Inheritance order: mailbox
					&gt; domain &gt; org &gt; system default. Fields left blank inherit
					from{" "}
					<Link to="/settings" className="underline">
						org-wide settings
					</Link>
					; per-mailbox overrides replace the value for that mailbox whole.
				</p>

				<div className="space-y-6">
					{/* Agent System Prompt */}
					<div className="pp-card p-4 md:p-5">
						<div className="flex items-center justify-between mb-4">
							<div className="flex items-center gap-2">
								<RobotIcon size={16} weight="duotone" className="text-ink-3" />
								<span className="text-sm font-medium text-ink">
									AI Agent Prompt
								</span>
								{isCustomPrompt ? (
									<Badge variant="primary">Custom</Badge>
								) : (
									<Badge variant="secondary">Inherited from org</Badge>
								)}
							</div>
							{isCustomPrompt && (
								<Button
									variant="ghost"
									size="xs"
									icon={<ArrowCounterClockwiseIcon size={14} />}
									onClick={() => setAgentPrompt("")}
								>
									Reset to inherited
								</Button>
							)}
						</div>
						<textarea
							value={agentPrompt}
							onChange={(e) => setAgentPrompt(e.target.value)}
							placeholder={PROMPT_PLACEHOLDER}
							rows={12}
							className="w-full resize-y rounded-lg border border-line bg-paper-2 px-3 py-2 text-xs text-ink placeholder:text-ink-3 focus:outline-none focus:ring-1 focus:ring-accent font-mono leading-relaxed"
						/>
					</div>

					{/* Behavior */}
					<div className="pp-card p-4 md:p-5">
						<div className="text-[15px] font-semibold text-ink mb-4">Behavior</div>

						<label className="flex items-start justify-between gap-3 mb-5">
							<span className="flex flex-col">
								<span className="text-sm text-ink">Auto-draft replies</span>
								<span className="text-[13px] text-ink-3 mt-1 max-w-md">
									Default for every mailbox under this domain.
								</span>
							</span>
							<input
								type="checkbox"
								checked={autoDraftEnabled}
								onChange={(e) => setAutoDraftEnabled(e.target.checked)}
								className="mt-1 h-4 w-4 accent-accent shrink-0"
								aria-label="Auto-draft replies"
							/>
						</label>

						<div>
							<label
								htmlFor="domain-agent-model-select"
								className="block text-sm text-ink mb-1.5"
							>
								Agent model
							</label>
							<select
								id="domain-agent-model-select"
								value={modelChoice}
								onChange={(e) => setModelChoice(e.target.value)}
								className="w-full h-11 md:h-10 rounded-md border border-line bg-paper-2 px-3 text-sm text-ink focus:outline-none focus:ring-1 focus:ring-accent"
							>
								{availableModels.map((m) => (
									<option key={m} value={m}>
										{m}
									</option>
								))}
								<option value="__custom__">Custom…</option>
							</select>
							{modelChoice === "__custom__" && (
								<input
									type="text"
									placeholder="@cf/your/model"
									value={customModel}
									onChange={(e) => setCustomModel(e.target.value)}
									className="mt-2 w-full h-11 md:h-10 rounded-md border border-line bg-paper-2 px-3 text-sm text-ink placeholder:text-ink-3 focus:outline-none focus:ring-1 focus:ring-accent"
								/>
							)}
							<p className="text-[13px] text-ink-3 mt-2">
								Used for chat and auto-draft for every mailbox under this
								domain.
							</p>
						</div>
					</div>

					<McpAccessCard
						value={mcpAccess}
						onChange={setMcpAccess}
						tier="domain"
						inherited={inheritedMcpAccess(undefined, orgSettings)}
						ceiling={data?.mcp_access?.ceiling}
					/>

					{/* Security defaults */}
					<div className="pp-card p-4 md:p-5">
						<div className="flex items-center justify-between mb-3">
							<span className="text-sm font-medium text-ink inline-flex items-center gap-2">
								Security
								<InheritanceBadge
									override={securityOverride}
									testId="security-inheritance-badge"
								/>
							</span>
							{securityOverride && (
								<button
									type="button"
									onClick={resetSecurity}
									className="text-[13px] text-ink-3 underline hover:text-ink"
									data-testid="reset-security"
								>
									Reset to inherited
								</button>
							)}
						</div>
						{!securityOverride && (
							<div className="rounded-md border border-line bg-paper-2 px-3 py-2 mb-3 text-[13px] text-ink-3">
								Inheriting the org-wide security block. Editing below promotes
								this domain to an override that{" "}
								<strong>replaces the entire upstream security block</strong> for
								every mailbox under this domain without a mailbox-level
								override.
							</div>
						)}
						<SecuritySettingsPanel
							value={security}
							onChange={(next) => {
								setSecurity(next);
								setSecurityOverride(true);
							}}
						/>
					</div>

					{/* Sender blocklist — owned by /api/v1/domains/:domain/blocklist, not this form. */}
					<div className="pp-card p-4 md:p-5">
						<BlockedSendersPanel tier="domain" domain={domain} />
					</div>

					{/* Threat-intel hub */}
					<div className="pp-card p-4 md:p-5">
						<div className="flex items-center justify-between mb-3">
							<span className="text-sm font-medium text-ink inline-flex items-center gap-2">
								Threat-intel hub
								<InheritanceBadge override={hubOverride} />
							</span>
							{hubOverride && (
								<button
									type="button"
									onClick={resetHub}
									className="text-[13px] text-ink-3 underline hover:text-ink"
									data-testid="reset-hub"
								>
									Reset to inherited
								</button>
							)}
						</div>
						<HubSettingsPanel
							value={hub}
							onChange={(next) => {
								setHub(next);
								setHubOverride(true);
								if (hubErrors)
									setHubErrors(validateHubConfig(next) ?? undefined);
							}}
							errors={hubErrors}
						/>
					</div>

					{/* Catch-all intel */}
					<div className="pp-card p-4 md:p-5">
						<div className="text-[15px] font-semibold text-ink mb-4">
							Catch-all intel
						</div>
						<label className="flex items-start justify-between gap-3">
							<span className="flex flex-col">
								<span className="text-sm text-ink">
									Enable catch-all probe capture
								</span>
								<span className="text-[13px] text-ink-3 mt-1 max-w-md">
									Capture directory-harvest probe emails for this domain. Probes
									are stored in the catch-all dashboard card for analysis.
								</span>
							</span>
							<input
								type="checkbox"
								checked={catchallIntelEnabled ?? false}
								onChange={(e) => setCatchallIntelEnabled(e.target.checked)}
								className="mt-1 h-4 w-4 accent-accent shrink-0"
								aria-label="Enable catch-all probe capture"
							/>
						</label>
					</div>

					{/* Inline gateway relay */}
					<div className="pp-card p-4 md:p-5">
						<label className="flex items-start justify-between gap-3 mb-4">
							<span className="flex flex-col">
								<span className="text-sm font-medium text-ink">
									Inline gateway relay
								</span>
								<span className="text-[13px] text-ink-3 mt-1 max-w-md">
									Relay scored inbound mail for this domain to a backend over
									SMTP submission (port 587/465 — port 25 is not possible from
									Workers).
								</span>
							</span>
							<input
								type="checkbox"
								checked={relayEnabled}
								onChange={(e) => setRelayEnabled(e.target.checked)}
								className="mt-1 h-4 w-4 accent-accent shrink-0"
								aria-label="Inline gateway relay"
							/>
						</label>

						{relayEnabled && (
							<div className="space-y-4">
								<div>
									<label
										htmlFor="relay-host"
										className="block text-xs text-ink mb-1"
									>
										Relay target host
									</label>
									<input
										id="relay-host"
										type="text"
										placeholder="smtp-relay.gmail.com"
										value={relayHost}
										onChange={(e) => setRelayHost(e.target.value)}
										className="w-full h-11 md:h-10 rounded-md border border-line bg-paper-2 px-3 text-sm text-ink placeholder:text-ink-3 focus:outline-none focus:ring-1 focus:ring-accent pp-mono"
									/>
								</div>

								<div className="flex gap-4">
									<div className="flex-1">
										<label
											htmlFor="relay-port"
											className="block text-xs text-ink mb-1"
										>
											Port
										</label>
										<input
											id="relay-port"
											type="text"
											inputMode="numeric"
											placeholder="587"
											value={relayPort}
											onChange={(e) => setRelayPort(e.target.value)}
											className="w-full h-11 md:h-10 rounded-md border border-line bg-paper-2 px-3 text-sm text-ink placeholder:text-ink-3 focus:outline-none focus:ring-1 focus:ring-accent pp-mono"
										/>
									</div>
									<label className="flex items-center gap-2 mt-6">
										<input
											type="checkbox"
											checked={relayImplicitTls}
											onChange={(e) => setRelayImplicitTls(e.target.checked)}
											className="h-4 w-4 accent-accent shrink-0"
											aria-label="Implicit TLS (port 465)"
										/>
										<span className="text-sm text-ink">
											Implicit TLS (port 465)
										</span>
									</label>
								</div>

								<div>
									<label
										htmlFor="relay-credentials-secret"
										className="block text-xs text-ink mb-1"
									>
										Credentials secret name
									</label>
									<input
										id="relay-credentials-secret"
										type="text"
										placeholder="RELAY_CREDS_EXAMPLE_COM"
										value={relayCredentialsSecret}
										onChange={(e) => setRelayCredentialsSecret(e.target.value)}
										aria-invalid={
											relayCredentialsSecret &&
											!relayCredentialsSecret.startsWith("RELAY_CREDS_")
												? true
												: undefined
										}
										className={`w-full rounded-md border bg-paper-2 px-3 py-2 text-sm placeholder:text-ink-3 focus:outline-none focus:ring-1 focus:ring-accent pp-mono ${
											relayCredentialsSecret &&
											!relayCredentialsSecret.startsWith("RELAY_CREDS_")
												? "border-red-500 text-danger"
												: "border-line text-ink"
										}`}
									/>
									{relayCredentialsSecret &&
										!relayCredentialsSecret.startsWith("RELAY_CREDS_") && (
											<p role="alert" className="text-xs text-danger mt-2">
												Secret name must start with RELAY_CREDS_
											</p>
										)}
									<p className="text-[13px] text-ink-3 mt-2">
										Worker Secret containing{" "}
										<code className="pp-mono">{`{"user":"...","pass":"..."}`}</code>{" "}
										JSON — set with{" "}
										<code className="pp-mono">wrangler secret put</code>.
									</p>
								</div>

								<div>
									<label
										htmlFor="relay-action-quarantine"
										className="block text-xs text-ink mb-1"
									>
										Quarantine verdict
									</label>
									<select
										id="relay-action-quarantine"
										value={relayActionQuarantine}
										onChange={(e) =>
											setRelayActionQuarantine(
												e.target.value as "relay" | "hold" | "drop",
											)
										}
										className="w-full h-11 md:h-10 rounded-md border border-line bg-paper-2 px-3 text-sm text-ink focus:outline-none focus:ring-1 focus:ring-accent"
									>
										<option value="hold">
											hold (default — keep in PhishSOC quarantine)
										</option>
										<option value="relay">
											relay (deliver tagged; backend rules quarantine)
										</option>
										<option value="drop">drop</option>
									</select>
									<p className="text-[13px] text-ink-3 mt-2">
										Only the quarantine verdict is surfaced here in v1.
										Allow/tag/block action mappings stay JSON-editable.
									</p>
								</div>
							</div>
						)}
					</div>

					{/* New mail webhook (#694) */}
					<NewEmailWebhookCard
						value={newEmailWebhook}
						onChange={setNewEmailWebhook}
						tier="domain"
					/>

					<ClaudeTriggerCard
						value={claudeTrigger}
						onChange={setClaudeTrigger}
						tier="domain"
					/>

					<div className="flex justify-end">
						<Button variant="primary" onClick={handleSave} loading={isSaving}>
							Save Changes
						</Button>
					</div>
				</div>
			</div>
		</Shell>
	);
}
