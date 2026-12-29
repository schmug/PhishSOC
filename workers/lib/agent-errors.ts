// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** What to tell the person when a model call fails. The raw error goes to the log. */
export function agentErrorMessage(error: unknown, model: string): string {
	const text = error instanceof Error ? error.message : String(error);
	if (/deprecated|no such model|model not found|\b410\b/i.test(text)) {
		return `The AI model ${model} is no longer available. Choose another agent model in Settings.`;
	}
	if (/\b429\b|rate.?limit|capacity|neurons/i.test(text)) {
		return "Workers AI is over its limit right now. Try again in a few minutes.";
	}
	return `The AI model ${model} didn't answer. Try again, or choose another agent model in Settings.`;
}
