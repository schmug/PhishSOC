// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Checks what the sender wants (workers/security/intent.ts) on made-up mail,
 * with the production code and the real model. See README.md.
 */
import { readFileSync } from "node:fs";
import { NO_ANSWER_INTENTS, type Intent } from "../../shared/intent";
import { classifyIntent } from "../../workers/security/intent";

const { CF_ACCOUNT_ID, CF_API_TOKEN, CASES = "scripts/intent-eval/cases.jsonl" } = process.env;
if (!CF_ACCOUNT_ID || !CF_API_TOKEN) throw new Error("set CF_ACCOUNT_ID and CF_API_TOKEN (npx wrangler auth token)");

const ai = {
	async run(model: string, body: unknown) {
		const r = await fetch(`https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/ai/run/${model}`, {
			method: "POST",
			headers: { Authorization: `Bearer ${CF_API_TOKEN}`, "Content-Type": "application/json" },
			body: JSON.stringify(body),
		});
		if (!r.ok) throw new Error(`http ${r.status}`);
		return ((await r.json()) as { result: unknown }).result;
	},
} as unknown as Ai;

type Case = { want: Intent; sender: string; subject: string; bodyHtml: string };
const cases: Case[] = readFileSync(CASES, "utf8").trim().split("\n").map((l) => JSON.parse(l));
let right = 0;
let lost = 0;
for (const c of cases) {
	const got = await classifyIntent(ai, { ...c, automatic: false, answersUs: false });
	if (got.confidence === 0) throw new Error("the model didn't answer, so there is nothing to score");
	const isLost = !NO_ANSWER_INTENTS.includes(c.want) && NO_ANSWER_INTENTS.includes(got.intent);
	if (got.intent === c.want) right++;
	if (isLost) lost++;
	if (got.intent !== c.want) console.log(`${isLost ? "LOST" : "miss"} ${c.want} > ${got.intent} ${got.confidence.toFixed(2)}  ${c.subject}`);
}
console.log(`${right}/${cases.length} right, ${lost} people missed`);
if (lost > 0) process.exitCode = 1;
