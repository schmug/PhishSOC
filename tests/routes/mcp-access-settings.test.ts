// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

// `mcpAccess` on the org and domain settings endpoints: an omitted key keeps
// the stored level, null goes back to inheriting, and GET reports what the
// Worker's MCP_* variables allow.
import { beforeEach, describe, expect, it } from "vitest";
import { app } from "../../workers/index";
import { clearDomainSettingsCache } from "../../workers/lib/domain-settings";
import { clearOrgSettingsCache } from "../../workers/lib/org-settings";

function makeEnv(initial: Record<string, unknown>, vars: Record<string, string> = {}) {
	const store = new Map(Object.entries(initial).map(([k, v]) => [k, JSON.stringify(v)]));
	const BUCKET = {
		async get(key: string) {
			const val = store.get(key);
			return val === undefined ? null : { etag: "e1", json: async () => JSON.parse(val) };
		},
		async head(key: string) { return store.has(key) ? { key } : null; },
		async put(key: string, val: string) { store.set(key, val); },
	};
	return { env: { BUCKET, DOMAINS: "example.com", ...vars }, read: (key: string) => JSON.parse(store.get(key)!) };
}

const put = (path: string, settings: unknown, env: unknown) =>
	app.request(path, {
		method: "PUT",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ settings }),
	}, env as never);

beforeEach(() => {
	clearDomainSettingsCache();
	clearOrgSettingsCache();
});

describe.each([
	["org", "/api/v1/org/settings", "org/settings.json"],
	["domain", "/api/v1/domains/example.com/settings", "domains/example.com.json"],
])("%s settings PUT", (_tier, path, key) => {
	it.each([
		["sets a level", { mcpAccess: "organize" }, "organize"],
		["keeps the stored level when the key is omitted", {}, "none"],
		["removes the level on null", { mcpAccess: null }, undefined],
	])("%s", async (_name, body, expected) => {
		const { env, read } = makeEnv({ [key]: { mcpAccess: "none" } });
		expect((await put(path, body, env)).status).toBe(200);
		expect(read(key).mcpAccess).toBe(expected);
		expect("mcpAccess" in read(key)).toBe(expected !== undefined);
	});

	it("rejects an unknown level", async () => {
		const { env, read } = makeEnv({ [key]: { mcpAccess: "none" } });
		expect((await put(path, { mcpAccess: "admin" }, env)).status).toBe(400);
		expect(read(key).mcpAccess).toBe("none");
	});
});

describe("settings GET", () => {
	it("reports the server's MCP limits", async () => {
		const { env } = makeEnv({}, { MCP_ALLOWED_DOMAINS: "example.com" });
		const get = async (path: string) => ((await (await app.request(path, {}, env as never)).json()) as { mcp_access: unknown }).mcp_access;
		expect(await get("/api/v1/org/settings")).toEqual({ ceiling: "full", domains: ["example.com"] });
		expect(await get("/api/v1/domains/example.com/settings")).toEqual({ ceiling: "full" });
		expect(await get("/api/v1/domains/other.test/settings")).toEqual({ ceiling: "none" });
	});
});
