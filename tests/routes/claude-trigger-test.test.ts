// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { app } from "../../workers/index";

const SECRET = "CLAUDE_TRIGGER_MAIL";
const env = {
	[SECRET]: JSON.stringify({
		url: "https://api.anthropic.com/v1/claude_code/routines/trig_abc/fire",
		token: "s3cret",
	}),
};

const post = (body: unknown, e: Record<string, unknown> = env) =>
	app.request(
		"/api/v1/claude-trigger/test",
		{ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) },
		e,
	);

describe("POST /api/v1/claude-trigger/test", () => {
	let fetchSpy: ReturnType<typeof vi.spyOn>;
	beforeEach(() => {
		fetchSpy = vi.spyOn(globalThis, "fetch");
		vi.spyOn(console, "error").mockImplementation(() => {});
	});
	afterEach(() => vi.restoreAllMocks());

	it("starts a run marked as a test and returns its link", async () => {
		const link = "https://claude.ai/code/session_1";
		fetchSpy.mockResolvedValue(Response.json({ claude_code_session_url: link }));
		expect(await (await post({ secretName: SECRET })).json()).toEqual({ ok: true, sessionUrl: link });
		const init = fetchSpy.mock.calls[0]?.[1] as RequestInit;
		expect(JSON.parse(JSON.parse(init.body as string).text).event).toBe("test");
	});

	it("drops a run link that isn't on claude.ai", async () => {
		fetchSpy.mockResolvedValue(Response.json({ claude_code_session_url: "javascript:alert(1)" }));
		expect(await (await post({ secretName: SECRET })).json()).toEqual({ ok: true, sessionUrl: null });
	});

	it("reports a rejected token", async () => {
		fetchSpy.mockResolvedValue(new Response(null, { status: 401 }));
		const body = (await (await post({ secretName: SECRET })).json()) as { ok: boolean; error: string };
		expect(body.ok).toBe(false);
		expect(body.error).toContain("401");
	});

	it("sends nothing for a missing name, another secret family or an unset secret", async () => {
		for (const [body, e] of [
			[{}, env],
			[{ secretName: "HUB_API_KEY" }, { HUB_API_KEY: env[SECRET] }],
			[{ secretName: SECRET }, {}],
		] as const) {
			expect(await (await post(body, e)).json()).toMatchObject({ ok: false });
		}
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("never returns the token when the request fails", async () => {
		fetchSpy.mockRejectedValue(new Error("failed with Bearer s3cret"));
		expect(await (await post({ secretName: SECRET })).text()).not.toContain("s3cret");
	});
});
