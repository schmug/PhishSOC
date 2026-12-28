// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Push notifications: encryption, the devices table, and the routes that turn a device on and off. */

import { DatabaseSync } from "node:sqlite";
import { Hono } from "hono";
import { base64url, decodeProtectedHeader, importJWK, jwtVerify } from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("cloudflare:workers", () => ({ DurableObject: class {} }));

import type { SqlLike } from "../../workers/durableObject/catchall-intel";
import { mailboxMigrations } from "../../workers/durableObject/migrations";
import * as impl from "../../workers/durableObject/push-subscriptions";
import type { AccessIdentity } from "../../workers/lib/access-identity";
import { encryptPush, isPushEndpoint } from "../../workers/lib/web-push";
import { newMailMessage, pushNewMail } from "../../workers/lib/push-notify";
import { pushRoutes } from "../../workers/routes/push";

const MB = "press@example.com";
const DEVICE = {
	endpoint: "https://fcm.googleapis.com/fcm/send/abc",
	keys: {
		p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
		auth: "BTBZMqHH6r4Tts7J_aSIgg",
	},
};
const push = vi.fn(async (_url: string, _init: RequestInit) => new Response(null, { status: 201 }));

beforeEach(() => {
	vi.clearAllMocks();
	vi.stubGlobal("fetch", push);
});
afterEach(() => vi.unstubAllGlobals());

function makeWorld() {
	const db = new DatabaseSync(":memory:");
	for (const name of ["39_push_subscriptions", "40_push_new_mail"]) db.exec(mailboxMigrations.find((m) => m.name === name)!.sql);
	const sql: SqlLike = { exec: <T,>(q: string, ...p: unknown[]) => db.prepare(q).all(...(p as never[])) as T[] };
	const stub = {
		savePushDevice: async (d: impl.PushDevice) => impl._savePushDeviceImpl(sql, d, Date.now()),
		listPushDevices: async () => impl._listPushDevicesImpl(sql, Date.now()),
		refreshPushDevices: async (e: string, g: string[], d: string | null) => impl._refreshPushDevicesImpl(sql, e, g, d, Date.now()),
		getEmail: async () => inbox.email,
		deletePushDevice: async (e: string) => impl._deletePushDeviceImpl(sql, e),
	};
	const inbox = { email: { folder_id: "inbox", read: false } };
	const r2 = new Map<string, string>();
	const env = {
		RP_ORIGIN: "https://mail.example.com",
		BUCKET: {
			head: async () => ({}),
			get: async (k: string) => (r2.has(k) ? { json: async () => JSON.parse(r2.get(k)!) } : null),
			put: async (k: string, v: string) => void (r2.has(k) || r2.set(k, v)),
		},
		MAILBOX: { idFromName: (n: string) => n, get: () => stub },
	};
	const call = async (method: string, body?: unknown, identity: AccessIdentity | null = { sub: "u", email: "Owner@example.com" }, query = "") => {
		const app = new Hono<{ Variables: { accessIdentity?: AccessIdentity } }>();
		app.use("*", async (c, next) => {
			if (identity) c.set("accessIdentity", identity);
			await next();
		});
		app.route("/api/v1/mailboxes/:mailboxId", pushRoutes as never);
		const res = await app.request(`/api/v1/mailboxes/${MB}/push${query}`, { method, body: body ? JSON.stringify(body) : undefined }, env);
		return { status: res.status, body: (await res.json()) as Record<string, unknown> };
	};
	return { sql, call, inbox, env: env as never, stub: stub as never };
}

describe("encryptPush", () => {
	it("matches the RFC 8291 example", async () => {
		const b = (s: string) => base64url.decode(s) as Uint8Array<ArrayBuffer>;
		const pub = "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8";
		const raw = b(pub);
		const jwk = {
			kty: "EC",
			crv: "P-256",
			d: "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw",
			x: base64url.encode(raw.slice(1, 33)),
			y: base64url.encode(raw.slice(33)),
		};
		const curve = { name: "ECDH", namedCurve: "P-256" };
		const keys = {
			publicKey: await crypto.subtle.importKey("raw", raw, curve, true, []),
			privateKey: await crypto.subtle.importKey("jwk", jwk, curve, true, ["deriveBits"]),
		};
		const out = await encryptPush(DEVICE.keys, "When I grow up, I want to be a watermelon", {
			keys,
			salt: b("DGv6ra1nlYgDCS1FRnbzlw"),
		});
		expect(base64url.encode(out)).toBe(
			"DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
		);
	});
});

describe("isPushEndpoint", () => {
	it.each([
		["https://fcm.googleapis.com/fcm/send/x", true],
		["https://web.push.apple.com/x", true],
		["https://updates.push.services.mozilla.com/wpush/v2/x", true],
		["https://wns2-by3p.notify.windows.com/w/?token=x", true],
		["http://fcm.googleapis.com/x", false],
		["https://fcm.googleapis.com:8443/x", false],
		["https://fcm.googleapis.com.evil.example/x", false],
		["https://evil.example/fcm.googleapis.com", false],
		["https://xpush.apple.com/x", false],
		["https://169.254.169.254/", false],
		["nope", false],
	])("%s is %s", (url, ok) => expect(isPushEndpoint(url)).toBe(ok));
});

describe("push routes", () => {
	it("turns a device on with a signed first notification, lists it, and turns it off", async () => {
		const { call } = makeWorld();
		const { publicKey } = (await call("GET")).body as { publicKey: string };
		expect((await call("GET")).body.publicKey).toBe(publicKey);
		expect(await call("POST", DEVICE)).toMatchObject({ status: 200 });

		const [url, init] = push.mock.calls[0];
		expect(url).toBe(DEVICE.endpoint);
		const [, token, key] = /^vapid t=(.+), k=(.+)$/.exec((init.headers as Record<string, string>).Authorization)!;
		expect(key).toBe(publicKey);
		expect(decodeProtectedHeader(token).alg).toBe("ES256");
		const raw = base64url.decode(publicKey);
		const jwk = { kty: "EC", crv: "P-256", x: base64url.encode(raw.slice(1, 33)), y: base64url.encode(raw.slice(33)) };
		await jwtVerify(token, await importJWK(jwk, "ES256"), {
			audience: "https://fcm.googleapis.com",
			subject: "https://mail.example.com",
		});

		expect((await call("GET")).body.endpoints).toEqual([DEVICE.endpoint]);
		const other = { sub: "o", email: "other@example.com" };
		expect((await call("GET", undefined, other)).body.endpoints).toEqual([]);
		await call("DELETE", { endpoint: DEVICE.endpoint }, other);
		expect((await call("GET")).body.endpoints).toEqual([DEVICE.endpoint]);
		await call("DELETE", { endpoint: DEVICE.endpoint });
		expect((await call("GET")).body.endpoints).toEqual([]);
	});

	it("changes a device's new mail choice without another first notification", async () => {
		const { call } = makeWorld();
		await call("POST", DEVICE);
		expect((await call("GET")).body.newMail).toEqual([]);
		await call("POST", { ...DEVICE, newMail: true }, undefined, "?quiet=1");
		expect((await call("GET")).body.newMail).toEqual([DEVICE.endpoint]);
		expect(push).toHaveBeenCalledOnce();
	});

	it("sends no first notification when asked to be quiet", async () => {
		const { call } = makeWorld();
		expect((await call("POST", { ...DEVICE, newMail: true }, undefined, "?quiet=1")).status).toBe(200);
		expect(push).not.toHaveBeenCalled();
	});

	it("doesn't save a device the push service refuses", async () => {
		const { call } = makeWorld();
		push.mockResolvedValueOnce(new Response(null, { status: 403 }));
		expect((await call("POST", DEVICE)).status).toBe(502);
		expect((await call("GET")).body.endpoints).toEqual([]);
	});

	it("says when the device's push address is dead, so the page can replace it", async () => {
		const { call } = makeWorld();
		push.mockResolvedValueOnce(new Response(null, { status: 410 }));
		expect((await call("POST", DEVICE)).status).toBe(410);
	});

	it("refuses other hosts, bad keys and a caller with no email", async () => {
		const { call } = makeWorld();
		expect((await call("POST", { ...DEVICE, endpoint: "https://evil.example/x" })).status).toBe(400);
		expect((await call("POST", { ...DEVICE, keys: { ...DEVICE.keys, auth: "x" } })).status).toBe(400);
		expect((await call("POST", DEVICE, { sub: "svc" })).status).toBe(403);
		expect(push).not.toHaveBeenCalled();
	});
});

describe("pushNewMail", () => {
	const mail = { mailboxId: MB, emailId: "e1", folder: "inbox", verdict: null, sender: "a@x.org", subject: "Hi" };

	it("goes to the devices that asked for new mail", async () => {
		const { call, env, stub } = makeWorld();
		await call("POST", DEVICE);
		push.mockClear();
		await pushNewMail(env, stub, mail);
		expect(push).not.toHaveBeenCalled();
		await call("POST", { ...DEVICE, newMail: true }, undefined, "?quiet=1");
		await pushNewMail(env, stub, mail);
		expect(push).toHaveBeenCalledOnce();
	});

	it("says nothing about mail that isn't in the inbox after the deep scan", async () => {
		const { call, env, stub, inbox } = makeWorld();
		await call("POST", { ...DEVICE, newMail: true });
		push.mockClear();
		await pushNewMail(env, stub, { ...mail, folder: "spam" });
		await pushNewMail(env, stub, { ...mail, deepScan: Promise.resolve("quarantine") });
		inbox.email.folder_id = "archive";
		await pushNewMail(env, stub, mail);
		inbox.email = { folder_id: "inbox", read: true };
		await pushNewMail(env, stub, mail);
		expect(push).not.toHaveBeenCalled();
	});

	it("leaves the sender and subject out when the scan failed or the device is not in use", async () => {
		const { call, env, stub, sql } = makeWorld();
		await call("POST", { ...DEVICE, newMail: true });
		const encrypt = vi.spyOn(TextEncoder.prototype, "encode");
		const sent = async (m: Parameters<typeof pushNewMail>[2]) => {
			encrypt.mockClear();
			await pushNewMail(env, stub, m);
			const json = encrypt.mock.calls.map(([t]) => String(t)).find((t) => t.includes('"tag"'));
			return (JSON.parse(json!) as { title: string }).title;
		};
		expect(await sent({ ...mail, deepScan: Promise.resolve("unchanged") })).toBe("Email from a@x.org");
		expect(await sent({ ...mail, deepScan: Promise.resolve(null) })).toBe("New email");
		sql.exec("UPDATE push_subscriptions SET seen_at = ?1", Date.now() - impl.PUSH_DETAILS_TTL_MS);
		expect(await sent(mail)).toBe("New email");
		await call("POST", { endpoint: DEVICE.endpoint }, undefined, "/seen");
		expect(await sent(mail)).toBe("Email from a@x.org");
		encrypt.mockRestore();
	});

	it("shows the address and one line of subject", () => {
		expect(newMailMessage({ ...mail, sender: "a@x.org", subject: "Hi\r\n\u202Ethere" + "!".repeat(200) })).toEqual({
			title: "Email from a@x.org",
			body: `Hi there${"!".repeat(112)}…\nTo ${MB}`,
			url: "/mailbox/press%40example.com/emails/inbox?email=e1",
			tag: "e1",
		});
		expect(newMailMessage({ ...mail, sender: "", subject: " " })).toMatchObject({
			title: "Email from an unknown sender",
			body: `(no subject)\nTo ${MB}`,
		});
	});
});

it("forgets a device whose person stopped visiting, and updates the groups of one who does", () => {
	const { sql } = makeWorld();
	const device = (email: string) => ({ endpoint: email, p256dh: "p", auth: "a", email, groups: ["old"], newMail: false });
	impl._savePushDeviceImpl(sql, device("left@x.org"), 0);
	impl._savePushDeviceImpl(sql, device("here@x.org"), 0);
	impl._savePushDeviceImpl(sql, { ...device("here@x.org"), endpoint: "lost phone" }, 0);
	impl._refreshPushDevicesImpl(sql, "Here@x.org", ["new"], "here@x.org", 1000);
	expect(impl._listPushDevicesImpl(sql, impl.PUSH_DEVICE_TTL_MS + 500)).toEqual([
		expect.objectContaining({ endpoint: "here@x.org", groups: ["new"] }),
	]);
});

it("keeps each person's newest devices", () => {
	const { sql } = makeWorld();
	const device = (i: number, email: string) => ({ endpoint: `${email}${i}`, p256dh: "p", auth: "a", email, groups: ["g"], newMail: false });
	impl._savePushDeviceImpl(sql, device(0, "b@x.org"), 0);
	for (let i = 0; i <= impl.MAX_PUSH_DEVICES; i++) impl._savePushDeviceImpl(sql, device(i, "a@x.org"), i);
	const left = impl._listPushDevicesImpl(sql, 100).map((d) => d.endpoint);
	expect(left).toHaveLength(impl.MAX_PUSH_DEVICES + 1);
	expect(left).not.toContain("a@x.org0");
	expect(left).toContain("b@x.org0");
});
