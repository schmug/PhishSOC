// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * A person's own devices for push notifications from one mailbox.
 * Mounted under `/api/v1/mailboxes/:mailboxId` in workers/index.ts.
 */

import { Hono } from "hono";
import { z } from "zod";
import { getAccessIdentity, type AccessVariables } from "../lib/access-identity";
import { requireMailbox, type MailboxContext } from "../lib/mailbox";
import { callerGroupsFromJwt } from "../lib/mailbox-acl";
import type { PushMessage } from "../lib/push-notify";
import { getVapidKeys, isPushEndpoint, sendPush } from "../lib/web-push";

type Context = {
	Bindings: MailboxContext["Bindings"];
	Variables: MailboxContext["Variables"] & AccessVariables & { email: string };
};

const base64url = (bytes: number) => z.string().regex(new RegExp(`^[A-Za-z0-9_-]{${Math.ceil((bytes * 4) / 3)}}$`));
const Endpoint = z.string().max(2000).refine(isPushEndpoint);
const SubscribeBody = z.object({
	endpoint: Endpoint,
	keys: z.object({ p256dh: base64url(65), auth: base64url(16) }),
	/** Also push new mail in the inbox, not only send requests. */
	newMail: z.boolean().default(false),
});
const DeviceBody = z.object({ endpoint: Endpoint });

const callerGroups = (c: { req: { header: (name: string) => string | undefined } }) =>
	callerGroupsFromJwt(c.req.header("cf-access-jwt-assertion"));

export const pushRoutes = new Hono<Context>();

pushRoutes.use("/push/*", requireMailbox, async (c, next) => {
	const email = getAccessIdentity(c)?.email;
	if (!email) return c.json({ error: "Only a signed-in person can get notifications." }, 403);
	c.set("email", email.toLowerCase());
	await next();
});

/** The key a browser subscribes with, and which of this person's devices are on. */
pushRoutes.get("/push", async (c) => {
	if (!c.env.RP_ORIGIN) return c.json({ publicKey: null, endpoints: [], newMail: [] });
	await c.var.mailboxStub.refreshPushDevices(c.var.email, callerGroups(c), null);
	const [{ publicKey }, devices] = await Promise.all([getVapidKeys(c.env), c.var.mailboxStub.listPushDevices()]);
	const mine = devices.filter((d) => d.email === c.var.email);
	return c.json({
		publicKey,
		endpoints: mine.map((d) => d.endpoint),
		newMail: mine.filter((d) => d.newMail).map((d) => d.endpoint),
	});
});

/**
 * Turn a device on, or change what it gets. It counts as on only once a first
 * notification went out. `?quiet=1` leaves that one out, for a device that
 * just got one from another mailbox or only changes what it gets.
 */
pushRoutes.post("/push", async (c) => {
	const parsed = SubscribeBody.safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return c.json({ error: "This browser's push service isn't supported." }, 400);
	const { endpoint, keys, newMail } = parsed.data;
	const device = { endpoint, ...keys };
	const mailboxId = c.req.param("mailboxId" as never) as string;
	if (c.req.query("quiet") !== "1") {
		const hello: PushMessage = {
			title: "Notifications are on",
			body: newMail
				? `You'll hear about new mail to ${mailboxId}, and emails from it that need your approval.`
				: `You'll hear when an email from ${mailboxId} needs your approval.`,
			url: `/mailbox/${encodeURIComponent(mailboxId)}/send-requests`,
			tag: "hello",
		};
		const result = await sendPush(c.env, device, hello, 300);
		// The browser may keep a dead subscription. The page replaces it on a 410.
		if (result === "gone") return c.json({ error: "This device's push address has expired." }, 410);
		if (result !== "sent") {
			return c.json({ error: "The push service refused the notification. Try again." }, 502);
		}
	}
	await c.var.mailboxStub.savePushDevice({
		...device,
		email: c.var.email,
		groups: callerGroups(c),
		newMail,
	});
	return c.json({ status: "on" });
});

/** This person has the app open on this device. */
pushRoutes.post("/push/seen", async (c) => {
	const parsed = DeviceBody.safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return c.json({ error: "Unknown device." }, 400);
	await c.var.mailboxStub.refreshPushDevices(c.var.email, callerGroups(c), parsed.data.endpoint);
	return c.json({ status: "ok" });
});

pushRoutes.delete("/push", async (c) => {
	const parsed = DeviceBody.safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return c.json({ error: "Unknown device." }, 400);
	const mine = (await c.var.mailboxStub.listPushDevices()).some(
		(d) => d.endpoint === parsed.data.endpoint && d.email === c.var.email,
	);
	if (mine) await c.var.mailboxStub.deletePushDevice(parsed.data.endpoint);
	return c.json({ status: "off" });
});
