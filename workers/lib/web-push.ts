// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Web Push delivery with WebCrypto only: payload encryption (RFC 8291,
 * aes128gcm) and server identification (VAPID, RFC 8292).
 *
 * The VAPID key pair is made on first use and kept in R2, so an operator has
 * nothing to set up. A browser ties a subscription to one key, so there is one
 * per deployment. On its own the key can't reach anyone: a push also needs a
 * device's subscription, which stays in the mailbox DO.
 */

import { SignJWT, base64url, importJWK, type JWK } from "jose";
import type { Env } from "../types";

const VAPID_KEY = "org/web-push-vapid.json";
const TIMEOUT_MS = 10_000;

export interface PushSubscriptionKeys {
	endpoint: string;
	/** Browser public key, uncompressed P-256 point, base64url. */
	p256dh: string;
	/** Shared auth secret, 16 bytes, base64url. */
	auth: string;
}

/** Push services browsers use. The endpoint comes from the client, so nothing else may be called. */
const PUSH_HOSTS = [
	"fcm.googleapis.com",
	"push.services.mozilla.com",
	"push.apple.com",
	"notify.windows.com",
];

export function isPushEndpoint(value: string): boolean {
	try {
		const url = new URL(value);
		return (
			url.protocol === "https:" &&
			url.port === "" &&
			!url.username &&
			PUSH_HOSTS.some((h) => url.hostname === h || url.hostname.endsWith(`.${h}`))
		);
	} catch {
		return false;
	}
}

interface VapidKeys {
	/** Uncompressed public point, base64url: the browser's applicationServerKey. */
	publicKey: string;
	privateJwk: JWK;
}

async function newVapidKeys(): Promise<VapidKeys> {
	const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
		"sign",
		"verify",
	])) as CryptoKeyPair;
	const raw = (await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer;
	const privateJwk = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as JWK;
	return { publicKey: base64url.encode(new Uint8Array(raw)), privateJwk };
}

/** The deployment's key pair, made on first use. */
export async function getVapidKeys(env: Pick<Env, "BUCKET">): Promise<VapidKeys> {
	const read = async () => (await env.BUCKET.get(VAPID_KEY))?.json<VapidKeys>();
	const existing = await read();
	if (existing) return existing;
	// Only the first of two racing writers wins, and both then use its key.
	await env.BUCKET.put(VAPID_KEY, JSON.stringify(await newVapidKeys()), {
		onlyIf: { etagDoesNotMatch: "*" },
	});
	const stored = await read();
	if (!stored) throw new Error("The push key could not be stored.");
	return stored;
}

type Bytes = Uint8Array<ArrayBuffer>;

const decode = (value: string) => base64url.decode(value) as Bytes;

function concat(...parts: Bytes[]): Bytes {
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let at = 0;
	for (const p of parts) {
		out.set(p, at);
		at += p.length;
	}
	return out;
}

async function hkdf(ikm: Bytes, salt: Bytes, info: Bytes, bytes: number): Promise<Bytes> {
	const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
	return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, bytes * 8));
}

/** Encrypt one message for one device. `fixed` exists for the RFC 8291 test vector. */
export async function encryptPush(
	{ p256dh, auth }: Pick<PushSubscriptionKeys, "p256dh" | "auth">,
	message: string,
	fixed?: { keys: CryptoKeyPair; salt: Bytes },
): Promise<Bytes> {
	const encode = (value: string) => new TextEncoder().encode(value) as Bytes;
	const curve = { name: "ECDH", namedCurve: "P-256" };
	const devicePublic = decode(p256dh);
	const deviceKey = await crypto.subtle.importKey("raw", devicePublic, curve, false, []);
	const keys = fixed?.keys ?? ((await crypto.subtle.generateKey(curve, true, ["deriveBits"])) as CryptoKeyPair);
	const salt = fixed?.salt ?? crypto.getRandomValues(new Uint8Array(16));
	const ownPublic = new Uint8Array((await crypto.subtle.exportKey("raw", keys.publicKey)) as ArrayBuffer);
	const shared = new Uint8Array(
		// workers-types spells the standard `public` member `$public`.
		await crypto.subtle.deriveBits({ name: "ECDH", public: deviceKey } as never, keys.privateKey, 256),
	);

	const ikm = await hkdf(
		shared,
		decode(auth),
		concat(encode("WebPush: info\0"), devicePublic, ownPublic),
		32,
	);
	const contentKey = await hkdf(ikm, salt, encode("Content-Encoding: aes128gcm\0"), 16);
	const iv = await hkdf(ikm, salt, encode("Content-Encoding: nonce\0"), 12);
	const aes = await crypto.subtle.importKey("raw", contentKey, "AES-GCM", false, ["encrypt"]);
	// One record: the message, then the delimiter that marks the last record.
	const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aes, concat(encode(message), Uint8Array.of(2)));
	const header = new Uint8Array([...salt, 0, 0, 16, 0, ownPublic.length]);
	return concat(header, ownPublic, new Uint8Array(sealed));
}

export type PushResult = "sent" | "gone" | "failed";

/** Send one message. "gone" means the device unsubscribed and its row can go. */
export async function sendPush(
	env: Pick<Env, "BUCKET" | "RP_ORIGIN">,
	subscription: PushSubscriptionKeys,
	payload: unknown,
	ttlSeconds: number,
): Promise<PushResult> {
	try {
		if (!env.RP_ORIGIN || !isPushEndpoint(subscription.endpoint)) return "failed";
		const vapid = await getVapidKeys(env);
		const token = await new SignJWT({})
			.setProtectedHeader({ alg: "ES256", typ: "JWT" })
			.setAudience(new URL(subscription.endpoint).origin)
			.setSubject(env.RP_ORIGIN)
			.setExpirationTime("12h")
			.sign(await importJWK(vapid.privateJwk, "ES256"));
		const res = await fetch(subscription.endpoint, {
			method: "POST",
			redirect: "manual",
			signal: AbortSignal.timeout(TIMEOUT_MS),
			headers: {
				Authorization: `vapid t=${token}, k=${vapid.publicKey}`,
				"Content-Encoding": "aes128gcm",
				"Content-Type": "application/octet-stream",
				TTL: String(ttlSeconds),
				Urgency: "high",
			},
			body: await encryptPush(subscription, JSON.stringify(payload)),
		});
		if (res.ok) return "sent";
		if (res.status === 404 || res.status === 410) return "gone";
		console.error("web push refused:", res.status);
		return "failed";
	} catch (e) {
		// The endpoint is a secret of the device, so log the error only.
		console.error("web push failed:", (e as Error).message);
		return "failed";
	}
}
