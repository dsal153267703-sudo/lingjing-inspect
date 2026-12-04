/** Stateless administrator session and obscured console entry; neither substitutes for the other. */
import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import type { IncomingHttpHeaders } from "node:http";
import { join } from "node:path";

export const SESSION_COOKIE = "sentinel-auth";
export const GATE_COOKIE = "sentinel-gate";
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export interface StoredAuth {
	version: 1;
	username: string;
	salt: string;
	hash: string;
	secret: string;
	createdAt: number;
}

function equal(left: string, right: string): boolean {
	const a = Buffer.from(left);
	const b = Buffer.from(right);
	return a.length === b.length && timingSafeEqual(a, b);
}
function authPath(dataDir: string): string {
	return join(dataDir, "auth.json");
}
function hashPassword(password: string, salt: string): string {
	return scryptSync(password, Buffer.from(salt, "hex"), 64).toString("hex");
}
export function readStoredAuth(dataDir: string): StoredAuth | null {
	const path = authPath(dataDir);
	if (!existsSync(path)) return null;
	const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
	if (
		typeof parsed !== "object" ||
		parsed === null ||
		!("version" in parsed) ||
		parsed.version !== 1 ||
		!("username" in parsed) ||
		typeof parsed.username !== "string" ||
		!("salt" in parsed) ||
		typeof parsed.salt !== "string" ||
		!/^[a-f0-9]{32}$/.test(parsed.salt) ||
		!("hash" in parsed) ||
		typeof parsed.hash !== "string" ||
		!/^[a-f0-9]{128}$/.test(parsed.hash) ||
		!("secret" in parsed) ||
		typeof parsed.secret !== "string" ||
		!/^[a-f0-9]{64}$/.test(parsed.secret) ||
		!("createdAt" in parsed) ||
		typeof parsed.createdAt !== "number"
	)
		throw new Error("Invalid administrator credential file");
	chmodSync(path, 0o600);
	return parsed as StoredAuth;
}
export function createAuth(dataDir: string, username: string, password: string): StoredAuth {
	if (!/^[A-Za-z0-9_.-]{1,40}$/.test(username) || password.length < 12)
		throw new Error("Invalid administrator credentials");
	const auth: StoredAuth = {
		version: 1,
		username,
		salt: randomBytes(16).toString("hex"),
		hash: "",
		secret: randomBytes(32).toString("hex"),
		createdAt: Date.now(),
	};
	auth.hash = hashPassword(password, auth.salt);
	writeFileSync(authPath(dataDir), `${JSON.stringify(auth)}\n`, { flag: "wx", mode: 0o600 });
	return auth;
}
export function verifyLogin(auth: StoredAuth, username: string, password: string): boolean {
	const correctPassword = equal(hashPassword(password, auth.salt), auth.hash);
	return equal(username, auth.username) && correctPassword;
}
function sessionMac(auth: StoredAuth, issued: number, expiry: number): string {
	return createHmac("sha256", Buffer.from(auth.secret, "hex"))
		.update(`SESSION|${auth.username}|${issued}|${expiry}`)
		.digest("base64url");
}
export function issueSession(auth: StoredAuth, now = Date.now()): string {
	const expiry = now + SESSION_TTL_MS;
	return `${now}.${expiry}.${sessionMac(auth, now, expiry)}`;
}
export function verifySession(auth: StoredAuth, value: string | undefined, now = Date.now()): boolean {
	if (!value) return false;
	const [issuedText, expiryText, offered, extra] = value.split(".");
	if (!issuedText || !expiryText || !offered || extra !== undefined) return false;
	const issued = Number(issuedText);
	const expiry = Number(expiryText);
	if (
		!Number.isSafeInteger(issued) ||
		!Number.isSafeInteger(expiry) ||
		issued > now ||
		now >= expiry ||
		expiry - issued !== SESSION_TTL_MS
	)
		return false;
	return equal(offered, sessionMac(auth, issued, expiry));
}
export function revokeSessions(dataDir: string, auth: StoredAuth): StoredAuth {
	const updated = { ...auth, secret: randomBytes(32).toString("hex") };
	writeFileSync(authPath(dataDir), `${JSON.stringify(updated)}\n`, { mode: 0o600 });
	return updated;
}
export function parseCookies(headers: IncomingHttpHeaders): Record<string, string> {
	const found: Record<string, string> = {};
	for (const part of (headers.cookie ?? "").split(";")) {
		const position = part.indexOf("=");
		if (position > 0) found[part.slice(0, position).trim()] = part.slice(position + 1).trim();
	}
	return found;
}
export function hasSession(auth: StoredAuth | null, headers: IncomingHttpHeaders): boolean {
	return auth !== null && verifySession(auth, parseCookies(headers)[SESSION_COOKIE]);
}
export function sessionCookie(value: string, tls: boolean): string {
	return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${tls ? "; Secure" : ""}`;
}
export function clearSessionCookie(tls: boolean): string {
	return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${tls ? "; Secure" : ""}`;
}
function gateMac(token: string): string {
	return createHmac("sha256", token).update("sentinel-inspect-gate").digest("base64url");
}
export function gateCookie(token: string, tls: boolean): string {
	return `${GATE_COOKIE}=${gateMac(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${tls ? "; Secure" : ""}`;
}
export function hasGate(token: string | null, headers: IncomingHttpHeaders): boolean {
	if (token === null) return true;
	return equal(parseCookies(headers)[GATE_COOKIE] ?? "", gateMac(token));
}
export function isGateExempt(pathname: string): boolean {
	return (
		pathname === "/ws/agent" ||
		pathname.startsWith("/api/agents/v1/") ||
		/^\/fill\/[A-Za-z0-9_-]{16,128}\/?$/.test(pathname) ||
		/^\/api\/fill\/[A-Za-z0-9_-]{16,128}(?:\/(?:evidence(?:\/[0-9a-f-]{36})?|dispute))?$/.test(pathname)
	);
}

export function createLoginLimiter() {
	const attempts = new Map<string, { count: number; lockedUntil: number }>();
	return {
		blocked(address: string, now = Date.now()): boolean {
			return (attempts.get(address)?.lockedUntil ?? 0) > now;
		},
		failure(address: string, now = Date.now()): void {
			const entry = attempts.get(address) ?? { count: 0, lockedUntil: 0 };
			entry.count += 1;
			if (entry.count >= 5) {
				entry.lockedUntil = now + 30_000;
				entry.count = 0;
			}
			attempts.set(address, entry);
		},
		success(address: string): void {
			attempts.delete(address);
		},
	};
}
