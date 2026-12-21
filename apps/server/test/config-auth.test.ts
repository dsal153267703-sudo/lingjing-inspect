import { createHash, X509Certificate } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { describe, expect, it } from "vitest";
import {
	createAuth,
	createLoginLimiter,
	gateCookie,
	hasGate,
	hasSession,
	isGateExempt,
	issueSession,
	parseCookies,
	readStoredAuth,
	revokeSessions,
	sessionCookie,
	verifyLogin,
	verifySession,
} from "../src/auth.js";
import { ensureMasterKey, ensureTls, generateSelfSignedCertificate, parseServerConfig } from "../src/config.js";

const testRoot = join(tmpdir(), "lingjing-config-auth-tests");

function withPrivateDir(check: (directory: string) => void): void {
	mkdirSync(testRoot, { recursive: true });
	const directory = mkdtempSync(join(testRoot, "case-"));
	if (!resolve(directory).startsWith(`${resolve(testRoot)}${sep}`)) throw new Error("Unsafe test cleanup path");
	try {
		check(directory);
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
}

describe("offline manager configuration", () => {
	it("defaults to offline TLS with an unpredictable hidden gate and validates CLI ports", () => {
		const first = parseServerConfig([], { SENTINEL_DATA_DIR: testRoot });
		const second = parseServerConfig([], { SENTINEL_DATA_DIR: testRoot });
		expect(first).toMatchObject({ port: 7777, gatewayPort: null, offline: true, tls: true, check: false });
		expect(first.gateToken).toMatch(/^[A-Za-z0-9_-]{24}$/);
		expect(first.gateToken).not.toBe(second.gateToken);
		expect(first.dataDir).toBe(resolve(testRoot));
		const selected = parseServerConfig(
			["--port", "7778", "--gateway-port", "8443", "--offline", "--gate-token", "knownGate_123", "--check"],
			{ SENTINEL_OFFLINE: "0" },
		);
		expect(selected).toMatchObject({
			port: 7778,
			gatewayPort: 8443,
			offline: true,
			gateToken: "knownGate_123",
			check: true,
		});
		expect(
			parseServerConfig(["--no-gate", "--no-tls"], { SENTINEL_OFFLINE: "0", SENTINEL_HOST: "127.0.0.1" }),
		).toMatchObject({
			gateToken: null,
			host: "127.0.0.1",
			tls: false,
			offline: false,
		});
		expect(() => parseServerConfig(["--no-tls"], {})).toThrow(/explicit loopback/);
		expect(() => parseServerConfig(["--no-tls"], { SENTINEL_HOST: "0.0.0.0" })).toThrow(/explicit loopback/);
		expect(() => parseServerConfig(["--no-tls"], { SENTINEL_HOST: "192.168.1.8" })).toThrow(/explicit loopback/);
		expect(parseServerConfig(["--no-tls"], { SENTINEL_HOST: "::1" }).host).toBe("::1");
		expect(parseServerConfig(["--no-tls"], { SENTINEL_HOST: "localhost" }).host).toBe("localhost");
		expect(() => parseServerConfig(["--gateway-port", "7777"])).toThrow(/differ/);
		expect(() => parseServerConfig(["--gateway-port", "8443", "--no-tls"])).toThrow(/requires TLS/);
		expect(() => parseServerConfig(["--port", "0"])).toThrow(/Invalid port/);
		expect(() => parseServerConfig(["--gate-token", "short"])).toThrow(/Gate token/);
		expect(() => parseServerConfig(["--unknown"])).toThrow(/Unknown option/);
	});

	it("creates a self-signed certificate and stable SHA-256 certPin without OpenSSL", () => {
		withPrivateDir((directory) => {
			const first = ensureTls(directory);
			const certificate = new X509Certificate(first.cert);
			expect(certificate.subject).toContain("LingJing Inspect manager");
			expect(certificate.subjectAltName).toContain("DNS:localhost");
			expect(certificate.verify(certificate.publicKey)).toBe(true);
			expect(first.certPin).toBe(createHash("sha256").update(certificate.raw).digest("hex"));
			expect(ensureTls(directory)).toEqual(first);
			expect(readFileSync(join(directory, "tls", "server.key"), "utf8")).toContain("PRIVATE KEY");
			rmSync(join(directory, "tls", "server.crt"));
			expect(() => ensureTls(directory)).toThrow(/Incomplete TLS key pair/);
		});
		const generated = generateSelfSignedCertificate({
			SENTINEL_TLS_DNS: "manager.intranet",
			SENTINEL_TLS_IP: "10.2.3.4",
		});
		const alternate = new X509Certificate(generated.cert);
		expect(alternate.subjectAltName).toContain("DNS:manager.intranet");
		expect(alternate.subjectAltName).toContain("IP Address:10.2.3.4");
	});

	it("preserves one 32-byte master key and refuses corrupt replacement", () => {
		withPrivateDir((directory) => {
			const first = ensureMasterKey(directory);
			expect(first).toHaveLength(32);
			expect(ensureMasterKey(directory)).toEqual(first);
			const path = join(directory, "master.key");
			expect(existsSync(path)).toBe(true);
			writeFileSync(path, "bad");
			expect(() => ensureMasterKey(directory)).toThrow(/Invalid master key length/);
		});
	});
});

describe("administrator auth and hidden entry", () => {
	it("stores only a scrypt hash and verifies stateless HMAC sessions", () => {
		withPrivateDir((directory) => {
			const password = "StrongLocalPass_123!";
			expect(readStoredAuth(directory)).toBeNull();
			const stored = createAuth(directory, "admin", password);
			expect(readFileSync(join(directory, "auth.json"), "utf8")).not.toContain(password);
			expect(readStoredAuth(directory)).toEqual(stored);
			expect(verifyLogin(stored, "admin", password)).toBe(true);
			expect(verifyLogin(stored, "admin", "wrong-password")).toBe(false);
			expect(verifyLogin(stored, "wrong-user", password)).toBe(false);
			const now = Date.now();
			const issued = issueSession(stored, now);
			expect(verifySession(stored, issued, now + 1)).toBe(true);
			expect(verifySession(stored, `${issued}x`, now + 1)).toBe(false);
			expect(verifySession(stored, issued, now + 31 * 24 * 60 * 60 * 1000)).toBe(false);
			const cookie = sessionCookie(issued, true);
			expect(cookie).toContain("HttpOnly; SameSite=Strict");
			expect(cookie).toContain("; Secure");
			expect(parseCookies({ cookie })["sentinel-auth"]).toBe(issued);
			expect(hasSession(stored, { cookie })).toBe(true);
			const rotated = revokeSessions(directory, stored);
			expect(hasSession(rotated, { cookie })).toBe(false);
			expect(() => createAuth(directory, "admin", password)).toThrow();
		});
	});

	it("keeps the gate distinct from auth and exempts only endpoint/fill paths", () => {
		const token = "gateToken_123";
		const cookie = gateCookie(token, true);
		expect(cookie).not.toContain(token);
		expect(cookie).toContain("SameSite=Lax");
		expect(hasGate(token, { cookie })).toBe(true);
		expect(hasGate("different-gate", { cookie })).toBe(false);
		expect(hasGate(null, {})).toBe(true);
		for (const route of [
			"/ws/agent",
			"/api/agents/v1/abnormal-exit",
			"/api/agents/v1/downloads/linux-amd64",
			"/fill/abcdefghijklmnop",
			"/api/fill/abcdefghijklmnop",
		]) {
			expect(isGateExempt(route)).toBe(true);
		}
		for (const route of ["/ws/console", "/api/agents", "/api/auth/login", "/fill/short", "/api/projects"]) {
			expect(isGateExempt(route)).toBe(false);
		}
	});

	it("locks a remote login address after five failures", () => {
		const limiter = createLoginLimiter();
		for (let attempt = 0; attempt < 4; attempt++) {
			limiter.failure("10.1.2.3", 1000);
			expect(limiter.blocked("10.1.2.3", 1000)).toBe(false);
		}
		limiter.failure("10.1.2.3", 1000);
		expect(limiter.blocked("10.1.2.3", 1001)).toBe(true);
		expect(limiter.blocked("other", 1001)).toBe(false);
		expect(limiter.blocked("10.1.2.3", 31_001)).toBe(false);
		limiter.success("10.1.2.3");
		expect(limiter.blocked("10.1.2.3", 1001)).toBe(false);
	});
});
