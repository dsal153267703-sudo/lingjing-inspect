import { createHmac, randomBytes } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { openDatabase } from "../src/db.js";
import { encodeAgentFrame } from "../src/endpoint/agent-protocol.js";
import { AgentExitAuth, calculateOfflineCode } from "../src/endpoint/exit-auth.js";

const agentId = "node-1";
const secret = Buffer.alloc(32, 0x63);
const agentSecret = Buffer.alloc(32, 0x41);
let db: DatabaseSync;
let store: ReturnType<typeof createAgentStore>;
let auth: AgentExitAuth;

beforeEach(() => {
	db = openDatabase(":memory:");
	store = createAgentStore(db, randomBytes(32));
	const token = store.createToken({ id: "token-1", label: "fixture", plainToken: "enrollment-token" });
	store.createAgent({
		id: agentId,
		hostname: "host-a",
		displayName: "Test endpoint",
		osType: "linux",
		osDistro: "Kylin V10",
		osArch: "amd64",
		agentVersion: "1.0.0",
		tokenId: token.id,
		deviceSecret: agentSecret,
		guardSecret: secret,
	});
	auth = new AgentExitAuth(store);
});

afterEach(() => {
	vi.useRealTimers();
	db.close();
});

function approve() {
	return auth.approveOnline({ agentId, approvedBy: "admin", reason: "maintenance" });
}

function verify(authId: string, code: string, reqId = "req-1") {
	return auth.verifyExit(agentId, { t: "exit_verify", reqId, authId, code, mode: "online" });
}

describe("manager-side exit authorization", () => {
	it("stores an HMAC, expires after 300 seconds, and sends no code to the endpoint", () => {
		vi.useFakeTimers();
		vi.setSystemTime(1_700_000_000_000);
		const grant = approve();
		expect(grant.code).toMatch(/^\d{8}$/);
		expect(grant.authorization).toMatchObject({
			agentId,
			status: "pending",
			attempts: 0,
			expiresAt: 1_700_000_300_000,
		});
		expect(grant.notice).toEqual({
			t: "exit_grant_notice",
			authId: grant.authorization.id,
			expiresAt: 1_700_000_300_000,
		});
		expect(encodeAgentFrame(grant.notice).ok).toBe(true);
		expect(JSON.stringify(grant.notice)).not.toContain(grant.code);
		const row = db.prepare("SELECT code_hash FROM exit_authorizations WHERE id=?").get(grant.authorization.id);
		expect(String(row?.code_hash)).toMatch(/^[a-f0-9]{64}$/);
		expect(String(row?.code_hash)).not.toContain(grant.code);
		expect(auth.listAuthorizations(agentId)).toEqual([grant.authorization]);
	});

	it("revokes a previous approval, rejects wrong agent and offline-over-WS requests, and expires exactly at TTL", () => {
		vi.useFakeTimers();
		vi.setSystemTime(1_700_000_000_000);
		const first = approve();
		expect(
			auth.verifyExit("another-node", {
				t: "exit_verify",
				reqId: "wrong-agent",
				authId: first.authorization.id,
				code: first.code,
				mode: "online",
			}).t,
		).toBe("exit_denied");
		expect(
			auth.verifyExit(agentId, {
				t: "exit_verify",
				reqId: "offline-over-ws",
				code: first.code,
				mode: "offline_challenge",
				challenge: "A7K9P2",
			}).t,
		).toBe("exit_denied");
		expect(auth.listAuthorizations(agentId)[0]?.attempts).toBe(0);
		const second = approve();
		expect(verify(first.authorization.id, first.code).t).toBe("exit_denied");
		expect(store.getExitAuthorization(first.authorization.id)?.status).toBe("revoked");
		vi.setSystemTime(1_700_000_300_000);
		expect(verify(second.authorization.id, second.code).t).toBe("exit_denied");
		expect(store.getExitAuthorization(second.authorization.id)?.status).toBe("expired");
	});

	it("locks after five wrong codes, emits sanitized append-only audit entries, and never authorizes exit", () => {
		const grant = approve();
		const wrong = grant.code === "00000000" ? "99999999" : "00000000";
		for (let attempt = 1; attempt <= 5; attempt++) {
			const reply = verify(grant.authorization.id, wrong, `req-${attempt}`);
			expect(reply.t).toBe("exit_denied");
			expect(store.getExitAuthorization(grant.authorization.id)).toMatchObject({
				attempts: attempt,
				status: attempt === 5 ? "locked" : "pending",
			});
		}
		expect(verify(grant.authorization.id, grant.code).t).toBe("exit_denied");
		const audits = store.listAudit(agentId);
		expect(audits).toHaveLength(5);
		expect(audits.every((event) => event.eventType === "exit_code_wrong")).toBe(true);
		expect(audits.some((event) => event.severity === "critical")).toBe(true);
		expect(JSON.stringify(audits)).not.toContain(grant.code);
		expect(JSON.stringify(audits)).not.toContain(wrong);
		expect(store.getAgent(agentId)?.protectionState).toBe("protected");
		expect(() => db.prepare("UPDATE agent_audit_events SET notified=1").run()).toThrow(/append-only/);
		expect(() => db.prepare("DELETE FROM agent_audit_events").run()).toThrow(/append-only/);
	});

	it("issues a Guard-key-signed one-time ExitPermit but stays protected until the independent Guard confirms it", () => {
		vi.useFakeTimers();
		vi.setSystemTime(1_700_000_000_000);
		const grant = approve();
		const reply = verify(grant.authorization.id, grant.code);
		if (reply.t !== "exit_approved") throw new Error("valid code was denied");
		expect(reply.exitPermit).toMatchObject({
			agentId,
			authId: grant.authorization.id,
			expiresAt: 1_700_000_060_000,
			nonce: expect.stringMatching(/^[a-f0-9]{32}$/),
			signature: expect.stringMatching(/^[a-f0-9]{64}$/),
		});
		const permit = reply.exitPermit;
		expect(permit.signature).toBe(
			createHmac("sha256", secret)
				.update(`EXIT_PERMIT|${permit.agentId}|${permit.authId}|${permit.expiresAt}|${permit.nonce}`)
				.digest("hex"),
		);
		expect(permit.signature).not.toBe(
			createHmac("sha256", agentSecret)
				.update(`EXIT_PERMIT|${permit.agentId}|${permit.authId}|${permit.expiresAt}|${permit.nonce}`)
				.digest("hex"),
		);
		expect(encodeAgentFrame(reply).ok).toBe(true);
		expect(store.getAgent(agentId)?.protectionState).toBe("protected");
		expect(store.getExitAuthorization(grant.authorization.id)).toMatchObject({
			status: "used",
			usedAt: 1_700_000_000_000,
		});
		expect(verify(grant.authorization.id, grant.code, "req-2").t).toBe("exit_denied");
		expect(store.listAudit(agentId).map((event) => event.eventType)).toEqual(["exit_permit_issued"]);
	});

	it("calculates Go's RFC-4226 offline golden vector and pre-audits without storing the code", () => {
		vi.useFakeTimers();
		const window = 123_456;
		vi.setSystemTime(window * 300_000);
		const issued = auth.calculateOffline({ agentId, challenge: "A7K9P2", approvedBy: "admin", reason: "recovery" });
		expect(issued).toEqual({
			agentId,
			challenge: "A7K9P2",
			code: "34221287",
			window,
			expiresAt: (window + 2) * 300_000,
		});
		expect(calculateOfflineCode(secret, agentId, "A7K9P2", window)).toBe("34221287");
		const audits = store.listAudit(agentId);
		expect(audits).toHaveLength(1);
		expect(audits[0]?.eventType).toBe("exit_authorized");
		expect(JSON.parse(audits[0]?.detailJson ?? "{}")).toMatchObject({
			phase: "offline_code_issued",
			challenge: "A7K9P2",
			window,
		});
		expect(JSON.stringify(audits)).not.toContain(issued.code);
		expect(store.getAgent(agentId)?.protectionState).toBe("protected");
	});

	it("rejects malformed challenges and unknown agents without pre-audit", () => {
		for (const challenge of ["a7K9P2", "A7K9P", "A7K9P22", "A7K9P!"]) {
			expect(() => auth.calculateOffline({ agentId, challenge, approvedBy: "admin", reason: "recovery" })).toThrow();
		}
		expect(() =>
			auth.calculateOffline({
				agentId: "unknown",
				challenge: "A7K9P2",
				approvedBy: "admin",
				reason: "recovery",
			}),
		).toThrow();
		expect(store.listAudit(agentId)).toHaveLength(0);
	});
});
