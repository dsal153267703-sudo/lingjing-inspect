import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createAgentStore, decryptDeviceSecret, encryptDeviceSecret, hashAgentToken } from "../src/agent-store.js";
import { openDatabase } from "../src/db.js";
import { createInventoryStore } from "../src/inventory-store.js";

describe("agent store", () => {
	it("persists only token hashes and AES-256-GCM device-secret ciphertext", () => {
		const db = openDatabase(":memory:");
		try {
			const key = randomBytes(32);
			const store = createAgentStore(db, key);
			const rawToken = "enrollment-token-secret";
			const token = store.createToken({ id: "token-1", label: "lab", plainToken: rawToken });
			expect(token).not.toHaveProperty("tokenHash");
			expect(db.prepare("SELECT token_hash FROM agent_tokens WHERE id='token-1'").get()?.token_hash).toBe(
				hashAgentToken(rawToken),
			);
			expect(JSON.stringify(token)).not.toContain(rawToken);
			expect(store.authenticateToken(rawToken)?.id).toBe(token.id);
			expect(store.getToken(token.id)?.lastUsedAt).not.toBeNull();
			expect(store.authenticateToken("incorrect")).toBeNull();

			const secret = Buffer.from("device-secret-for-audit-hmac");
			const agent = store.createAgent({
				id: "agent-1",
				hostname: "host",
				displayName: "Endpoint",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.0.0",
				tokenId: token.id,
				ipAddrs: ["10.0.0.7"],
				deviceSecret: secret,
			});
			expect(agent.ipAddrs).toEqual(["10.0.0.7"]);
			expect(agent).not.toHaveProperty("deviceSecretEnc");
			const encrypted = String(
				db.prepare("SELECT device_secret_enc FROM check_agents WHERE id='agent-1'").get()?.device_secret_enc,
			);
			expect(encrypted).toMatch(/^v1:/);
			expect(encrypted).not.toContain(secret.toString());
			expect(store.decryptDeviceSecret(agent.id)).toEqual(secret);
			expect(() => decryptDeviceSecret(randomBytes(32), agent.id, encrypted)).toThrow();
			expect(() => decryptDeviceSecret(key, "different-agent", encrypted)).toThrow();
			expect(decryptDeviceSecret(key, agent.id, encryptDeviceSecret(key, agent.id, secret))).toEqual(secret);

			expect(store.updateAgent(agent.id, { online: true, stale: false, protectionState: "protected" })?.online).toBe(
				true,
			);
			expect(store.listAgents({ limit: 1 })).toHaveLength(1);
			expect(store.replaceDeviceSecret(agent.id, Buffer.from("rotated-secret"))).toBe(true);
			expect(store.decryptDeviceSecret(agent.id)?.toString()).toBe("rotated-secret");
			expect(store.revokeToken(token.id)).toBe(true);
			expect(store.authenticateToken(rawToken)).toBeNull();
		} finally {
			db.close();
		}
	});

	it("stores HMAC code hashes, locks after five wrong attempts, and enforces one-time use", () => {
		const db = openDatabase(":memory:");
		try {
			const store = createAgentStore(db, randomBytes(32));
			const token = store.createToken({ id: "token", label: "lab", plainToken: "token-secret" });
			store.createAgent({
				id: "agent",
				hostname: "host",
				displayName: "Endpoint",
				osType: "windows",
				osDistro: "Windows",
				osArch: "amd64",
				agentVersion: "1",
				tokenId: token.id,
				deviceSecret: Buffer.from("secret"),
			});
			const expiresAt = Date.now() + 300_000;
			const auth = store.createExitAuthorization({
				id: "auth",
				agentId: "agent",
				approvedBy: "admin",
				reason: "maintenance",
				code: "12345678",
				expiresAt,
			});
			expect(auth).not.toHaveProperty("codeHash");
			expect(String(db.prepare("SELECT code_hash FROM exit_authorizations WHERE id='auth'").get()?.code_hash)).toMatch(
				/^[0-9a-f]{64}$/,
			);
			expect(
				String(db.prepare("SELECT code_hash FROM exit_authorizations WHERE id='auth'").get()?.code_hash),
			).not.toContain("12345678");
			for (let attempt = 1; attempt <= 4; attempt++) {
				expect(store.verifyExitCode(auth.id, "00000000", Date.now())).toEqual({
					ok: false,
					status: "pending",
					attempts: attempt,
				});
			}
			expect(store.verifyExitCode(auth.id, "00000000", Date.now())).toEqual({
				ok: false,
				status: "locked",
				attempts: 5,
			});
			expect(store.verifyExitCode(auth.id, "12345678", Date.now())).toEqual({
				ok: false,
				status: "locked",
				attempts: 5,
			});

			const second = store.createExitAuthorization({
				id: "auth-2",
				agentId: "agent",
				approvedBy: "admin",
				reason: "approved exit",
				code: "87654321",
				expiresAt,
			});
			expect(store.verifyExitCode(second.id, "87654321", Date.now()).ok).toBe(true);
			expect(store.verifyExitCode(second.id, "87654321", Date.now()).status).toBe("used");
			const expired = store.createExitAuthorization({
				id: "auth-3",
				agentId: "agent",
				approvedBy: "admin",
				reason: "expired",
				code: "11111111",
				expiresAt: Date.now() - 1,
			});
			expect(store.verifyExitCode(expired.id, "11111111").status).toBe("expired");
			expect(store.listExitAuthorizations("agent")).toHaveLength(3);
		} finally {
			db.close();
		}
	});

	it("keeps audit append-only and cascades agent exit records without orphaning assets", () => {
		const db = openDatabase(":memory:");
		try {
			const store = createAgentStore(db, randomBytes(32));
			const inventory = createInventoryStore(db);
			inventory.createSystem({ id: "system", code: "SYS", name: "System" });
			const token = store.createToken({ label: "lab", plainToken: "token-secret", defaultSystemId: "system" });
			store.createAgent({
				id: "agent",
				hostname: "host",
				displayName: "Endpoint",
				osType: "linux",
				osDistro: "Linux",
				osArch: "amd64",
				agentVersion: "1",
				tokenId: token.id,
				deviceSecret: Buffer.from("secret"),
			});
			inventory.createAsset({ id: "asset", systemId: "system", agentId: "agent" });
			store.createExitAuthorization({
				id: "auth",
				agentId: "agent",
				approvedBy: "admin",
				reason: "test",
				code: "12345678",
				expiresAt: Date.now() + 300_000,
			});
			const event = store.appendAudit({
				id: "event",
				agentId: "agent",
				hostname: "host",
				eventType: "guard_detected_kill",
				severity: "critical",
				detailJson: "{}",
				occurredAt: Date.now(),
			});
			expect(store.listAudit("agent")).toMatchObject([{ id: event.id }]);
			expect(() => db.prepare("UPDATE agent_audit_events SET notified=1 WHERE id='event'").run()).toThrow(
				/append-only/,
			);
			expect(() => db.prepare("DELETE FROM agent_audit_events WHERE id='event'").run()).toThrow(/append-only/);
			expect(store.deleteAgent("agent")).toBe(true);
			expect(store.getExitAuthorization("auth")).toBeNull();
			expect(inventory.getAsset("asset")?.agentId).toBeNull();
			expect(store.getAudit("event")?.eventType).toBe("guard_detected_kill");
			expect(inventory.deleteSystem("system")).toBe(true);
			expect(store.getToken(token.id)?.defaultSystemId).toBeNull();
		} finally {
			db.close();
		}
	});
});
