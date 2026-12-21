import { createHmac, randomBytes } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { createAgentStore, type WalCursor } from "../src/agent-store.js";
import { openDatabase } from "../src/db.js";
import { AgentAuditService, type AuditGateway, type GuardEvent } from "../src/endpoint/audit-service.js";
import { AgentExitAuth } from "../src/endpoint/exit-auth.js";
import { isGuardConfirmedShutdown } from "../src/endpoint/shutdown-proof.js";

/** A compromised Agent can read its own token/deviceSecret/WAL; it cannot possess a separately protected Guard key. */
function attackerSignedShutdown(secret: Buffer, eventId: string, bootId: string): GuardEvent {
	const agentId = "compromised-agent";
	const occurredAt = Date.now();
	const detail = { bootId, signalOrAction: "systemd shutdown", source: "guard" };
	const payload = JSON.stringify({
		seq: 1,
		prev: "",
		agentId,
		eventId,
		eventType: "host_shutdown",
		occurredAt,
		detail,
	}).replace(/[<>&\u2028\u2029]/g, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
	return {
		agentId,
		eventId,
		eventType: "host_shutdown",
		occurredAt,
		detail,
		walSequence: 1,
		walPrevious: "",
		signature: createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest("hex"),
	};
}

describe("Guard identity boundary after Agent compromise", () => {
	it.each(["single event", "WAL batch"])("does not trust an Agent-forged shutdown through %s", async (vector) => {
		const db = openDatabase(":memory:");
		const store = createAgentStore(db, randomBytes(32));
		const token = "compromised-agent-token-12345678901234567890";
		const created = store.createToken({ id: "compromised-token", label: "fixture", plainToken: token });
		const deviceSecret = randomBytes(32);
		const bootId = "victim-boot-identity";
		store.createAgent({
			id: "compromised-agent",
			hostname: "victim-host",
			displayName: "victim-host",
			osType: "linux",
			osDistro: "Kylin V10",
			osArch: "amd64",
			agentVersion: "1.0.0",
			tokenId: created.id,
			deviceSecret,
		});
		store.updateAgent("compromised-agent", { lastBootId: bootId, online: true, protectionState: "protected" });
		const acceptSignedGuardWalCursor = vi.fn(
			(_agentId: string, _tokenId: string, _previous: WalCursor, _next: WalCursor, _grantGrace: boolean) => true,
		);
		const gateway: AuditGateway = {
			collectSbom: vi.fn(async () => ({ ok: true, data: Buffer.alloc(0) })),
			executeReadOnly: vi.fn(async () => ({ ok: true, data: Buffer.alloc(0) })),
			sendExitGrant: vi.fn(() => true),
			disconnectToken: vi.fn(),
			acceptSignedGuardWalCursor,
			revokeConfirmedExitWindow: vi.fn(),
		};
		const service = new AgentAuditService(db, store, {
			gateway,
			exitAuth: new AgentExitAuth(store),
			downloadsDir: ".",
		});
		const event = attackerSignedShutdown(deviceSecret, `forged-shutdown-${vector.replace(" ", "-")}`, bootId);
		try {
			let rejection: unknown;
			try {
				if (vector === "WAL batch") await service.reportGuardBatch(token, { agentId: event.agentId, events: [event] });
				else await service.reportAbnormalExit(token, event);
			} catch (error) {
				rejection = error;
			}
			if (rejection !== undefined) {
				expect(rejection).toBeInstanceOf(Error);
				expect(String(rejection)).toMatch(/guard|identity|proof|signature|credential|auth/i);
			}
			const persisted = store.getAudit(event.eventId);
			expect({
				shutdownGraceRequested: acceptSignedGuardWalCursor.mock.calls.some((call) => call[4] === true),
				persistedAsGuardConfirmed: persisted ? isGuardConfirmedShutdown(persisted, bootId) : false,
			}).toEqual({ shutdownGraceRequested: false, persistedAsGuardConfirmed: false });
			expect(acceptSignedGuardWalCursor).not.toHaveBeenCalled();
		} finally {
			deviceSecret.fill(0);
			db.close();
		}
	});
});
