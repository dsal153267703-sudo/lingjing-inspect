import { createHmac, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { ServerConfig } from "../src/config.js";
import { createManagerServer } from "../src/server.js";

function postGuard(port: number, localAddress: string, token: string, body: object): Promise<number> {
	return new Promise((resolveStatus, reject) => {
		const payload = JSON.stringify(body);
		const req = request(
			{
				hostname: "127.0.0.1",
				port,
				path: "/api/agents/v1/abnormal-exit",
				method: "POST",
				localAddress,
				headers: {
					Authorization: `Bearer ${token}`,
					"Content-Type": "application/json",
					"Content-Length": Buffer.byteLength(payload),
				},
			},
			(res) => {
				res.resume();
				res.on("end", () => resolveStatus(res.statusCode ?? 0));
			},
		);
		req.on("error", reject);
		req.end(payload);
	});
}

describe("endpoint abnormal-exit quota isolation", () => {
	it("does not charge an enrolled agent for unauthenticated reports from another loopback address", async () => {
		const root = resolve(process.env.QA_DIR ?? tmpdir());
		const dataDir = mkdtempSync(join(root, "agent-abnormal-quota-"));
		const config: ServerConfig = {
			port: 0,
			gatewayPort: null,
			host: "127.0.0.1",
			offline: true,
			tls: false,
			gateToken: null,
			check: false,
			dataDir,
			webuiDist: join(dataDir, "webui"),
			downloadsDir: join(dataDir, "downloads"),
		};
		const manager = createManagerServer(config, { notify: () => undefined });
		try {
			const { port } = await manager.listen();
			const token = "fixture-agent-token-1234567890abcdef";
			const secret = randomBytes(32);
			const registered = manager.store.createToken({ label: "fixture", plainToken: token });
			manager.store.createAgent({
				id: "fixture-agent",
				hostname: "fixture-host",
				displayName: "fixture-host",
				osType: "linux",
				osDistro: "Linux",
				osArch: "amd64",
				agentVersion: "1.0.0",
				tokenId: registered.id,
				deviceSecret: secret,
			});
			const event = {
				agentId: "fixture-agent",
				eventId: "fixture-guard-event",
				eventType: "guard_detected_kill",
				occurredAt: Date.now(),
				detail: { signal: "SIGKILL" },
				walSequence: 1,
				walPrevious: "",
			};
			const signature = createHmac("sha256", secret)
				.update("SENTINEL-AUDIT-v1\n")
				.update(
					JSON.stringify({
						seq: 1,
						prev: "",
						agentId: event.agentId,
						eventId: event.eventId,
						eventType: event.eventType,
						occurredAt: event.occurredAt,
						detail: event.detail,
					}),
				)
				.digest("hex");
			for (let i = 0; i < 30; i += 1) {
				expect(await postGuard(port, "127.0.0.2", "x".repeat(43), { ...event, signature })).toBe(401);
			}
			expect(await postGuard(port, "127.0.0.1", token, { ...event, signature })).toBe(202);
			const stored = manager.store.getAudit(event.eventId);
			expect(stored?.eventType).toBe("legacy_guard_claim");
			expect(stored?.severity).toBe("info");
			expect(manager.store.getAgent(event.agentId)?.protectionState).toBe("protected");
		} finally {
			await manager.close();
			if (dirname(dataDir) === root) rmSync(dataDir, { recursive: true, force: true });
		}
	});
});
