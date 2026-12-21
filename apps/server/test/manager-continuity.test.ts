import { randomBytes } from "node:crypto";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { dirname, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { ingestAgentSbom } from "../src/agents/sbom-matcher.js";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { createInventoryStore } from "../src/inventory-store.js";
import { createManagerServer } from "../src/server.js";

const scratch = realpathSync(dirname(fileURLToPath(import.meta.url)));
const password = () => randomBytes(24).toString("base64url");

function cleanFixture(dataDir: string) {
	const actual = realpathSync(dataDir);
	if (!actual.startsWith(`${scratch}${sep}.continuity-`) || dirname(actual) !== scratch)
		throw new Error("Invalid fixture path");
	rmSync(actual, { recursive: true, force: true });
}

async function signIn(origin: string, credentials: { username: string; password: string }, setup = false) {
	const res = await fetch(origin + (setup ? "/api/auth/setup" : "/api/auth/login"), {
		method: "POST",
		headers: { origin, "content-type": "application/json" },
		body: JSON.stringify(credentials),
	});
	expect(res.status).toBe(setup ? 201 : 200);
	const cookie = res.headers.get("set-cookie")?.split(";")[0];
	if (!cookie) throw new Error("Missing session on successful sign-in");
	const who: unknown = await res.json();
	expect(who).toMatchObject({ user: { username: credentials.username, role: setup ? "admin" : "user" } });
	return async (path: string, body?: object): Promise<unknown> => {
		const response = await fetch(origin + path, {
			headers: { origin, cookie, "content-type": "application/json" },
			...(body ? { method: "POST", body: JSON.stringify(body) } : {}),
		});
		expect(response.status, path).toBe(body ? 201 : 200);
		return response.json();
	};
}

it("keeps two ordinary users, their inventory and received SBOM across repeated manager restarts without restoring sockets", async () => {
	const dataDir = mkdtempSync(join(scratch, ".continuity-"));
	const config = {
		...parseServerConfig(["--offline", "--no-tls", "--no-gate"], {
			SENTINEL_DATA_DIR: dataDir,
			SENTINEL_HOST: "127.0.0.1",
		}),
		host: "127.0.0.1",
		port: 0,
	};
	const users = ["qa_reader_a", "qa_reader_b"].map((username) => ({ username, password: password() }));
	const heartbeat = Date.now() - 60_000;
	const start = () => createManagerServer(config, { notify: () => {} });
	let manager = start();
	try {
		const { port } = await manager.listen();
		const admin = await signIn(`http://127.0.0.1:${port}`, { username: "qa_admin", password: password() }, true);
		const db = openDatabase(join(dataDir, "sentinel.db"));
		try {
			const inventory = createInventoryStore(db);
			for (const account of users) {
				const id = account.username;
				const system = inventory.createSystem({ id, code: id, name: id });
				const token = manager.store.createToken({ label: id, plainToken: password() });
				const endpoint = manager.store.createAgent({
					id,
					hostname: id,
					displayName: id,
					osType: "linux",
					osDistro: "fixture",
					osArch: "amd64",
					agentVersion: "1",
					tokenId: token.id,
					deviceSecret: randomBytes(32),
					lastHeartbeatAt: heartbeat,
				});
				inventory.createAsset({ systemId: system.id, agentId: endpoint.id, hostname: id });
				const payload = [{ Ecosystem: "deb", Name: `package-${id}`, Version: "1.2.3", Architecture: "amd64" }];
				await ingestAgentSbom({
					inventory,
					systemId: system.id,
					agentId: endpoint.id,
					scopes: ["os_pkg"],
					gateway: {
						online: () => true,
						collectSbom: async () => ({ ok: true, data: Buffer.from(JSON.stringify(payload)) }),
					},
				});
				manager.store.appendAudit({
					agentId: id,
					hostname: id,
					eventType: "online",
					severity: "info",
					detailJson: "{}",
					occurredAt: heartbeat,
				});
				// Simulate a persisted heartbeat left by a previous process with no surviving socket.
				manager.store.updateAgent(id, { online: true });
				expect(
					await admin("/api/users", {
						...account,
						role: "user",
						permissions: ["inventory:read", "dashboard:view", "remediation:read"],
						assignedSystemIds: [system.id],
					}),
				).toMatchObject({ user: { username: id, role: "user" } });
			}
		} finally {
			db.close();
		}
		for (let cycle = 0; cycle < 2; cycle++) {
			await manager.close();
			manager = start();
			const next = await manager.listen();
			for (const account of users) {
				const id = account.username;
				const get = await signIn(`http://127.0.0.1:${next.port}`, account);
				expect(await get(`/api/inventory/systems/${id}`)).toMatchObject({ id, code: id });
				expect(await get(`/api/inventory/systems/${id}/sbom`)).toMatchObject({
					components: [{ name: `package-${id}`, version: "1.2.3", agentId: id, source: "agent_deb" }],
				});
				expect(await get("/api/remediation")).toMatchObject({ tasks: [] });
				expect(manager.store.listAudit(id)).toMatchObject([{ eventType: "online", occurredAt: heartbeat }]);
				expect(manager.gateway.online(id)).toBe(false);
				expect(manager.store.getAgent(id)).toMatchObject({ online: false, lastHeartbeatAt: heartbeat });
				expect(await get("/api/dashboard/summary")).toMatchObject({ agents: [{ id, online: false }] });
			}
		}
	} finally {
		await manager.close();
		cleanFixture(dataDir);
	}
}, 30_000);
