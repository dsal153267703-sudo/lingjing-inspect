/** SentinelInspect manager CLI and stable module exports. */
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { readStoredAuth } from "./auth.js";
import { ensureMasterKey, ensureTls, parseServerConfig } from "./config.js";
import { openDatabase } from "./db.js";
import { createManagerServer } from "./server.js";

export { createAgentStore } from "./agent-store.js";
export { DEFAULT_DATABASE_PATH, openDatabase } from "./db.js";
export {
	DEVICE_MAX_FRAME_BYTES,
	DEVICE_MAX_STREAM_BYTES,
	decodeAgentDownFrame,
	decodeAgentUpFrame,
	encodeAgentFrame,
	encodeFrame,
	PendingRequests,
	StreamAssembler,
} from "./endpoint/agent-protocol.js";
export { createInspectionStore } from "./inspection-store.js";
export { createInventoryStore } from "./inventory-store.js";
export { createReportStore } from "./report-store.js";
export { createManagerServer } from "./server.js";

async function main(): Promise<void> {
	const config = parseServerConfig(process.argv.slice(2));
	process.env.SENTINEL_OFFLINE = config.offline ? "1" : "0";
	if (config.check) {
		const db = openDatabase(join(config.dataDir, "sentinel.db"));
		try {
			const row = db.prepare("PRAGMA integrity_check").get() as { integrity_check?: string } | undefined;
			if (row?.integrity_check !== "ok") throw new Error("SQLite integrity check failed");
			if (db.prepare("PRAGMA foreign_keys").get()?.foreign_keys !== 1)
				throw new Error("SQLite foreign keys are disabled");
			ensureMasterKey(config.dataDir);
			const tls = config.tls ? ensureTls(config.dataDir) : null;
			readStoredAuth(config.dataDir);
			console.log(
				JSON.stringify({
					ok: true,
					offline: config.offline,
					tls: config.tls,
					certPin: tls?.certPin ?? null,
					database: join(config.dataDir, "sentinel.db"),
				}),
			);
		} finally {
			db.close();
		}
		return;
	}
	const manager = createManagerServer(config);
	const ports = await manager.listen();
	const protocol = config.tls ? "https" : "http";
	console.log(`LingJing Inspect (灵镜智查) manager: ${protocol}://localhost:${ports.port}`);
	if (ports.gatewayPort) console.log(`Agent WSS gateway: wss://localhost:${ports.gatewayPort}/ws/agent`);
	if (manager.certPin) console.log(`certPin SHA-256: ${manager.certPin}`);
	if (config.gateToken) console.log(`Console entry: ${protocol}://localhost:${ports.port}/${config.gateToken}`);
	if (!readStoredAuth(config.dataDir))
		console.log("Administrator not initialized: create account via POST /api/auth/setup after passing the gate.");
	if (!config.tls) console.warn("TLS disabled: bound to a local development loopback only; Agent requires WSS.");
	const shutdown = (): void => {
		void manager
			.close()
			.then(() => {
				process.exitCode = 0;
			})
			.catch((error: unknown) => {
				console.error(error);
				process.exitCode = 1;
			});
	};
	process.once("SIGINT", shutdown);
	process.once("SIGTERM", shutdown);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	main().catch((error: unknown) => {
		console.error(error);
		process.exitCode = 1;
	});
}
