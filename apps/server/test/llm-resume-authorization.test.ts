import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { createLlmCheckpointStore } from "../src/llm/checkpoint-store.js";
import type { StructuredLlm } from "../src/llm/llm-client.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const fixtureRoot = join(repoRoot, ".tmp");
const sessions: Array<{ dir: string; manager: ManagerInstance }> = [];

function pair(headers: IncomingHttpHeaders): string {
	const value = headers["set-cookie"];
	return (Array.isArray(value) ? value : value ? [value] : []).map((entry) => entry.split(";")[0] ?? "").join("; ");
}

async function api(
	origin: string,
	method: string,
	path: string,
	body?: unknown,
	cookie?: string,
	headers: Record<string, string> = {},
): Promise<{ status: number; headers: IncomingHttpHeaders; body: unknown }> {
	const target = new URL(path, origin);
	const bytes = body === undefined ? undefined : Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body));
	return new Promise((resolveReply, reject) => {
		const request = httpRequest(
			{
				hostname: target.hostname,
				port: target.port,
				path: target.pathname,
				method,
				headers: {
					...(cookie ? { cookie } : {}),
					...(bytes && !Buffer.isBuffer(body) ? { "content-type": "application/json" } : {}),
					...(bytes ? { "content-length": String(bytes.length) } : {}),
					...headers,
				},
			},
			(response) => {
				const chunks: Buffer[] = [];
				response.on("data", (chunk: Buffer) => chunks.push(chunk));
				response.on("end", () => {
					const text = Buffer.concat(chunks).toString("utf8");
					let parsed: unknown = text;
					try {
						parsed = JSON.parse(text) as unknown;
					} catch {
						/* non-JSON response */
					}
					resolveReply({ status: response.statusCode ?? 0, headers: response.headers, body: parsed });
				});
			},
		);
		request.on("error", reject);
		if (bytes) request.write(bytes);
		request.end();
	});
}

afterEach(async () => {
	while (sessions.length > 0) {
		const session = sessions.pop();
		if (!session) continue;
		await session.manager.close();
		if (!existsSync(session.dir)) continue;
		const real = realpathSync(session.dir);
		if (!real.startsWith(`${realpathSync(fixtureRoot)}${sep}`)) throw new Error("Unsafe fixture cleanup");
		rmSync(real, { recursive: true, force: true });
	}
});

describe("LLM checkpoint authorization after revocation", () => {
	it("rejects a revoked ordinary user's resume without calling the model or creating another checkpoint", async () => {
		mkdirSync(fixtureRoot, { recursive: true });
		const dir = mkdtempSync(join(fixtureRoot, "llm-resume-auth-"));
		const config = parseServerConfig(["--no-tls", "--no-gate", "--offline"], {
			SENTINEL_DATA_DIR: dir,
			SENTINEL_HOST: "127.0.0.1",
		});
		config.port = 0;
		config.webuiDist = join(dir, "webui");
		mkdirSync(config.webuiDist, { recursive: true });
		writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>QA</title>");
		writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>QA Fill</title>");
		let modelCalls = 0;
		const llm: StructuredLlm = {
			async complete() {
				modelCalls += 1;
				const error = new Error("ECONNRESET fixture");
				(error as NodeJS.ErrnoException).code = "ECONNRESET";
				throw error;
			},
		};
		const manager = createManagerServer(config, { llm });
		sessions.push({ dir, manager });
		const { port } = await manager.listen();
		const origin = `http://127.0.0.1:${port}`;
		const setup = await api(origin, "POST", "/api/auth/setup", {
			username: "admin",
			password: "AdminPassword!2026",
		});
		expect(setup.status).toBe(201);
		const adminCookie = pair(setup.headers);
		const created = await api(
			origin,
			"POST",
			"/api/users",
			{
				username: "notice_user",
				password: "NoticeUserPassword!2026",
				role: "user",
				permissions: ["campaigns:manage"],
			},
			adminCookie,
		);
		expect(created.status).toBe(201);
		const userId = (created.body as { user: { id: string } }).user.id;
		const login = await api(origin, "POST", "/api/auth/login", {
			username: "notice_user",
			password: "NoticeUserPassword!2026",
		});
		expect(login.status).toBe(200);
		const userCookie = pair(login.headers);
		const notice = await api(origin, "POST", "/api/notices", Buffer.from("无害版本检查通知 nginx 1.24"), userCookie, {
			"x-filename": "revoke-fixture.txt",
			"content-type": "text/plain",
		});
		expect(notice.status).toBe(202);
		const checkpointId = (notice.body as { checkpointId: string }).checkpointId;
		const noticeId = (notice.body as { record: { id: string } }).record.id;
		expect(checkpointId).toBeTruthy();
		const callsBeforeRevocation = modelCalls;
		const revoked = await api(origin, "PATCH", `/api/users/${userId}`, { permissions: [] }, adminCookie);
		expect(revoked.status).toBe(200);
		const resume = await api(origin, "POST", `/api/llm/checkpoints/${checkpointId}/resume`, {}, userCookie);
		expect([401, 403]).toContain(resume.status);
		expect(modelCalls).toBe(callsBeforeRevocation);
		const db = openDatabase(join(dir, "sentinel.db"));
		try {
			const checkpoints = createLlmCheckpointStore(db).list({ targetId: noticeId });
			expect(checkpoints).toHaveLength(1);
			expect(checkpoints[0]?.status).toBe("paused_llm_offline");
			const saved = db.prepare("SELECT parse_status FROM inspection_notices WHERE id=?").get(noticeId) as
				| { parse_status: string }
				| undefined;
			expect(saved?.parse_status).toBe("pending_llm");
		} finally {
			db.close();
		}
	});
});
