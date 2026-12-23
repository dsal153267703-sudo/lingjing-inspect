import { createHash, createHmac, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import type { StructuredLlm } from "../src/llm/llm-client.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const temporaryRoot = join(repoRoot, ".tmp");
const sessions: Array<{ directory: string; manager: ManagerInstance; socket?: WebSocket }> = [];

function record(value: unknown): Record<string, unknown> {
	if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected JSON object");
	return value as Record<string, unknown>;
}

function nonempty(value: unknown): string {
	if (typeof value !== "string" || !value) throw new Error("Expected nonempty string");
	return value;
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
	return await new Promise((resolveReply, reject) => {
		const request = httpsRequest(
			{
				hostname: target.hostname,
				port: target.port,
				path: target.pathname,
				method,
				rejectUnauthorized: false,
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
					const raw = Buffer.concat(chunks);
					let parsed: unknown = raw.toString("utf8");
					if (String(response.headers["content-type"] ?? "").includes("application/json")) {
						parsed = JSON.parse(raw.toString("utf8")) as unknown;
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

function cookie(headers: IncomingHttpHeaders): string {
	const lines = headers["set-cookie"];
	return (Array.isArray(lines) ? lines : lines ? [lines] : []).map((line) => line.split(";")[0] ?? "").join("; ");
}

async function eventually(check: () => boolean, label: string): Promise<void> {
	for (let attempt = 0; attempt < 100; attempt += 1) {
		if (check()) return;
		await new Promise((resolveWait) => setTimeout(resolveWait, 20));
	}
	throw new Error(`Timed out waiting for ${label}`);
}

afterEach(async () => {
	while (sessions.length > 0) {
		const session = sessions.pop();
		if (!session) continue;
		session.socket?.terminate();
		await session.manager.close();
		if (!existsSync(session.directory)) continue;
		const actual = realpathSync(session.directory);
		if (!actual.startsWith(`${realpathSync(temporaryRoot)}${sep}`)) throw new Error("Unsafe fixture cleanup");
		rmSync(actual, { recursive: true, force: true });
	}
});

describe("manager document upload versus Agent command boundary", () => {
	for (const extension of ["docx", "pdf"] as const) {
		it(
			`keeps original ${extension.toUpperCase()} on manager and sends only an approved command template over WS`,
			{ timeout: 15_000 },
			async () => {
				mkdirSync(temporaryRoot, { recursive: true });
				const directory = mkdtempSync(join(temporaryRoot, `upload-command-${extension}-`));
				const config = parseServerConfig(["--no-gate"], { SENTINEL_DATA_DIR: directory });
				config.host = "127.0.0.1";
				config.port = 0;
				config.webuiDist = join(directory, "webui");
				mkdirSync(config.webuiDist, { recursive: true });
				writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>QA</title>");
				writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>Fill QA</title>");
				let modelSawNotice = false;
				const llm: StructuredLlm = {
					async complete(_role, schema, _system, user) {
						modelSawNotice = user.includes("Apache Tomcat 9.0.80");
						return schema.parse({
							title: "无害配置检查通知",
							riskTypes: ["配置基线"],
							scopeDescription: "仅测试隔离终端",
							affectedProducts: [],
							deadlineAt: new Date(Date.now() + 86_400_000).toISOString(),
							checklistItems: [
								{
									title: "检查 nginx 配置",
									category: "配置基线",
									requirement: "查询无害配置项 server_tokens",
									fillGuide: "只读检查，不上传原文到 Agent",
									suggestedProbeKey: "readonly_command",
									suggestedProbeParams: {
										commandId: "file_grep",
										subject: "/etc/nginx/nginx.conf",
										pattern: "server_tokens",
										expect: "report_only",
									},
									requiredEvidence: "command_output",
								},
							],
						});
					},
				};
				const manager = createManagerServer(config, { llm });
				const { port } = await manager.listen();
				const session: { directory: string; manager: ManagerInstance; socket?: WebSocket } = { directory, manager };
				sessions.push(session);
				const origin = `https://127.0.0.1:${port}`;
				const setup = await api(origin, "POST", "/api/auth/setup", {
					username: "upload_boundary_admin",
					password: "UploadBoundaryPassword!2026",
				});
				expect(setup.status).toBe(201);
				const adminCookie = cookie(setup.headers);
				const system = await api(
					origin,
					"POST",
					"/api/inventory/systems",
					{ code: "QA-BOUNDARY", name: "隔离系统" },
					adminCookie,
				);
				expect(system.status).toBe(201);
				const systemId = nonempty(record(system.body).id);
				const agentId = `upload-boundary-${extension}`;
				const enrollment = await api(
					origin,
					"POST",
					"/api/agents/enroll",
					{
						agentId,
						label: "隔离 Agent 夹具",
						hostname: "qa-host",
						osType: "linux",
						osDistro: "fixture",
						osArch: "amd64",
						agentVersion: "qa",
						systemId,
					},
					adminCookie,
				);
				expect(enrollment.status).toBe(201);
				const credentials = record(enrollment.body);
				const document = readFileSync(fileURLToPath(new URL(`./fixtures/step4-notice.${extension}`, import.meta.url)));
				const notice = await api(origin, "POST", "/api/notices", document, adminCookie, {
					"x-filename": `uploaded.${extension}`,
					"content-type":
						extension === "pdf"
							? "application/pdf"
							: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
				});
				expect(notice.status).toBe(201);
				expect(modelSawNotice).toBe(true);
				const noticeId = nonempty(record(record(notice.body).record).id);
				const campaign = await api(
					origin,
					"POST",
					"/api/campaigns",
					{
						noticeId,
						title: "隔离文档命令边界",
						riskType: "配置基线",
						scopeSummary: "仅隔离终端",
						deadlineAt: Date.now() + 86_400_000,
						approveFileContentProbe: true,
						autoInspect: false,
					},
					adminCookie,
				);
				expect(campaign.status).toBe(201);
				const campaignId = nonempty(record(record(campaign.body).campaign).id);
				const frames: Array<Record<string, unknown>> = [];
				const socket = new WebSocket(`${origin.replace(/^https:/, "wss:")}/ws/agent`, {
					rejectUnauthorized: false,
					headers: { Authorization: `Bearer ${nonempty(credentials.token)}` },
				});
				session.socket = socket;
				await new Promise<void>((resolveOpen, reject) => {
					socket.once("open", resolveOpen);
					socket.once("error", reject);
				});
				socket.on("message", (raw: Buffer) => {
					const frame = record(JSON.parse(raw.toString()) as unknown);
					frames.push(frame);
					if (frame.t === "readonly_probe") {
						const output = Buffer.from(
							JSON.stringify({
								probe: "readonly_command",
								commandId: "file_grep",
								subject: "/etc/nginx/nginx.conf",
								pattern: "server_tokens",
								tool: "grep",
								exitCode: -1,
								stdout: "",
								complete: false,
								matched: false,
								status: "unassessed",
							}),
						);
						socket.send(
							JSON.stringify({ t: "data", reqId: frame.reqId, seq: 0, b64: output.toString("base64"), done: true }),
						);
						socket.send(
							JSON.stringify({
								t: "result",
								reqId: frame.reqId,
								ok: true,
								sha256: createHash("sha256").update(output).digest("hex"),
								jobKind: "probe",
							}),
						);
					}
				});
				const deviceSecret = Buffer.from(nonempty(credentials.deviceSecret), "base64");
				const bootId = `upload-boundary-boot-${extension}`;
				const ts = Date.now();
				const nonce = randomBytes(16).toString("hex");
				const sig = createHmac("sha256", deviceSecret)
					.update(`SENTINEL-HELLO-v2|${agentId}|${bootId}|${ts}|${nonce}|0|`)
					.digest("hex");
				socket.send(
					JSON.stringify({
						t: "hello",
						agentId,
						hostname: "qa-host",
						osType: "linux",
						osDistro: "fixture",
						osArch: "amd64",
						ipAddrs: [],
						agentVersion: "qa",
						guardEnabled: true,
						bootId,
						pendingAudits: [],
						syncVersion: 2,
						walTip: { sequence: 0, signature: "" },
						authProof: { ts, nonce, sig },
					}),
				);
				await eventually(() => frames.some((frame) => frame.t === "welcome"), "Agent welcome");
				const inspect = await api(
					origin,
					"POST",
					`/api/campaigns/${campaignId}/auto-inspect`,
					{
						systemIds: [systemId],
						refreshInventory: false,
					},
					adminCookie,
				);
				expect(inspect.status).toBe(200);
				const commandFrames = frames.filter((frame) => frame.t === "readonly_probe");
				expect(commandFrames).toHaveLength(1);
				const command = commandFrames[0];
				expect(command).toEqual({
					t: "readonly_probe",
					reqId: expect.any(String),
					probeKey: "readonly_command",
					params: {
						commandId: "file_grep",
						subject: "/etc/nginx/nginx.conf",
						pattern: "server_tokens",
						expect: "report_only",
					},
					timeoutMs: expect.any(Number),
				});
				expect(JSON.stringify(command)).not.toContain(document.toString("base64"));
				expect(JSON.stringify(command)).not.toContain("Apache Tomcat 9.0.80");
				const allDownlinkFrames = JSON.stringify(frames);
				expect(allDownlinkFrames).not.toContain(document.toString("base64"));
				expect(allDownlinkFrames).not.toContain("Apache Tomcat 9.0.80");
				const db = openDatabase(join(directory, "sentinel.db"));
				try {
					const rows = db
						.prepare(
							"SELECT verdict, source_type, evidence_text FROM inspection_results WHERE campaign_id = ? AND system_id = ?",
						)
						.all(campaignId, systemId) as Array<{ verdict: string; source_type: string; evidence_text: string }>;
					expect(rows).toMatchObject([
						{
							source_type: "agent_auto",
							verdict: "na",
							evidence_text: expect.stringContaining("UNASSESSED_COLLECTED"),
						},
					]);
				} finally {
					db.close();
				}
			},
		);
	}
});
