/** Independent HTTP/WSS manager: no project executor, container, or attack tooling. */
import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import {
	createServer as createHttpServer,
	type Server as HttpServer,
	type IncomingMessage,
	type ServerResponse,
} from "node:http";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { join, relative, resolve, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { Duplex } from "node:stream";
import { WebSocket, WebSocketServer } from "ws";
import { z } from "zod";
import { type AgentAuditEvent, createAgentStore, InitialEnrollmentRecoveryConflict } from "./agent-store.js";
import { readAgentsManualDocx } from "./agents/agents-manual.js";
import { validateProbeSpec } from "./agents/probe-compiler.js";
import {
	type AuthPrincipal,
	allPermissions,
	authenticateConsoleCredentials,
	clearSessionCookie,
	createAuth,
	createConsoleUser,
	createLoginLimiter,
	createRateLimiter,
	deleteConsoleUser,
	gateCookie,
	hasAnyPermission,
	hasGate,
	isGateExempt,
	issueSession,
	listConsoleUsers,
	primaryAdminPrincipal,
	readStoredAuth,
	resolveSessionPrincipal,
	revokeSessions,
	revokeUserSession,
	sessionCookie,
	type UserPermission,
	updateConsoleUser,
	userRoles,
} from "./auth.js";
import { BusinessHttpError, createBusinessApi } from "./business-api.js";
import { ensureMasterKey, ensureTls, type ServerConfig } from "./config.js";
import { openDatabase } from "./db.js";
import { AgentGateway } from "./endpoint/agent-gateway.js";
import { createAgentJobStore } from "./endpoint/agent-job-store.js";
import { probeKeySchema, safeIdSchema, sbomScopesSchema } from "./endpoint/agent-protocol.js";
import {
	AgentAuditService,
	deriveAgentOfflineReason,
	EndpointAuthenticationError,
	extractAuditOfflineInfo,
	ImmutableAuditConflictError,
	InvalidGuardEventError,
	InvalidGuardSignatureError,
	ManualRequestConflictError,
	parseGuardBatch,
	parseGuardEvent,
	redactAuditEvent,
} from "./endpoint/audit-service.js";
import { AgentExitAuth } from "./endpoint/exit-auth.js";
import { sendImNotification } from "./im/notify-app.js";
import {
	type ImConfig,
	imConfigView,
	loadImConfig,
	resolveIncomingImConfig,
	saveImConfig,
} from "./im/notify-webhook.js";
import { collectAllPages } from "./lib/pagination.js";
import { LlmCheckpointBusyError, LlmCheckpointLeaseLostError } from "./llm/checkpoint-store.js";
import type { StructuredLlm } from "./llm/llm-client.js";

type NodeServer = HttpServer | HttpsServer;
const maxJsonBytes = 1024 * 1024;
const MAX_LIVE_AGENT_IM_PER_MINUTE = 20;
const id = safeIdSchema;
const text = z.string().min(1).max(2048);
const listPage = z.object({
	limit: z.coerce.number().int().min(1).max(500).optional(),
	offset: z.coerce.number().int().nonnegative().optional(),
});
const scopes = sbomScopesSchema;
const manualRequestId = z.string().regex(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i);
const probeRequest = z.strictObject({
	probeKey: probeKeySchema,
	params: z.record(z.string(), z.union([z.string().max(2048), z.number().finite(), z.boolean(), z.null()])),
	timeoutMs: z.number().int().min(1).max(300_000).optional(),
	requestId: manualRequestId.optional(),
});
const agentIdentity = z.strictObject({
	agentId: id,
	hostname: z.string().min(1).max(256),
	osType: z.enum(["windows", "linux", "kylinos"]),
	osDistro: z.string().min(1).max(256),
	osArch: z.enum(["amd64", "arm64"]),
	agentVersion: z.string().min(1).max(256),
	label: z.string().min(1).max(128),
	systemId: id.optional(),
});

function hasUnsafeRawUrlPath(rawUrl: string): boolean {
	const rawPathOnly = rawUrl.split("?")[0] ?? rawUrl;
	return (
		!rawUrl.startsWith("/") ||
		rawUrl.startsWith("//") ||
		rawUrl.startsWith("/\\") ||
		/(^|\/)\.\.(\/|$)|%2e%2e|%2f|%5c|\\/i.test(rawPathOnly)
	);
}

export class HttpFailure extends Error {
	readonly status: number;
	constructor(status: number, message: string) {
		super(message);
		this.status = status;
	}
}
function json(response: ServerResponse, status: number, value: unknown): void {
	const body = JSON.stringify(value);
	response.writeHead(status, {
		"content-type": "application/json; charset=utf-8",
		"cache-control": "no-store",
		"x-content-type-options": "nosniff",
		"x-frame-options": "DENY",
		"referrer-policy": "no-referrer",
		...(status === 413 ? { connection: "close" } : {}),
	});
	response.end(body);
}
function bearer(request: IncomingMessage): string | null {
	const offered = request.headers.authorization;
	const match = /^Bearer ([A-Za-z0-9_-]{32,4096})$/.exec(offered ?? "");
	return match?.[1] ?? null;
}
function loopback(address: string | undefined): boolean {
	return address === "127.0.0.1" || address === "::1" || address === "::ffff:127.0.0.1";
}
function sameOrigin(request: IncomingMessage): boolean {
	const fetchSite = request.headers["sec-fetch-site"];
	if (typeof fetchSite === "string") {
		const lowered = fetchSite.toLowerCase();
		if (lowered === "cross-site" || lowered === "same-site") return false;
	}
	const origin = request.headers.origin;
	if (origin) {
		try {
			return new URL(origin).host === request.headers.host;
		} catch {
			return false;
		}
	}
	const referer = request.headers.referer;
	if (referer) {
		try {
			return new URL(referer).host === request.headers.host;
		} catch {
			return false;
		}
	}
	return true;
}
function auditReportClass(event: AgentAuditEvent): "legacy_agent" | "guard_v2" | null {
	try {
		const parsed: unknown = JSON.parse(event.detailJson);
		if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed) || !("reportSource" in parsed))
			return null;
		if (parsed.reportSource === "guard_http_v2") return "guard_v2";
		return parsed.reportSource === "agent_ws" || parsed.reportSource === "guard_http" ? "legacy_agent" : null;
	} catch {
		return null;
	}
}
async function readJson(request: IncomingMessage): Promise<unknown> {
	if (!request.headers["content-type"]?.startsWith("application/json"))
		throw new HttpFailure(415, "Expected application/json");
	const declaredLength = Number(request.headers["content-length"]);
	if (Number.isFinite(declaredLength) && declaredLength > maxJsonBytes) {
		throw new HttpFailure(413, "JSON body too large");
	}
	const chunks: Buffer[] = [];
	let length = 0;
	for await (const chunk of request) {
		const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
		length += bytes.length;
		if (length > maxJsonBytes) throw new HttpFailure(413, "JSON body too large");
		chunks.push(bytes);
	}
	if (length === 0) throw new HttpFailure(400, "Missing JSON body");
	try {
		return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
	} catch {
		throw new HttpFailure(400, "Invalid JSON body");
	}
}
function queryPage(url: URL) {
	const parsed = listPage.parse({
		limit: url.searchParams.get("limit") ?? undefined,
		offset: url.searchParams.get("offset") ?? undefined,
	});
	return { limit: parsed.limit ?? 50, offset: parsed.offset ?? 0 };
}
function noCacheFile(response: ServerResponse, path: string, type: string): void {
	response.writeHead(200, {
		"content-type": type,
		"cache-control": "no-store",
		"x-content-type-options": "nosniff",
		"x-frame-options": "DENY",
		"referrer-policy": "no-referrer",
		...(type.startsWith("text/html")
			? {
					"content-security-policy":
						"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'",
				}
			: {}),
	});
	response.end(readFileSync(path));
}
function serveStatic(response: ServerResponse, pathname: string, webuiDist: string): boolean {
	let decoded: string;
	try {
		decoded = decodeURIComponent(pathname);
	} catch {
		return false;
	}
	if (decoded.includes("\\") || decoded.includes("\0") || decoded.split("/").includes("..")) return false;
	// On Windows, resolving `./` to the directory itself can leave the root
	// route on a different path from explicit `/index.html`.
	if (decoded === "/") decoded = "/index.html";
	const root = resolve(webuiDist);
	if (!existsSync(root)) return false;
	const rootReal = realpathSync(root);
	const file = resolve(root, `.${decoded}`);
	const rel = relative(root, file);
	if (rel.startsWith(`..${sep}`) || rel === ".." || rel.startsWith(sep)) return false;
	let selected = file;
	if (!existsSync(selected) || !statSync(selected).isFile()) {
		if (decoded.startsWith("/api/") || decoded.startsWith("/ws/") || decoded.includes(".")) return false;
		selected = join(root, "index.html");
	}
	if (!existsSync(selected) || !statSync(selected).isFile()) return false;
	const realSelected = realpathSync(selected);
	const realRelative = relative(rootReal, realSelected);
	if (realRelative.startsWith(`..${sep}`) || realRelative === ".." || realRelative.startsWith(sep)) return false;
	const extension = selected.slice(selected.lastIndexOf(".")).toLowerCase();
	const mime: Record<string, string> = {
		".html": "text/html; charset=utf-8",
		".js": "text/javascript; charset=utf-8",
		".css": "text/css; charset=utf-8",
		".svg": "image/svg+xml",
		".png": "image/png",
		".ico": "image/x-icon",
		".json": "application/json",
	};
	noCacheFile(response, realSelected, mime[extension] ?? "application/octet-stream");
	return true;
}
function publicFillAssets(webuiDist: string): Set<string> {
	const entry = join(webuiDist, "fill.html");
	if (!existsSync(entry)) return new Set();
	const html = readFileSync(entry, "utf8");
	const paths = new Set<string>();
	for (const match of html.matchAll(/(?:src|href)="(\/assets\/[A-Za-z0-9_.-]+)"/g)) {
		if (match[1]) paths.add(match[1]);
	}
	return paths;
}
async function listen(server: NodeServer, port: number, host: string): Promise<number> {
	await new Promise<void>((accept, reject) => {
		server.once("error", reject);
		server.listen(port, host, () => {
			server.off("error", reject);
			accept();
		});
	});
	return (server.address() as AddressInfo).port;
}
async function close(server: NodeServer): Promise<void> {
	if (!server.listening) return;
	await new Promise<void>((accept, reject) => server.close((error) => (error ? reject(error) : accept())));
}

export interface ManagerInstance {
	readonly config: ServerConfig;
	readonly gateway: AgentGateway;
	readonly audit: AgentAuditService;
	readonly store: ReturnType<typeof createAgentStore>;
	readonly certPin: string | null;
	listen(): Promise<{ port: number; gatewayPort: number | null }>;
	close(): Promise<void>;
}

export function createManagerServer(
	config: ServerConfig,
	options: {
		database?: DatabaseSync;
		masterKey?: Buffer;
		notify?: (event: AgentAuditEvent) => Promise<void> | void;
		llm?: StructuredLlm;
	} = {},
): ManagerInstance {
	const masterKey = options.masterKey ?? ensureMasterKey(config.dataDir);
	const tls = config.tls ? ensureTls(config.dataDir) : null;
	let auth = readStoredAuth(config.dataDir);
	const db = options.database ?? openDatabase(join(config.dataDir, "sentinel.db"));
	const ownsDb = options.database === undefined;
	const store = createAgentStore(db, masterKey);
	const jobStore = createAgentJobStore(db);
	jobStore.reconcileDispatchStatuses();
	const exitAuth = new AgentExitAuth(store);
	const consoleWs = new WebSocketServer({ noServer: true, maxPayload: maxJsonBytes });
	const consoleClients = new Map<WebSocket, AuthPrincipal>();
	const limiter = createLoginLimiter();
	const fillLimiter = createRateLimiter(20, 60_000);
	const createRequestThrottle = (maxRequests: number, windowMs: number) => {
		const hits = new Map<string, number[]>();
		return (key: string): boolean => {
			const now = Date.now();
			const cutoff = now - windowMs;
			const bucket = hits.get(key) ?? [];
			let keep = 0;
			while (keep < bucket.length && (bucket[keep] ?? 0) <= cutoff) keep += 1;
			if (keep > 0) bucket.splice(0, keep);
			if (bucket.length >= maxRequests) {
				hits.set(key, bucket);
				return false;
			}
			bucket.push(now);
			hits.set(key, bucket);
			if (hits.size > 4096) {
				const oldest = hits.keys().next().value;
				if (oldest !== undefined) hits.delete(oldest);
			}
			return true;
		};
	};
	const agentAbnormalExitThrottle = createRequestThrottle(30, 60_000);
	const guardV2AbnormalExitThrottle = createRequestThrottle(60, 60_000);
	const guardV2KillThrottle = createRequestThrottle(60, 60_000);
	const guardHeartbeatThrottle = createRequestThrottle(30, 60_000);
	const agentDownloadThrottle = createRequestThrottle(30, 60_000);
	const fillAssets = publicFillAssets(config.webuiDist);
	const notified = new Set<string>();
	// Only Agent-reported live alerts spend this durable budget. Manager-detected disconnects and
	// exit-code lockouts remain immediate; WAL replay has its own 20-detail-plus-summary policy.
	const liveImAlertCount = db.prepare(`SELECT COUNT(*) AS count,
		SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) AS criticalCount
		FROM agent_audit_events WHERE agent_id=? AND recorded_at>=? AND severity IN ('high','critical')
		AND (CASE WHEN json_valid(detail_json) THEN json_extract(detail_json,'$.reportSource') END)
			IN ('agent_ws','guard_http')`);
	const guardV2ImAlertCount = db.prepare(`SELECT COUNT(*) AS count,
		SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) AS criticalCount
		FROM agent_audit_events WHERE agent_id=? AND recorded_at>=? AND severity IN ('high','critical')
		AND (CASE WHEN json_valid(detail_json) THEN json_extract(detail_json,'$.reportSource') END)
			= 'guard_http_v2'`);
	const sanitizeAlertText = (value: string, max = 256): string => {
		let cleaned = "";
		for (let i = 0; i < value.length; i += 1) {
			const code = value.charCodeAt(i);
			cleaned += code < 32 || code === 127 ? " " : (value[i] ?? "");
		}
		return cleaned
			.replace(/[`*_[\]()#<>]/g, "")
			.trim()
			.slice(0, max);
	};
	let business: ReturnType<typeof createBusinessApi> | undefined;
	const disconnectUserSockets = (userId: string): void => {
		for (const [socket, principal] of consoleClients) {
			if (principal.id === userId) {
				consoleClients.delete(socket);
				try {
					socket.close(4001, "Session revoked");
				} catch {
					socket.terminate();
				}
			}
		}
	};
	const broadcast = (event: object, requiredPermissions?: readonly UserPermission[], targetAgentId?: string): void => {
		const body = JSON.stringify(event);
		for (const client of consoleWs.clients) {
			if (client.readyState !== WebSocket.OPEN) continue;
			const principal = consoleClients.get(client);
			if (!principal) continue;
			if (requiredPermissions && requiredPermissions.length > 0 && !hasAnyPermission(principal, requiredPermissions)) {
				continue;
			}
			if (targetAgentId && principal.role !== "admin" && !business?.canAccessAgent(principal, targetAgentId)) {
				continue;
			}
			if (client.bufferedAmount > maxJsonBytes) continue;
			client.send(body);
		}
	};
	const alert = async (event: AgentAuditEvent): Promise<void> => {
		broadcast(
			{ t: "agent_alert", event: redactAuditEvent(event) },
			["agents:read", "agents:manage", "exit_audit:read", "exit_audit:approve"],
			event.agentId,
		);
		if (event.severity !== "critical" && event.severity !== "high") return;
		if (notified.has(event.id)) return;
		if (notified.size >= 10_000) {
			const oldest = notified.values().next().value;
			if (oldest !== undefined) notified.delete(oldest);
		}
		notified.add(event.id);
		const reportClass = auditReportClass(event);
		if (reportClass && !(reportClass === "guard_v2" && event.eventType === "guard_detected_kill")) {
			const row = (reportClass === "guard_v2" ? guardV2ImAlertCount : liveImAlertCount).get(
				event.agentId,
				Date.now() - 60_000,
			) as { count: number; criticalCount: number | null } | undefined;
			if (
				(row?.count ?? 0) > MAX_LIVE_AGENT_IM_PER_MINUTE &&
				!(event.severity === "critical" && row?.criticalCount === 1)
			)
				return;
		}
		const offlineInfo = extractAuditOfflineInfo(event);
		const safeHost = sanitizeAlertText(event.hostname, 128);
		const safeAgentId = sanitizeAlertText(event.agentId, 160);
		const safeReason = sanitizeAlertText(offlineInfo.offlineReason, 512);
		const safeKiller = offlineInfo.killerApp ? sanitizeAlertText(offlineInfo.killerApp, 160) : null;
		if (options.notify) await options.notify(redactAuditEvent(event));
		else if (event.eventType === "agent_job_result_quarantined")
			await sendImNotification(config.dataDir, {
				title: `Agent 任务结果隔离待管理员核查：${safeHost}`,
				markdown: `终端 ${safeHost} (${safeAgentId}) 的任务结果已保全为隔离证据，尚未作为业务扫描结论入库。请管理员核查任务隔离列表；勿误判为终端异常离线或扫描完成。`,
				urgent: true,
			});
		else
			await sendImNotification(config.dataDir, {
				title: `终端异常离线告警：${safeHost} (${event.eventType})`,
				markdown: `终端 ${safeHost} (${safeAgentId}) 触发异常离线\n离线原因：${safeReason}${safeKiller ? `\n终止应用：${safeKiller}` : ""}`,
				urgent: true,
			});
	};
	const broadcastPresence = (agent: ReturnType<typeof store.getAgent> extends infer T ? Exclude<T, null> : never) => {
		const recent = store.listAudit(agent.id, { limit: 10 });
		const enriched = {
			...agent,
			...deriveAgentOfflineReason(agent, recent, store.getGuardSessionNonce(agent.id) ?? ""),
		};
		broadcast(
			{ t: "agent_presence", agent: enriched },
			["agents:read", "agents:manage", "exit_audit:read", "exit_audit:approve"],
			agent.id,
		);
	};
	const gateway = new AgentGateway({
		store,
		jobStore,
		offlineExitEnabled: true,
		authorizeJobReplay: (job) => business?.authorizeJobReplay(job) ?? false,
		onDurableJobResult: (job, result) => {
			if (!business) throw new Error("Business result service is not ready");
			return business.applyDurableJobResult(job, result);
		},
		verifyExit: (agentId, frame) => {
			const reply = exitAuth.verifyExit(agentId, frame);
			if (reply.t === "exit_denied" && frame.authId) {
				const authorization = store.getExitAuthorization(frame.authId);
				if (authorization?.status === "locked" && authorization.attempts === 5)
					for (const event of store.listAudit(agentId, { limit: 10 })) {
						if (event.eventType !== "exit_code_wrong") continue;
						let parsed: unknown;
						try {
							parsed = JSON.parse(event.detailJson);
						} catch {
							continue;
						}
						if (
							parsed &&
							typeof parsed === "object" &&
							(parsed as Record<string, unknown>).authId === frame.authId &&
							(parsed as Record<string, unknown>).locked === true
						) {
							void alert(event);
							break;
						}
					}
			}
			return reply;
		},
		onAudit: alert,
		onPresenceChange: broadcastPresence,
		onError: (error) => console.warn("agent gateway:", error.message),
	});
	const audit = new AgentAuditService(db, store, {
		gateway,
		exitAuth,
		downloadsDir: config.downloadsDir,
		onAlert: alert,
		onPresenceChange: broadcastPresence,
	});
	let managerPort = config.port;
	const businessApi = createBusinessApi({
		db,
		dataDir: config.dataDir,
		refreshPrincipal: (request) => resolveSessionPrincipal(config.dataDir, auth, request.headers),
		gateway,
		agentStore: store,
		jobStore,
		fillBaseUrl: () =>
			process.env.SENTINEL_PUBLIC_BASE_URL ?? `${config.tls ? "https" : "http"}://127.0.0.1:${managerPort}`,
		onAssignmentsChanged: (userIds) => {
			for (const uid of userIds) disconnectUserSockets(uid);
		},
		...(options.llm ? { llm: options.llm } : {}),
	});
	business = businessApi;
	businessApi.reconcilePartialInventoryStages();

	const handlePublic = async (
		request: IncomingMessage,
		response: ServerResponse,
		pathname: string,
	): Promise<boolean> => {
		if (request.method === "POST" && pathname === "/api/agents/v1/guard-heartbeat") {
			const token = bearer(request);
			if (!token) throw new HttpFailure(401, "Guard bearer required");
			const parsedHeartbeat = z
				.strictObject({
					agentId: id,
					bootId: id,
					nonce: z.string().regex(/^[a-f0-9]{32}$/),
					occurredAt: z.number().int().nonnegative(),
					signature: z.string().regex(/^[a-f0-9]{64}$/),
				})
				.safeParse(await readJson(request));
			if (!parsedHeartbeat.success) throw new InvalidGuardEventError("Invalid guard heartbeat");
			const body = parsedHeartbeat.data;
			if (!audit.authenticateGuardBearer(body.agentId, token)) {
				throw new EndpointAuthenticationError("Invalid Guard bearer");
			}
			if (!guardHeartbeatThrottle(`guard:${body.agentId}`)) {
				throw new HttpFailure(429, "Guard heartbeat rate limit exceeded");
			}
			const result = await audit.reportGuardHeartbeat(token, body);
			json(response, 202, { ok: true, ...result });
			return true;
		}
		if (request.method === "POST" && pathname === "/api/agents/v1/abnormal-exit") {
			const address = request.socket.remoteAddress ?? "unknown";
			const token = bearer(request);
			if (!token) throw new HttpFailure(401, "Endpoint token required");
			const incoming = await readJson(request);
			const payload = parseGuardEvent(incoming);
			const batch = payload ? null : parseGuardBatch(incoming);
			if (!payload && !batch) throw new InvalidGuardEventError("Invalid guard event");
			const agentId = payload?.agentId ?? batch?.agentId ?? "";
			const v2 = payload ? payload.guardKeyVersion === 2 : batch?.events.every((event) => event.guardKeyVersion === 2);
			if (v2) {
				// The Guard has a separate credential and budget. Agent-token or shared-IP
				// flooding must not consume its kill/shutdown reporting allowance.
				if (!audit.authenticateGuardBearer(agentId, token)) {
					throw new EndpointAuthenticationError("Invalid Guard bearer");
				}
				const killReport =
					payload?.eventType === "guard_detected_kill" ||
					batch?.events.some((event) => event.eventType === "guard_detected_kill");
				const budget = killReport ? guardV2KillThrottle : guardV2AbnormalExitThrottle;
				if (!budget(`guard:${agentId}`)) {
					throw new HttpFailure(429, "Guard abnormal-exit rate limit exceeded");
				}
			} else {
				if (!agentAbnormalExitThrottle(`ip:${address}`)) {
					throw new HttpFailure(429, "Endpoint abnormal-exit rate limit exceeded");
				}
				const authenticated = store.authenticateToken(token);
				const agent = store.getAgent(agentId);
				if (!authenticated || !agent || authenticated.id !== agent.tokenId) {
					throw new EndpointAuthenticationError("Invalid endpoint token");
				}
				if (!agentAbnormalExitThrottle(`agent:${agent.id}`)) {
					throw new HttpFailure(429, "Endpoint abnormal-exit rate limit exceeded");
				}
			}
			if (batch) {
				const result = await audit.reportGuardBatch(token, batch);
				json(response, 202, { ok: true, ...result });
			} else {
				const stored = await audit.reportAbnormalExit(token, payload);
				json(response, 202, { ok: true, eventId: stored?.id ?? null });
			}
			return true;
		}
		const download = /^\/api\/agents\/v1\/downloads\/([a-z0-9-]+)$/.exec(pathname);
		if (request.method === "GET" && download) {
			const address = request.socket.remoteAddress ?? "unknown";
			if (!agentDownloadThrottle(`dl:${address}`)) {
				throw new HttpFailure(429, "Agent download rate limit exceeded");
			}
			const token = bearer(request);
			const validAgentToken = Boolean(token && store.authenticateToken(token));
			if (!validAgentToken) {
				const principal = hasGate(config.gateToken, request.headers)
					? resolveSessionPrincipal(config.dataDir, auth, request.headers)
					: null;
				if (!principal) throw new HttpFailure(401, "Endpoint token required");
				if (!sameOrigin(request)) throw new HttpFailure(403, "Cross-origin request denied");
				if (!hasAnyPermission(principal, ["agents:read", "agents:manage"]))
					throw new HttpFailure(403, "当前账号缺少下载终端安装包的权限");
			}
			let file: ReturnType<typeof audit.getDownload>;
			try {
				file = audit.getDownload(download[1] ?? "");
			} catch (error) {
				const msg = error instanceof Error ? error.message : "Download unavailable";
				if (msg.includes("Unsupported agent platform")) throw new HttpFailure(400, msg);
				if (
					error &&
					typeof error === "object" &&
					"code" in error &&
					(error.code === "ENOENT" || error.code === "ENOTDIR")
				) {
					throw new HttpFailure(404, "未找到对应平台的客户端安装包文件，请确认安装包已构建并位于下载目录");
				}
				throw new HttpFailure(404, msg);
			}
			response.writeHead(200, {
				"content-type": file.contentType,
				"content-length": file.bytes,
				"content-disposition": `attachment; filename="${file.filename}"`,
				"cache-control": "no-store",
				"x-content-type-options": "nosniff",
				"x-frame-options": "DENY",
				"referrer-policy": "no-referrer",
				"content-security-policy": "default-src 'none'; sandbox",
			});
			file.stream.pipe(response);
			return true;
		}
		return false;
	};

	const requirePerm = (principal: AuthPrincipal, ...permissions: UserPermission[]): void => {
		if (!hasAnyPermission(principal, permissions)) throw new HttpFailure(403, "当前账号缺少执行该操作的权限");
	};
	const requireAdmin = (principal: AuthPrincipal): void => {
		if (principal.role !== "admin") throw new HttpFailure(403, "仅管理员账号可执行该操作");
	};
	const requireCurrentPrincipal = (
		request: IncomingMessage,
		permissions: readonly UserPermission[] = [],
		adminOnly = false,
	): AuthPrincipal => {
		const current = resolveSessionPrincipal(config.dataDir, auth, request.headers);
		if (!current) throw new HttpFailure(403, "请求处理期间账号会话已失效");
		if (adminOnly) requireAdmin(current);
		if (permissions.length > 0) requirePerm(current, ...permissions);
		return current;
	};
	const requireCurrentAgentManager = (request: IncomingMessage, agentId: string): void => {
		const current = requireCurrentPrincipal(request, ["agents:manage"]);
		if (!businessApi.canManageAgent(current, agentId)) {
			throw new HttpFailure(403, "仅管理员或已完整分配该系统资产的账号可对该终端执行操作");
		}
	};

	const handleAdmin = async (
		request: IncomingMessage,
		response: ServerResponse,
		pathname: string,
		url: URL,
		principal: AuthPrincipal,
	): Promise<boolean> => {
		if (pathname === "/api/users" && request.method === "GET") {
			requireAdmin(principal);
			if (!auth) throw new HttpFailure(401, "Administrator not configured");
			json(response, 200, { users: listConsoleUsers(config.dataDir, auth), allPermissions });
			return true;
		}
		if (pathname === "/api/users" && request.method === "POST") {
			requireAdmin(principal);
			if (!auth) throw new HttpFailure(401, "Administrator not configured");
			const body = z
				.strictObject({
					username: z.string().trim().min(1).max(40),
					password: z.string().min(12).max(256),
					displayName: z.string().max(80).optional(),
					role: z.enum(userRoles),
					permissions: z.array(z.string().max(64)).max(64).optional(),
					assignedSystemIds: z.array(z.string().max(160)).max(1000).optional(),
					assignedComponentIds: z.array(z.string().max(160)).max(1000).optional(),
					enabled: z.boolean().optional(),
				})
				.parse(await readJson(request));
			const currentAdmin = requireCurrentPrincipal(request, [], true);
			try {
				const user = createConsoleUser(config.dataDir, auth, {
					username: body.username,
					password: body.password,
					role: body.role,
					createdBy: currentAdmin.username,
					...(body.displayName !== undefined ? { displayName: body.displayName } : {}),
					...(body.permissions !== undefined ? { permissions: body.permissions } : {}),
					...(body.assignedSystemIds !== undefined ? { assignedSystemIds: body.assignedSystemIds } : {}),
					...(body.assignedComponentIds !== undefined ? { assignedComponentIds: body.assignedComponentIds } : {}),
					...(body.enabled !== undefined ? { enabled: body.enabled } : {}),
				});
				json(response, 201, { user });
			} catch (error) {
				const msg = error instanceof Error ? error.message : "创建用户失败";
				throw new HttpFailure(msg.includes("已存在") ? 409 : 400, msg);
			}
			return true;
		}
		const userIdMatch = /^\/api\/users\/([A-Za-z0-9_.:-]+)$/.exec(pathname);
		if (userIdMatch) {
			requireAdmin(principal);
			const targetId = userIdMatch[1] ?? "";
			if (request.method === "PATCH") {
				const body = z
					.strictObject({
						displayName: z.string().max(80).optional(),
						role: z.enum(userRoles).optional(),
						permissions: z.array(z.string().max(64)).max(64).optional(),
						assignedSystemIds: z.array(z.string().max(160)).max(1000).optional(),
						assignedComponentIds: z.array(z.string().max(160)).max(1000).optional(),
						componentScopedSystemIds: z.array(z.string().max(160)).max(1000).optional(),
						enabled: z.boolean().optional(),
						password: z.string().min(12).max(256).optional(),
					})
					.parse(await readJson(request));
				const currentAdmin = requireCurrentPrincipal(request, [], true);
				try {
					const user = updateConsoleUser(
						config.dataDir,
						targetId,
						{
							...(body.displayName !== undefined ? { displayName: body.displayName } : {}),
							...(body.role !== undefined ? { role: body.role } : {}),
							...(body.permissions !== undefined ? { permissions: body.permissions } : {}),
							...(body.assignedSystemIds !== undefined ? { assignedSystemIds: body.assignedSystemIds } : {}),
							...(body.assignedComponentIds !== undefined ? { assignedComponentIds: body.assignedComponentIds } : {}),
							...(body.componentScopedSystemIds !== undefined
								? { componentScopedSystemIds: body.componentScopedSystemIds }
								: {}),
							...(body.enabled !== undefined ? { enabled: body.enabled } : {}),
							...(body.password !== undefined ? { password: body.password } : {}),
						},
						currentAdmin.id,
					);
					if (
						body.enabled === false ||
						body.password !== undefined ||
						body.role !== undefined ||
						body.permissions !== undefined ||
						body.assignedSystemIds !== undefined ||
						body.assignedComponentIds !== undefined ||
						body.componentScopedSystemIds !== undefined
					) {
						disconnectUserSockets(targetId);
					}
					json(response, 200, { user });
				} catch (error) {
					const msg = error instanceof Error ? error.message : "更新用户失败";
					throw new HttpFailure(msg.includes("不存在") ? 404 : 400, msg);
				}
				return true;
			}
			if (request.method === "DELETE") {
				try {
					const deleted = deleteConsoleUser(config.dataDir, targetId, principal.username);
					if (deleted) disconnectUserSockets(targetId);
					json(response, 200, { deleted });
				} catch (error) {
					throw new HttpFailure(400, error instanceof Error ? error.message : "删除用户失败");
				}
				return true;
			}
		}
		if (pathname === "/api/agents" && request.method === "GET") {
			requirePerm(
				principal,
				"agents:read",
				"agents:manage",
				"exit_audit:read",
				"exit_audit:approve",
				"inventory:read",
				"inventory:write",
			);
			const paging = queryPage(url);
			const allowedAgents = businessApi.resolveAllowedAgentIds(principal);
			const canViewExitSummary = hasAnyPermission(principal, [
				"agents:read",
				"agents:manage",
				"exit_audit:read",
				"exit_audit:approve",
			]);
			const sanitizeAgent = <
				T extends {
					offlineReason: string;
					killerApp: string | null;
					abnormalMarked: boolean;
					abnormalRecovered: boolean;
					abnormalCount: number;
					lastAbnormalAt: number | null;
				},
			>(
				item: T,
			): T =>
				canViewExitSummary
					? item
					: {
							...item,
							offlineReason: "",
							killerApp: null,
							abnormalMarked: false,
							abnormalRecovered: false,
							abnormalCount: 0,
							lastAbnormalAt: null,
						};
			const pendingJobsMap = jobStore.pendingCountsByAgent();
			const withPendingCount = <T extends { id: string }>(item: T) => ({
				...item,
				pendingJobsCount: pendingJobsMap.get(item.id) ?? 0,
			});
			if (allowedAgents) {
				const visible = collectAllPages((offset) => audit.listAgents({ limit: 200, offset }))
					.filter((item) => allowedAgents.has(item.id))
					.map(sanitizeAgent)
					.map(withPendingCount);
				json(response, 200, { agents: visible.slice(paging.offset, paging.offset + paging.limit) });
			} else {
				json(response, 200, { agents: audit.listAgents(paging).map(sanitizeAgent).map(withPendingCount) });
			}
			return true;
		}
		if (pathname === "/api/agents/tokens" && request.method === "GET") {
			requirePerm(principal, "agents:read", "agents:manage");
			const paging = queryPage(url);
			const allowedSystems = businessApi.resolveAllowedSystemIds(principal);
			if (allowedSystems) {
				const visible = collectAllPages((offset) => audit.listTokens({ limit: 200, offset })).filter((t) =>
					businessApi.canManageAgentToken(principal, t.id),
				);
				json(response, 200, { tokens: visible.slice(paging.offset, paging.offset + paging.limit) });
			} else {
				json(response, 200, { tokens: audit.listTokens(paging) });
			}
			return true;
		}
		if (pathname === "/api/agents/tokens" && request.method === "POST") {
			requirePerm(principal, "agents:manage");
			const input = z.strictObject({ label: text, defaultSystemId: id.nullish() }).parse(await readJson(request));
			const current = requireCurrentPrincipal(request, ["agents:manage"]);
			if (current.role !== "admin") {
				if (!input.defaultSystemId || !businessApi.canManageSystem(current, input.defaultSystemId)) {
					throw new HttpFailure(403, "普通用户签发注册令牌必须绑定已完整分配的业务系统");
				}
			}
			if (input.defaultSystemId && !businessApi.inventory.getSystem(input.defaultSystemId)) {
				throw new HttpFailure(current.role === "admin" ? 404 : 403, "目标业务系统不存在或未分配");
			}
			json(response, 201, audit.issueToken(input.label, input.defaultSystemId ?? null));
			return true;
		}
		const revoke = /^\/api\/agents\/tokens\/([A-Za-z0-9_.:-]+)\/revoke$/.exec(pathname);
		if (request.method === "POST" && revoke) {
			requirePerm(principal, "agents:manage");
			const tokenId = revoke[1] ?? "";
			if (principal.role !== "admin" && !businessApi.canManageAgentToken(principal, tokenId)) {
				throw new HttpFailure(403, "无权吊销关联其他业务系统终端的注册令牌");
			}
			json(response, 200, { revoked: audit.revokeToken(tokenId) });
			return true;
		}
		if (pathname === "/api/agents/enroll" && request.method === "POST") {
			requirePerm(principal, "agents:manage");
			const input = agentIdentity.parse(await readJson(request));
			const current = requireCurrentPrincipal(request, ["agents:manage"]);
			let bindSystemId: string | null = input.systemId ?? null;
			if (current.role !== "admin") {
				const allowedSystems = businessApi.resolveAllowedSystemIds(current);
				bindSystemId =
					input.systemId ??
					(allowedSystems
						? ([...allowedSystems].find(
								(sid) => Boolean(businessApi.inventory.getSystem(sid)) && businessApi.canManageSystem(current, sid),
							) ?? null)
						: null);
				if (!bindSystemId || !businessApi.canManageSystem(current, bindSystemId)) {
					throw new HttpFailure(403, "普通用户注册终端前须由管理员完整分配目标业务系统");
				}
			}
			if (bindSystemId && !businessApi.inventory.getSystem(bindSystemId)) {
				throw new HttpFailure(current.role === "admin" ? 404 : 403, "目标业务系统不存在或未分配");
			}
			if (store.getAgent(input.agentId)) throw new HttpFailure(409, "Agent identity already exists");
			const token = randomBytes(32).toString("base64url");
			const secret = randomBytes(32);
			// A Guard key can authorize an endpoint shutdown and must never be handed
			// to an ordinary user even if they may manage their assigned assets.
			const guardSecret = current.role === "admin" ? randomBytes(32) : null;
			try {
				const agent = store.transaction(() => {
					const tokenView = store.createToken({
						label: input.label,
						plainToken: token,
						defaultSystemId: bindSystemId,
						boundAgentId: input.agentId,
					});
					const created = store.createAgent({
						id: input.agentId,
						hostname: input.hostname,
						displayName: input.hostname,
						osType: input.osType,
						osDistro: input.osDistro,
						osArch: input.osArch,
						agentVersion: input.agentVersion,
						tokenId: tokenView.id,
						lastHeartbeatAt: 0,
						deviceSecret: secret,
						...(guardSecret ? { guardSecret } : {}),
					});
					if (bindSystemId) {
						businessApi.inventory.createAsset({
							systemId: bindSystemId,
							agentId: created.id,
							hostname: input.hostname,
							osType: input.osType,
							osArch: input.osArch,
						});
					}
					return created;
				});
				json(response, 201, {
					agent,
					token,
					deviceSecret: secret.toString("base64"),
					...(guardSecret ? { guardSecret: guardSecret.toString("base64") } : {}),
					certPin: tls?.certPin ?? null,
				});
			} finally {
				secret.fill(0);
				guardSecret?.fill(0);
			}
			return true;
		}
		const recoverInitial = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/recover-initial-enrollment$/.exec(pathname);
		if (request.method === "POST" && recoverInitial) {
			requireAdmin(principal);
			requirePerm(principal, "agents:manage");
			const agentId = recoverInitial[1] ?? "";
			const input = z.strictObject({ expectedTokenId: id, reason: text }).parse(await readJson(request));
			const currentAdmin = requireCurrentPrincipal(request, ["agents:manage"], true);
			if (!store.getAgent(agentId)) throw new HttpFailure(404, "Agent not found");
			const token = randomBytes(32).toString("base64url");
			const secret = randomBytes(32);
			const guardSecret = randomBytes(32);
			try {
				const recovered = store.recoverInitialEnrollment({
					agentId,
					expectedTokenId: input.expectedTokenId,
					plainToken: token,
					deviceSecret: secret,
					guardSecret,
					approvedBy: currentAdmin.username,
					reason: input.reason,
				});
				gateway.disconnectToken(input.expectedTokenId);
				json(response, 201, {
					agent: recovered.agent,
					tokenView: recovered.tokenView,
					token,
					deviceSecret: secret.toString("base64"),
					guardSecret: guardSecret.toString("base64"),
					certPin: tls?.certPin ?? null,
				});
			} catch (error) {
				if (error instanceof InitialEnrollmentRecoveryConflict) {
					throw new HttpFailure(409, "该终端已使用或首装状态已变化，禁止重置密钥");
				}
				throw error;
			} finally {
				secret.fill(0);
				guardSecret.fill(0);
			}
			return true;
		}
		const guardProvision = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/guard-key-provision$/.exec(pathname);
		if (request.method === "POST" && guardProvision) {
			requireAdmin(principal);
			requirePerm(principal, "agents:manage");
			const agentId = guardProvision[1] ?? "";
			const body = z
				.strictObject({ guardSecret: z.string().min(1).max(128), reason: text })
				.parse(await readJson(request));
			const guardSecret = Buffer.from(body.guardSecret, "base64");
			if (guardSecret.length !== 32 || guardSecret.toString("base64") !== body.guardSecret) {
				guardSecret.fill(0);
				throw new HttpFailure(400, "Guard key must be canonical Base64 for exactly 32 bytes");
			}
			try {
				const currentAdmin = requireCurrentPrincipal(request, ["agents:manage"], true);
				const agent = store.getAgent(agentId);
				if (!agent) throw new HttpFailure(404, "Agent not found");
				if (agent.online) throw new HttpFailure(409, "Stop the Agent before initial Guard key provisioning");
				let provisioned = false;
				store.transaction(() => {
					provisioned = store.initializeGuardSecret(agentId, guardSecret);
					if (!provisioned) return;
					store.appendAudit({
						agentId,
						hostname: agent.hostname,
						eventType: "guard_key_provisioned",
						severity: "info",
						detailJson: JSON.stringify({ approvedBy: currentAdmin.username, reason: body.reason }),
						occurredAt: Date.now(),
					});
				});
				if (!provisioned) {
					const existing = store.decryptGuardSecret(agentId);
					const same =
						existing !== null && existing.length === guardSecret.length && timingSafeEqual(existing, guardSecret);
					existing?.fill(0);
					if (!same)
						throw new HttpFailure(
							409,
							"Guard key is already provisioned; rotation requires a separate audited epoch migration",
						);
				}
				json(response, 200, { provisioned: true, alreadyProvisioned: !provisioned });
			} finally {
				guardSecret.fill(0);
			}
			return true;
		}
		if (pathname === "/api/agents/audits" && request.method === "GET") {
			requirePerm(principal, "exit_audit:read", "exit_audit:approve");
			const requestedAgent = url.searchParams.get("agentId") ?? undefined;
			const paging = queryPage(url);
			const allowedAgents = businessApi.resolveAllowedAgentIds(principal);
			if (allowedAgents) {
				if (requestedAgent && !allowedAgents.has(requestedAgent)) {
					throw new HttpFailure(403, "管理员尚未将该终端所属业务系统分配给当前账号");
				}
				json(response, 200, {
					audits: audit.listAuditsVisible([...allowedAgents], requestedAgent, paging),
				});
			} else {
				json(response, 200, { audits: audit.listAudits(requestedAgent, paging) });
			}
			return true;
		}
		if (pathname === "/api/agents/audits/export" && request.method === "GET") {
			const exportPrincipal = requireCurrentPrincipal(request, ["exit_audit:read", "exit_audit:approve"]);
			const requestedAgent = url.searchParams.get("agentId") ?? undefined;
			const allowedAgents = businessApi.resolveAllowedAgentIds(exportPrincipal);
			if (allowedAgents && requestedAgent && !allowedAgents.has(requestedAgent)) {
				throw new HttpFailure(403, "管理员尚未将该终端所属业务系统分配给当前账号");
			}
			let exportCheckedCount = 0;
			let cachedExportAllowed: Set<string> | null | undefined;
			const canContinueExport = (row: AgentAuditEvent): boolean => {
				try {
					if (exportCheckedCount % 64 === 0 || cachedExportAllowed === undefined) {
						const current = requireCurrentPrincipal(request, ["exit_audit:read", "exit_audit:approve"]);
						cachedExportAllowed = businessApi.resolveAllowedAgentIds(current);
					}
					exportCheckedCount += 1;
					return cachedExportAllowed === null || cachedExportAllowed.has(row.agentId);
				} catch {
					// A response already in flight cannot be recalled, but no later row may be emitted.
					return false;
				}
			};
			response.writeHead(200, {
				"content-type": "application/x-ndjson; charset=utf-8",
				"content-disposition": "attachment; filename=agent-audits.ndjson",
				"cache-control": "no-store",
				"x-content-type-options": "nosniff",
				"x-frame-options": "DENY",
				"referrer-policy": "no-referrer",
				"content-security-policy": "default-src 'none'; sandbox",
			});
			if (allowedAgents) {
				audit.exportAuditsVisible([...allowedAgents], requestedAgent, canContinueExport).pipe(response);
			} else {
				audit.exportAudits(requestedAgent, canContinueExport).pipe(response);
			}
			return true;
		}
		if (pathname === "/api/agents/manual" && request.method === "GET") {
			requirePerm(principal, "agents:read", "agents:manage");
			const docx = readAgentsManualDocx();
			response.writeHead(200, {
				"content-type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
				"content-disposition": `attachment; filename="lingjing-agent-manual.docx"; filename*=UTF-8''${encodeURIComponent("灵镜探针使用说明.docx")}`,
				"content-length": String(docx.length),
				"cache-control": "no-store",
				"x-content-type-options": "nosniff",
				"x-frame-options": "DENY",
				"referrer-policy": "no-referrer",
				"content-security-policy": "default-src 'none'; sandbox",
			});
			response.end(docx);
			return true;
		}
		const detail = /^\/api\/agents\/([A-Za-z0-9_.:-]+)$/.exec(pathname);
		if (request.method === "GET" && detail) {
			requirePerm(principal, "agents:read", "agents:manage");
			const targetAgentId = detail[1] ?? "";
			if (!businessApi.canAccessAgent(principal, targetAgentId)) {
				throw new HttpFailure(403, "管理员尚未将该终端所属业务系统分配给当前账号");
			}
			try {
				json(response, 200, audit.getAgentDetail(targetAgentId));
			} catch (error) {
				if (error instanceof Error && error.message === "Agent not found")
					throw new HttpFailure(404, "Agent not found");
				throw error;
			}
			return true;
		}
		const sbom = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/sbom$/.exec(pathname);
		if (request.method === "POST" && sbom) {
			requirePerm(principal, "agents:manage");
			const targetAgentId = sbom[1] ?? "";
			const body = z
				.strictObject({
					scopes,
					timeoutMs: z.number().int().min(1).max(300_000).optional(),
					requestId: manualRequestId.optional(),
				})
				.parse(await readJson(request));
			requireCurrentAgentManager(request, targetAgentId);
			try {
				const result = await audit.collectSbom(
					targetAgentId,
					body.scopes,
					principal.username,
					body.timeoutMs,
					body.requestId,
				);
				requireCurrentAgentManager(request, targetAgentId);
				json(response, 202, result);
			} catch (error) {
				if (error instanceof ManualRequestConflictError) throw new HttpFailure(409, error.message);
				if (error instanceof Error && error.message === "Invalid SBOM request")
					throw new HttpFailure(400, "Invalid SBOM request");
				throw error;
			}
			return true;
		}
		const probe = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/readonly-probe$/.exec(pathname);
		if (request.method === "POST" && probe) {
			requirePerm(principal, "agents:manage");
			const targetAgentId = probe[1] ?? "";
			const body = probeRequest.parse(await readJson(request));
			const safeParams = validateProbeSpec(body.probeKey, body.params);
			if (!safeParams) {
				throw new HttpFailure(400, "核查参数不合规或命中敏感文件/路径安全限制");
			}
			requireCurrentAgentManager(request, targetAgentId);
			try {
				const result = await audit.executeReadonly(
					targetAgentId,
					body.probeKey,
					safeParams,
					principal.username,
					body.timeoutMs,
					body.requestId,
				);
				requireCurrentAgentManager(request, targetAgentId);
				json(response, 202, result);
			} catch (error) {
				if (error instanceof ManualRequestConflictError) throw new HttpFailure(409, error.message);
				if (error instanceof Error && error.message === "Invalid readonly probe")
					throw new HttpFailure(400, "Invalid readonly probe");
				throw error;
			}
			return true;
		}
		const ackAbnormal = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/ack-abnormal$/.exec(pathname);
		if (request.method === "POST" && ackAbnormal) {
			requireAdmin(principal);
			const declaredLen = Number(request.headers["content-length"]);
			if (Number.isFinite(declaredLen) && declaredLen > 4096) {
				throw new HttpFailure(413, "Request body too large");
			}
			const targetAgentId = ackAbnormal[1] ?? "";
			try {
				json(response, 200, { agent: audit.acknowledgeAbnormal(targetAgentId) });
			} catch (error) {
				if (error instanceof Error && error.message === "Agent not found")
					throw new HttpFailure(404, "Agent not found");
				if (error instanceof Error && error.message.includes("仍处于未授权离线状态"))
					throw new HttpFailure(409, error.message);
				throw error;
			}
			return true;
		}
		const approval = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/exit-approve$/.exec(pathname);
		if (request.method === "POST" && approval) {
			requireAdmin(principal);
			const targetAgentId = approval[1] ?? "";
			const body = z.strictObject({ reason: text }).parse(await readJson(request));
			const currentAdmin = requireCurrentPrincipal(request, ["exit_audit:approve"], true);
			try {
				json(
					response,
					200,
					audit.approveExit({ agentId: targetAgentId, approvedBy: currentAdmin.username, reason: body.reason }),
				);
			} catch (error) {
				if (error instanceof Error && /not connected/i.test(error.message)) throw new HttpFailure(409, error.message);
				if (error instanceof Error && (error.message === "Agent is not registered" || /not found/i.test(error.message)))
					throw new HttpFailure(404, error.message);
				throw error;
			}
			return true;
		}
		const offline = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/offline-code$/.exec(pathname);
		if (request.method === "POST" && offline) {
			requireAdmin(principal);
			const targetAgentId = offline[1] ?? "";
			const body = z
				.strictObject({ reason: text, challenge: z.string().regex(/^[A-Z0-9]{6}$/) })
				.parse(await readJson(request));
			const currentAdmin = requireCurrentPrincipal(request, ["exit_audit:approve"], true);
			try {
				json(
					response,
					200,
					audit.calculateOffline({
						agentId: targetAgentId,
						approvedBy: currentAdmin.username,
						reason: body.reason,
						challenge: body.challenge,
					}),
				);
			} catch (error) {
				if (error instanceof Error && (error.message === "Agent is not registered" || /not found/i.test(error.message)))
					throw new HttpFailure(404, error.message);
				if (error instanceof Error && /already used|replayed|locked/i.test(error.message))
					throw new HttpFailure(409, error.message);
				throw error;
			}
			return true;
		}
		if (pathname === "/api/settings/im" && request.method === "GET") {
			requirePerm(principal, "settings:im");
			json(response, 200, imConfigView(loadImConfig(config.dataDir)));
			return true;
		}
		if (pathname === "/api/settings/im" && request.method === "PUT") {
			requirePerm(principal, "settings:im");
			try {
				const incoming = await readJson(request);
				const existingIm = loadImConfig(config.dataDir);
				const resolvedIm: ImConfig = resolveIncomingImConfig(incoming, existingIm);
				requireCurrentPrincipal(request, ["settings:im"]);
				saveImConfig(config.dataDir, resolvedIm);
				json(response, 200, { ok: true, ...imConfigView(resolvedIm) });
			} catch (error) {
				if (error instanceof HttpFailure || error instanceof z.ZodError) throw error;
				throw new HttpFailure(400, error instanceof Error ? error.message : "IM 配置无效");
			}
			return true;
		}
		if (await businessApi.handleAdmin(request, response, pathname, url, principal)) return true;
		return false;
	};

	const handle = async (request: IncomingMessage, response: ServerResponse, gatewayOnly: boolean): Promise<void> => {
		const rawUrl = request.url ?? "/";
		if (hasUnsafeRawUrlPath(rawUrl)) {
			throw new HttpFailure(400, "Invalid request path");
		}
		let url: URL;
		try {
			url = new URL(rawUrl, `http://${request.headers.host ?? "localhost"}`);
		} catch {
			throw new HttpFailure(400, "Invalid request URL or Host header");
		}
		const pathname = url.pathname;
		if (gatewayOnly) {
			if (await handlePublic(request, response, pathname)) return;
			throw new HttpFailure(404, "Not Found");
		}
		if (config.gateToken && (pathname === `/${config.gateToken}` || pathname === `/${config.gateToken}/`)) {
			response.writeHead(302, {
				location: "/",
				"set-cookie": gateCookie(config.gateToken, config.tls),
				"cache-control": "no-store",
			});
			response.end();
			return;
		}
		if (request.method === "GET" && fillAssets.has(pathname) && serveStatic(response, pathname, config.webuiDist))
			return;
		if (!isGateExempt(pathname) && !hasGate(config.gateToken, request.headers)) throw new HttpFailure(404, "Not Found");
		if (await handlePublic(request, response, pathname)) return;
		if (pathname.startsWith("/api/fill/")) {
			const address = request.socket.remoteAddress ?? "unknown";
			if (fillLimiter.blocked(address)) throw new HttpFailure(429, "填报链接尝试过于频繁，请稍后重试");
			try {
				if (await businessApi.handlePublic(request, response, pathname)) {
					fillLimiter.success(address);
					return;
				}
			} catch (error) {
				if (error instanceof BusinessHttpError && (error.status === 404 || error.status === 410)) {
					fillLimiter.failure(address);
				}
				throw error;
			}
		} else if (await businessApi.handlePublic(request, response, pathname)) return;
		if (pathname.startsWith("/api/fill/") || pathname.startsWith("/fill/")) {
			if (
				request.method === "GET" &&
				/^\/fill\/[A-Za-z0-9_-]{43}\/?$/.test(pathname) &&
				serveStatic(response, "/fill.html", config.webuiDist)
			)
				return;
			throw new HttpFailure(
				404,
				pathname.startsWith("/api/fill/") ? "Fill workflow is not installed yet" : "Fill page not found",
			);
		}
		if (pathname === "/api/auth/setup" && request.method === "POST") {
			if (!sameOrigin(request)) throw new HttpFailure(403, "Cross-origin request denied");
			if (auth) throw new HttpFailure(409, "Administrator already configured");
			if (!config.gateToken && !loopback(request.socket.remoteAddress)) throw new HttpFailure(403, "Local setup only");
			const body = z
				.strictObject({ username: z.string().min(1).max(128), password: z.string().min(12).max(256) })
				.parse(await readJson(request));
			if (auth) throw new HttpFailure(409, "Administrator already configured");
			auth = createAuth(config.dataDir, body.username, body.password);
			response.setHeader("set-cookie", sessionCookie(issueSession(auth), config.tls));
			json(response, 201, { username: auth.username, user: primaryAdminPrincipal(auth) });
			return;
		}
		if (pathname === "/api/auth/login" && request.method === "POST") {
			if (!sameOrigin(request)) throw new HttpFailure(403, "Cross-origin request denied");
			const address = request.socket.remoteAddress ?? "unknown";
			const ipKey = `ip:${address}`;
			if (limiter.blocked(ipKey)) throw new HttpFailure(429, "Try later");
			const body = z
				.strictObject({ username: z.string().min(1).max(128), password: z.string().min(1).max(256) })
				.parse(await readJson(request));
			const userKey = `user:${body.username.trim().toLowerCase()}`;
			if (limiter.blocked(userKey)) throw new HttpFailure(429, "Try later");
			const authenticated = authenticateConsoleCredentials(config.dataDir, auth, body.username, body.password);
			if (!authenticated) {
				limiter.failure(ipKey);
				limiter.failure(userKey);
				throw new HttpFailure(401, "Invalid credentials");
			}
			limiter.success(ipKey);
			limiter.success(userKey);
			const enrichedUser = businessApi.enrichPrincipalScope(authenticated.principal);
			response.setHeader("set-cookie", sessionCookie(authenticated.sessionToken, config.tls));
			json(response, 200, { username: enrichedUser.username, user: enrichedUser });
			return;
		}
		if (pathname === "/api/auth/session" && request.method === "GET") {
			const principal = resolveSessionPrincipal(config.dataDir, auth, request.headers);
			const enriched = principal ? businessApi.enrichPrincipalScope(principal) : null;
			json(response, 200, {
				authenticated: enriched !== null,
				setupRequired: auth === null,
				...(enriched ? { user: enriched } : {}),
			});
			return;
		}
		if (pathname === "/api/auth/logout" && request.method === "POST") {
			if (!sameOrigin(request)) throw new HttpFailure(403, "Cross-origin request denied");
			const principal = resolveSessionPrincipal(config.dataDir, auth, request.headers);
			if (!principal || !auth) throw new HttpFailure(401, "Administrator session required");
			if (principal.isPrimaryAdmin) auth = revokeSessions(config.dataDir, auth);
			else revokeUserSession(config.dataDir, principal.id);
			disconnectUserSockets(principal.id);
			response.setHeader("set-cookie", clearSessionCookie(config.tls));
			json(response, 200, { ok: true });
			return;
		}
		if (pathname.startsWith("/api/")) {
			const principal = resolveSessionPrincipal(config.dataDir, auth, request.headers);
			if (!principal) throw new HttpFailure(401, "Administrator session required");
			if (!sameOrigin(request)) throw new HttpFailure(403, "Cross-origin request denied");
			if (await handleAdmin(request, response, pathname, url, principal)) return;
			throw new HttpFailure(404, "Not Found");
		}
		if (request.method === "GET" && serveStatic(response, pathname, config.webuiDist)) return;
		throw new HttpFailure(404, "Not Found");
	};
	const listener = (request: IncomingMessage, response: ServerResponse, gatewayOnly: boolean): void => {
		void handle(request, response, gatewayOnly).catch((error: unknown) => {
			if (response.headersSent) {
				response.destroy();
				return;
			}
			const isUniqueConflict =
				error instanceof Error &&
				((error as { errcode?: unknown }).errcode === 2067 || /UNIQUE constraint failed/i.test(error.message));
			const status =
				error instanceof HttpFailure
					? error.status
					: error instanceof BusinessHttpError
						? error.status
						: error instanceof EndpointAuthenticationError
							? 401
							: error instanceof ImmutableAuditConflictError ||
									error instanceof LlmCheckpointBusyError ||
									error instanceof LlmCheckpointLeaseLostError ||
									isUniqueConflict
								? 409
								: error instanceof InvalidGuardEventError ||
										error instanceof InvalidGuardSignatureError ||
										error instanceof z.ZodError
									? 400
									: 500;
			const safeMessage =
				status === 500
					? "Internal server error"
					: isUniqueConflict
						? "记录唯一标识冲突，该条目已存在"
						: error instanceof Error
							? error.message
							: "Request rejected";
			json(response, status, { error: safeMessage });
		});
	};
	const createNodeServer = (gatewayOnly: boolean): NodeServer =>
		tls
			? createHttpsServer({ key: tls.key, cert: tls.cert }, (request, response) =>
					listener(request, response, gatewayOnly),
				)
			: createHttpServer((request, response) => listener(request, response, gatewayOnly));
	const manager = createNodeServer(false);
	const agentPort = config.gatewayPort === null ? null : createNodeServer(true);
	const rejectUpgrade = (socket: Duplex, status: number): void => {
		const reason =
			status === 401
				? "Unauthorized"
				: status === 403
					? "Forbidden"
					: status === 429
						? "Too Many Requests"
						: "Not Found";
		socket.write(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\n\r\n`);
		socket.destroy();
	};
	const MAX_CONSOLE_WS_TOTAL = 256;
	const MAX_CONSOLE_WS_PER_USER = 16;
	const attachUpgrade = (server: NodeServer, gatewayOnly: boolean): void => {
		server.on("upgrade", (request, socket, head) => {
			let pathname = "";
			try {
				const rawUrl = request.url ?? "/";
				if (hasUnsafeRawUrlPath(rawUrl)) {
					rejectUpgrade(socket, 404);
					return;
				}
				pathname = new URL(rawUrl, "http://localhost").pathname;
			} catch {
				rejectUpgrade(socket, 404);
				return;
			}
			if (pathname === "/ws/agent") {
				if (!gatewayOnly && agentPort) {
					rejectUpgrade(socket, 404);
					return;
				}
				const token = bearer(request);
				// Validate before upgrade without writing SQLite for idle or rejected peers.
				const authorized = token ? gateway.authorizeToken(token) : null;
				if (!authorized) {
					rejectUpgrade(socket, 401);
					return;
				}
				agentWs.handleUpgrade(request, socket, head, (ws) => gateway.accept(ws, authorized));
				return;
			}
			if (!gatewayOnly && pathname === "/ws/console" && hasGate(config.gateToken, request.headers)) {
				if (!sameOrigin(request)) {
					rejectUpgrade(socket, 403);
					return;
				}
				const principal = resolveSessionPrincipal(config.dataDir, auth, request.headers);
				if (principal === null) {
					rejectUpgrade(socket, 401);
					return;
				}
				if (principal.role !== "admin" && principal.permissions.length === 0) {
					rejectUpgrade(socket, 403);
					return;
				}
				let userSocketCount = 0;
				for (const activePrincipal of consoleClients.values()) {
					if (activePrincipal.id === principal.id) userSocketCount += 1;
				}
				if (consoleClients.size >= MAX_CONSOLE_WS_TOTAL || userSocketCount >= MAX_CONSOLE_WS_PER_USER) {
					rejectUpgrade(socket, 429);
					return;
				}
				consoleWs.handleUpgrade(request, socket, head, (ws) => {
					consoleClients.set(ws, principal);
					ws.on("close", () => consoleClients.delete(ws));
					consoleWs.emit("connection", ws, request);
					ws.send(JSON.stringify({ t: "welcome", serverTime: Date.now() }));
				});
				return;
			}
			rejectUpgrade(socket, 404);
		});
	};
	const agentWs = new WebSocketServer({ noServer: true, maxPayload: 8 * 1024 * 1024 });
	attachUpgrade(manager, false);
	if (agentPort) attachUpgrade(agentPort, true);
	let closed = false;
	return {
		config,
		gateway,
		audit,
		store,
		certPin: tls?.certPin ?? null,
		async listen() {
			const port = await listen(manager, config.port, config.host);
			managerPort = port;
			const gatewayPort = agentPort ? await listen(agentPort, config.gatewayPort ?? 8443, config.host) : null;
			// Only a successful process start owns the new listeners. A socket from
			// the previous process cannot survive; preserve its last heartbeat and history.
			if (ownsDb) db.exec("UPDATE check_agents SET online = 0 WHERE online = 1");
			return { port, gatewayPort };
		},
		async close() {
			if (closed) return;
			closed = true;
			businessApi.close();
			gateway.dispose();
			for (const client of consoleWs.clients) client.terminate();
			await close(manager);
			if (agentPort) await close(agentPort);
			consoleWs.close();
			agentWs.close();
			if (ownsDb) {
				try {
					db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
				} catch {
					/* best-effort WAL flush before close */
				}
				db.close();
			}
		},
	};
}
