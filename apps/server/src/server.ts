/** Independent HTTP/WSS manager: no project executor, container, or attack tooling. */
import { randomBytes } from "node:crypto";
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
import { type AgentAuditEvent, createAgentStore } from "./agent-store.js";
import {
	clearSessionCookie,
	createAuth,
	createLoginLimiter,
	gateCookie,
	hasGate,
	hasSession,
	isGateExempt,
	issueSession,
	readStoredAuth,
	revokeSessions,
	sessionCookie,
	verifyLogin,
} from "./auth.js";
import { BusinessHttpError, createBusinessApi } from "./business-api.js";
import { ensureMasterKey, ensureTls, type ServerConfig } from "./config.js";
import { openDatabase } from "./db.js";
import { AgentGateway } from "./endpoint/agent-gateway.js";
import {
	AgentAuditService,
	EndpointAuthenticationError,
	ImmutableAuditConflictError,
	InvalidGuardEventError,
	InvalidGuardSignatureError,
} from "./endpoint/audit-service.js";
import { AgentExitAuth } from "./endpoint/exit-auth.js";
import { sendImNotification } from "./im/notify-app.js";
import { type ImConfig, loadImConfig, saveImConfig } from "./im/notify-webhook.js";
import type { StructuredLlm } from "./llm/llm-client.js";

type NodeServer = HttpServer | HttpsServer;
const maxJsonBytes = 1024 * 1024;
const id = z
	.string()
	.min(1)
	.max(160)
	.regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]*$/);
const text = z.string().min(1).max(2048);
const listPage = z.object({
	limit: z.coerce.number().int().min(1).max(500).optional(),
	offset: z.coerce.number().int().nonnegative().optional(),
});
const scopes = z
	.array(z.enum(["os_pkg", "java_jar", "python_pip", "node_npm", "ports_procs"]))
	.min(1)
	.max(5);
const probeRequest = z.strictObject({
	probeKey: z.enum(["process_cmdlines", "service_version", "config_grep", "port_listen_check"]),
	params: z.record(z.string(), z.union([z.string().max(2048), z.number().finite(), z.boolean(), z.null()])),
	timeoutMs: z.number().int().min(1).max(300_000).optional(),
});
const agentIdentity = z.strictObject({
	agentId: id,
	hostname: z.string().min(1).max(256),
	osType: z.enum(["windows", "linux", "kylinos"]),
	osDistro: z.string().min(1).max(256),
	osArch: z.enum(["amd64", "arm64"]),
	agentVersion: z.string().min(1).max(256),
	label: z.string().min(1).max(128),
});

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
	const origin = request.headers.origin;
	if (!origin) return true;
	try {
		return new URL(origin).host === request.headers.host;
	} catch {
		return false;
	}
}
async function readJson(request: IncomingMessage): Promise<unknown> {
	if (!request.headers["content-type"]?.startsWith("application/json"))
		throw new HttpFailure(415, "Expected application/json");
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
	response.writeHead(200, { "content-type": type, "cache-control": "no-store", "x-content-type-options": "nosniff" });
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
	const exitAuth = new AgentExitAuth(store);
	const consoleWs = new WebSocketServer({ noServer: true, maxPayload: maxJsonBytes });
	const limiter = createLoginLimiter();
	const fillAssets = publicFillAssets(config.webuiDist);
	const notified = new Set<string>();
	const broadcast = (event: object): void => {
		const body = JSON.stringify(event);
		for (const client of consoleWs.clients) if (client.readyState === WebSocket.OPEN) client.send(body);
	};
	const alert = async (event: AgentAuditEvent): Promise<void> => {
		broadcast({ t: "agent_alert", event });
		if (event.severity !== "critical" && event.severity !== "high") return;
		if (notified.has(event.id)) return;
		notified.add(event.id);
		if (options.notify) await options.notify(event);
		else
			await sendImNotification(config.dataDir, {
				title: `检查端告警：${event.eventType}`,
				markdown: `终端 ${event.hostname} (${event.agentId})：${event.eventType}`,
				urgent: true,
			});
	};
	const gateway = new AgentGateway({
		store,
		offlineExitEnabled: true,
		verifyExit: (agentId, frame) => {
			const reply = exitAuth.verifyExit(agentId, frame);
			if (reply.t === "exit_denied" && frame.authId) {
				const authorization = store.getExitAuthorization(frame.authId);
				if (authorization?.status === "locked" && authorization.attempts === 5)
					for (const event of store.listAudit(agentId, { limit: 10 })) {
						if (
							event.eventType === "exit_code_wrong" &&
							JSON.parse(event.detailJson).authId === frame.authId &&
							JSON.parse(event.detailJson).locked === true
						) {
							void alert(event);
							break;
						}
					}
			}
			return reply;
		},
		onAudit: alert,
		onPresenceChange: (agent) => broadcast({ t: "agent_presence", agent }),
		onError: (error) => console.warn("agent gateway:", error.message),
	});
	const audit = new AgentAuditService(db, store, {
		gateway,
		exitAuth,
		downloadsDir: config.downloadsDir,
		onAlert: alert,
	});
	let managerPort = config.port;
	const business = createBusinessApi({
		db,
		dataDir: config.dataDir,
		gateway,
		agentStore: store,
		fillBaseUrl: () =>
			process.env.SENTINEL_PUBLIC_BASE_URL ?? `${config.tls ? "https" : "http"}://127.0.0.1:${managerPort}`,
		...(options.llm ? { llm: options.llm } : {}),
	});

	const handlePublic = async (
		request: IncomingMessage,
		response: ServerResponse,
		pathname: string,
	): Promise<boolean> => {
		if (request.method === "POST" && pathname === "/api/agents/v1/abnormal-exit") {
			const token = bearer(request);
			if (!token) throw new HttpFailure(401, "Endpoint token required");
			const stored = await audit.reportAbnormalExit(token, await readJson(request));
			json(response, 202, { ok: true, eventId: stored?.id ?? null });
			return true;
		}
		const download = /^\/api\/agents\/v1\/downloads\/([a-z0-9-]+)$/.exec(pathname);
		if (request.method === "GET" && download) {
			const token = bearer(request);
			if ((!token || !store.authenticateToken(token)) && !hasSession(auth, request.headers))
				throw new HttpFailure(401, "Endpoint token required");
			const file = audit.getDownload(download[1] ?? "");
			response.writeHead(200, {
				"content-type": file.contentType,
				"content-length": file.bytes,
				"content-disposition": `attachment; filename="${file.filename}"`,
				"x-content-type-options": "nosniff",
			});
			file.stream.pipe(response);
			return true;
		}
		return false;
	};

	const handleAdmin = async (
		request: IncomingMessage,
		response: ServerResponse,
		pathname: string,
		url: URL,
	): Promise<boolean> => {
		if (pathname === "/api/agents" && request.method === "GET") {
			json(response, 200, { agents: audit.listAgents(queryPage(url)) });
			return true;
		}
		if (pathname === "/api/agents/tokens" && request.method === "GET") {
			json(response, 200, { tokens: audit.listTokens(queryPage(url)) });
			return true;
		}
		if (pathname === "/api/agents/tokens" && request.method === "POST") {
			const input = z.strictObject({ label: text, defaultSystemId: id.nullish() }).parse(await readJson(request));
			json(response, 201, audit.issueToken(input.label, input.defaultSystemId ?? null));
			return true;
		}
		const revoke = /^\/api\/agents\/tokens\/([A-Za-z0-9_.:-]+)\/revoke$/.exec(pathname);
		if (request.method === "POST" && revoke) {
			json(response, 200, { revoked: audit.revokeToken(revoke[1] ?? "") });
			return true;
		}
		if (pathname === "/api/agents/enroll" && request.method === "POST") {
			const input = agentIdentity.parse(await readJson(request));
			if (store.getAgent(input.agentId)) throw new HttpFailure(409, "Agent identity already exists");
			const token = randomBytes(32).toString("base64url");
			const secret = randomBytes(32);
			const tokenView = store.createToken({ label: input.label, plainToken: token });
			try {
				const agent = store.createAgent({
					id: input.agentId,
					hostname: input.hostname,
					displayName: input.hostname,
					osType: input.osType,
					osDistro: input.osDistro,
					osArch: input.osArch,
					agentVersion: input.agentVersion,
					tokenId: tokenView.id,
					deviceSecret: secret,
				});
				json(response, 201, { agent, token, deviceSecret: secret.toString("base64"), certPin: tls?.certPin ?? null });
			} catch (error) {
				store.revokeToken(tokenView.id);
				throw error;
			} finally {
				secret.fill(0);
			}
			return true;
		}
		if (pathname === "/api/agents/audits" && request.method === "GET") {
			json(response, 200, { audits: audit.listAudits(url.searchParams.get("agentId") ?? undefined, queryPage(url)) });
			return true;
		}
		if (pathname === "/api/agents/audits/export" && request.method === "GET") {
			response.writeHead(200, {
				"content-type": "application/x-ndjson; charset=utf-8",
				"content-disposition": "attachment; filename=agent-audits.ndjson",
				"x-content-type-options": "nosniff",
			});
			audit.exportAudits(url.searchParams.get("agentId") ?? undefined).pipe(response);
			return true;
		}
		const detail = /^\/api\/agents\/([A-Za-z0-9_.:-]+)$/.exec(pathname);
		if (request.method === "GET" && detail) {
			json(response, 200, audit.getAgentDetail(detail[1] ?? ""));
			return true;
		}
		const sbom = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/sbom$/.exec(pathname);
		if (request.method === "POST" && sbom) {
			const body = z
				.strictObject({ scopes, timeoutMs: z.number().int().min(1).max(300_000).optional() })
				.parse(await readJson(request));
			json(response, 200, await audit.collectSbom(sbom[1] ?? "", body.scopes, body.timeoutMs));
			return true;
		}
		const probe = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/readonly-probe$/.exec(pathname);
		if (request.method === "POST" && probe) {
			const body = probeRequest.parse(await readJson(request));
			json(response, 200, await audit.executeReadonly(probe[1] ?? "", body.probeKey, body.params, body.timeoutMs));
			return true;
		}
		const approval = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/exit-approve$/.exec(pathname);
		if (request.method === "POST" && approval) {
			const body = z.strictObject({ reason: text }).parse(await readJson(request));
			json(
				response,
				200,
				audit.approveExit({ agentId: approval[1] ?? "", approvedBy: auth?.username ?? "", reason: body.reason }),
			);
			return true;
		}
		const offline = /^\/api\/agents\/([A-Za-z0-9_.:-]+)\/offline-code$/.exec(pathname);
		if (request.method === "POST" && offline) {
			const body = z
				.strictObject({ reason: text, challenge: z.string().regex(/^[A-Z0-9]{6}$/) })
				.parse(await readJson(request));
			json(
				response,
				200,
				audit.calculateOffline({
					agentId: offline[1] ?? "",
					approvedBy: auth?.username ?? "",
					reason: body.reason,
					challenge: body.challenge,
				}),
			);
			return true;
		}
		if (pathname === "/api/settings/im" && request.method === "GET") {
			json(response, 200, loadImConfig(config.dataDir));
			return true;
		}
		if (pathname === "/api/settings/im" && request.method === "PUT") {
			saveImConfig(config.dataDir, (await readJson(request)) as ImConfig);
			json(response, 200, { ok: true });
			return true;
		}
		if (await business.handleAdmin(request, response, pathname, url, auth?.username ?? "administrator")) return true;
		return false;
	};

	const handle = async (request: IncomingMessage, response: ServerResponse, gatewayOnly: boolean): Promise<void> => {
		const url = new URL(request.url ?? "/", `http://${request.headers.host ?? "localhost"}`);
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
		if (await business.handlePublic(request, response, pathname)) return;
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
			if (auth) throw new HttpFailure(409, "Administrator already configured");
			if (!config.gateToken && !loopback(request.socket.remoteAddress)) throw new HttpFailure(403, "Local setup only");
			const body = z.strictObject({ username: z.string(), password: z.string() }).parse(await readJson(request));
			auth = createAuth(config.dataDir, body.username, body.password);
			response.setHeader("set-cookie", sessionCookie(issueSession(auth), config.tls));
			json(response, 201, { username: auth.username });
			return;
		}
		if (pathname === "/api/auth/login" && request.method === "POST") {
			const address = request.socket.remoteAddress ?? "unknown";
			if (limiter.blocked(address)) throw new HttpFailure(429, "Try later");
			const body = z.strictObject({ username: z.string(), password: z.string() }).parse(await readJson(request));
			if (!auth || !verifyLogin(auth, body.username, body.password)) {
				limiter.failure(address);
				throw new HttpFailure(401, "Invalid credentials");
			}
			limiter.success(address);
			response.setHeader("set-cookie", sessionCookie(issueSession(auth), config.tls));
			json(response, 200, { username: auth.username });
			return;
		}
		if (pathname === "/api/auth/session" && request.method === "GET") {
			json(response, 200, { authenticated: hasSession(auth, request.headers), setupRequired: auth === null });
			return;
		}
		if (pathname === "/api/auth/logout" && request.method === "POST") {
			if (!hasSession(auth, request.headers) || !auth) throw new HttpFailure(401, "Administrator session required");
			auth = revokeSessions(config.dataDir, auth);
			response.setHeader("set-cookie", clearSessionCookie(config.tls));
			json(response, 200, { ok: true });
			return;
		}
		if (pathname.startsWith("/api/")) {
			if (!hasSession(auth, request.headers)) throw new HttpFailure(401, "Administrator session required");
			if (!sameOrigin(request)) throw new HttpFailure(403, "Cross-origin request denied");
			if (await handleAdmin(request, response, pathname, url)) return;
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
			const status =
				error instanceof HttpFailure
					? error.status
					: error instanceof BusinessHttpError
						? error.status
						: error instanceof EndpointAuthenticationError
							? 401
							: error instanceof ImmutableAuditConflictError
								? 409
								: error instanceof InvalidGuardEventError ||
										error instanceof InvalidGuardSignatureError ||
										error instanceof z.ZodError
									? 400
									: 500;
			json(response, status, {
				error: status === 500 ? "Internal server error" : error instanceof Error ? error.message : "Request rejected",
			});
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
		socket.write(`HTTP/1.1 ${status} ${status === 401 ? "Unauthorized" : "Not Found"}\r\nConnection: close\r\n\r\n`);
		socket.destroy();
	};
	const attachUpgrade = (server: NodeServer, gatewayOnly: boolean): void => {
		server.on("upgrade", (request, socket, head) => {
			let pathname = "";
			try {
				pathname = new URL(request.url ?? "/", "http://localhost").pathname;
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
				const authorized = token ? gateway.authorizeToken(token) : null;
				if (!authorized) {
					rejectUpgrade(socket, 401);
					return;
				}
				agentWs.handleUpgrade(request, socket, head, (ws) => gateway.accept(ws, authorized));
				return;
			}
			if (
				!gatewayOnly &&
				pathname === "/ws/console" &&
				hasGate(config.gateToken, request.headers) &&
				hasSession(auth, request.headers)
			) {
				consoleWs.handleUpgrade(request, socket, head, (ws) => {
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
			return { port, gatewayPort };
		},
		async close() {
			if (closed) return;
			closed = true;
			business.close();
			gateway.dispose();
			for (const client of consoleWs.clients) client.terminate();
			await close(manager);
			if (agentPort) await close(agentPort);
			consoleWs.close();
			agentWs.close();
			if (ownsDb) db.close();
		},
	};
}
