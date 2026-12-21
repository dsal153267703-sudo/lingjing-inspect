/** Offline-first manager configuration and a dependency-free self-signed TLS leaf. */
import { createHash, generateKeyPairSync, randomBytes, sign, X509Certificate } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { hostname, networkInterfaces } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createSecureContext } from "node:tls";

export interface ServerConfig {
	port: number;
	gatewayPort: number | null;
	host: string;
	offline: boolean;
	tls: boolean;
	gateToken: string | null;
	check: boolean;
	dataDir: string;
	webuiDist: string;
	downloadsDir: string;
}

function port(value: string): number {
	const parsed = Number(value);
	if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) throw new Error(`Invalid port: ${value}`);
	return parsed;
}

export function parseServerConfig(argv: string[], env: NodeJS.ProcessEnv = process.env): ServerConfig {
	let httpPort = 7777;
	let gatewayPort: number | null = null;
	let offline = env.SENTINEL_OFFLINE !== "0";
	let tls = true;
	let check = false;
	let gateToken: string | null = randomBytes(18).toString("base64url");
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i];
		if (arg === "--port" || arg === "--gateway-port" || arg === "--gate-token") {
			const value = argv[++i];
			if (!value) throw new Error(`Missing value for ${arg}`);
			if (arg === "--port") httpPort = port(value);
			else if (arg === "--gateway-port") gatewayPort = port(value);
			else if (/^[A-Za-z0-9_-]{8,64}$/.test(value)) gateToken = value;
			else throw new Error("Gate token must be 8–64 URL-safe characters");
		} else if (arg === "--offline") offline = true;
		else if (arg === "--no-tls") tls = false;
		else if (arg === "--no-gate") gateToken = null;
		else if (arg === "--check") check = true;
		else throw new Error(`Unknown option: ${arg}`);
	}
	if (gatewayPort === httpPort) throw new Error("Gateway and manager ports must differ");
	if (gatewayPort !== null && !tls) throw new Error("An independent agent gateway requires TLS");
	const host = env.SENTINEL_HOST?.trim() || "0.0.0.0";
	if (!tls && host !== "127.0.0.1" && host !== "::1" && host !== "localhost") {
		throw new Error("--no-tls requires an explicit loopback SENTINEL_HOST (127.0.0.1, ::1, or localhost)");
	}
	const dataDir = resolve(env.SENTINEL_DATA_DIR ?? "data");
	const explicitDownloads = env.SENTINEL_AGENT_DOWNLOADS ?? env.SENTINEL_AGENT_DOWNLOADS_DIR;
	const defaultDataDownloads = join(dataDir, "agent-downloads");
	const builtDistDownloads = resolve("dist/agents");
	const downloadsDir = resolve(
		explicitDownloads ??
			(existsSync(defaultDataDownloads)
				? defaultDataDownloads
				: existsSync(builtDistDownloads)
					? builtDistDownloads
					: defaultDataDownloads),
	);
	return {
		port: httpPort,
		gatewayPort,
		host,
		offline,
		tls,
		gateToken,
		check,
		dataDir,
		webuiDist: resolve(env.SENTINEL_WEBUI_DIST ?? "apps/webui/dist"),
		downloadsDir,
	};
}

function der(tag: number, payload: Buffer): Buffer {
	if (payload.length < 128) return Buffer.concat([Buffer.from([tag, payload.length]), payload]);
	const octets: number[] = [];
	let length = payload.length;
	while (length > 0) {
		octets.unshift(length & 0xff);
		length = Math.floor(length / 256);
	}
	return Buffer.concat([Buffer.from([tag, 0x80 | octets.length, ...octets]), payload]);
}
function seq(...parts: Buffer[]): Buffer {
	return der(0x30, Buffer.concat(parts));
}
function oid(parts: number[]): Buffer {
	const encoded = [40 * (parts[0] ?? 0) + (parts[1] ?? 0)];
	for (const part of parts.slice(2)) {
		const bytes = [part & 0x7f];
		let value = Math.floor(part / 128);
		while (value > 0) {
			bytes.unshift((value & 0x7f) | 0x80);
			value = Math.floor(value / 128);
		}
		encoded.push(...bytes);
	}
	return der(0x06, Buffer.from(encoded));
}
function integer(value: Buffer): Buffer {
	let offset = 0;
	while (offset < value.length - 1 && value[offset] === 0) offset++;
	const trimmed = value.subarray(offset);
	return der(
		0x02,
		trimmed[0] !== undefined && trimmed[0] >= 0x80 ? Buffer.concat([Buffer.from([0]), trimmed]) : trimmed,
	);
}
function generalizedTime(date: Date): Buffer {
	return der(
		0x18,
		Buffer.from(
			date
				.toISOString()
				.replace(/[-:T]/g, "")
				.replace(/\.\d{3}Z$/, "Z"),
			"ascii",
		),
	);
}
function pem(label: string, bytes: Buffer): string {
	const body = bytes
		.toString("base64")
		.replace(/.{1,64}/g, "$&\n")
		.trimEnd();
	return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}
function ipV4(value: string): Buffer | null {
	const fields = value.split(".");
	if (fields.length !== 4 || fields.some((field) => !/^\d{1,3}$/.test(field) || Number(field) > 255)) return null;
	return Buffer.from(fields.map(Number));
}

/** Generate a v3 ECDSA certificate without OpenSSL, npm downloads, or native addons. */
export function generateSelfSignedCertificate(env: NodeJS.ProcessEnv = process.env): { key: string; cert: string } {
	const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
	const algorithm = seq(oid([1, 2, 840, 10045, 4, 3, 2]));
	const commonName = seq(der(0x31, seq(oid([2, 5, 4, 3]), der(0x0c, Buffer.from("LingJing Inspect manager")))));
	const from = new Date(Date.now() - 60_000);
	const to = new Date(Date.now() + 3650 * 24 * 60 * 60 * 1000);
	const dns = new Set(
		["localhost", hostname(), ...(env.SENTINEL_TLS_DNS ?? "").split(",")].map((x) => x.trim()).filter(Boolean),
	);
	const ips = new Set(["127.0.0.1", ...(env.SENTINEL_TLS_IP ?? "").split(",")].map((x) => x.trim()).filter(Boolean));
	for (const group of Object.values(networkInterfaces()))
		for (const item of group ?? []) if (item.family === "IPv4") ips.add(item.address);
	const names: Buffer[] = [...dns].map((name) => der(0x82, Buffer.from(name, "ascii")));
	for (const address of ips) {
		const bytes = ipV4(address);
		if (bytes) names.push(der(0x87, bytes));
	}
	const san = seq(oid([2, 5, 29, 17]), der(0x04, seq(...names)));
	const extensions = der(0xa3, seq(san));
	const serial = randomBytes(16);
	serial[0] = (serial[0] ?? 0) & 0x7f || 0x01;
	const tbs = seq(
		der(0xa0, integer(Buffer.from([2]))),
		integer(serial),
		algorithm,
		commonName,
		seq(generalizedTime(from), generalizedTime(to)),
		commonName,
		publicKey.export({ format: "der", type: "spki" }) as Buffer,
		extensions,
	);
	const signature = sign("sha256", tbs, privateKey);
	const cert = pem("CERTIFICATE", seq(tbs, algorithm, der(0x03, Buffer.concat([Buffer.from([0]), signature]))));
	const key = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
	createSecureContext({ key, cert });
	return { key, cert };
}

export function ensureTls(dataDir: string): { key: string; cert: string; certPin: string } {
	const directory = join(dataDir, "tls");
	const keyPath = join(directory, "server.key");
	const certPath = join(directory, "server.crt");
	mkdirSync(directory, { recursive: true, mode: 0o700 });
	if (existsSync(keyPath) !== existsSync(certPath)) throw new Error("Incomplete TLS key pair; refusing to replace it");
	if (!existsSync(keyPath)) {
		const generated = generateSelfSignedCertificate();
		writeFileSync(keyPath, generated.key, { flag: "wx", mode: 0o600 });
		writeFileSync(certPath, generated.cert, { flag: "wx", mode: 0o600 });
	}
	chmodSync(keyPath, 0o600);
	chmodSync(certPath, 0o600);
	const key = readFileSync(keyPath, "utf8");
	const cert = readFileSync(certPath, "utf8");
	createSecureContext({ key, cert });
	const certPin = createHash("sha256").update(new X509Certificate(cert).raw).digest("hex");
	return { key, cert, certPin };
}

export function ensureMasterKey(dataDir: string): Buffer {
	const path = join(dataDir, "master.key");
	mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
	if (!existsSync(path)) writeFileSync(path, randomBytes(32), { flag: "wx", mode: 0o600 });
	chmodSync(path, 0o600);
	const key = readFileSync(path);
	if (key.length !== 32) throw new Error("Invalid master key length");
	return key;
}
