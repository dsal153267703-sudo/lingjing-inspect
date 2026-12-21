/** Same-origin HTTP client. Never send administrator cookies to an absolute URL. */
export class ApiError extends Error {
	readonly status: number;
	readonly details: unknown;
	constructor(status: number, message: string, details: unknown) {
		super(message);
		this.status = status;
		this.details = details;
	}
}

function localPath(path: string): string {
	if (!path.startsWith("/") || path.startsWith("//") || path.includes("\\") || /[\r\n]/.test(path))
		throw new Error("Only same-origin API paths are allowed");
	return path;
}

async function responseError(response: Response): Promise<never> {
	let details: unknown;
	try {
		details = (await response.json()) as unknown;
	} catch {
		details = null;
	}
	const message =
		details && typeof details === "object" && "error" in details && typeof details.error === "string"
			? details.error
			: `HTTP ${response.status}`;
	throw new ApiError(response.status, message, details);
}

function options(init: RequestInit = {}): RequestInit {
	return { cache: "no-store", credentials: "same-origin", referrerPolicy: "no-referrer", ...init };
}

export async function apiJson<T>(path: string, init: RequestInit = {}): Promise<T> {
	const response = await fetch(localPath(path), options(init));
	if (!response.ok) return responseError(response);
	return (await response.json()) as T;
}

export async function apiBinary(path: string, init: RequestInit = {}): Promise<Blob> {
	const response = await fetch(localPath(path), options(init));
	if (!response.ok) return responseError(response);
	return response.blob();
}

export function postJson<T>(path: string, value: unknown, method: "POST" | "PUT" | "PATCH" = "POST"): Promise<T> {
	return apiJson<T>(path, { method, headers: { "content-type": "application/json" }, body: JSON.stringify(value) });
}

/** Server pagination is capped at 200; never request an out-of-contract page size. */
export async function apiPages<T>(path: string, key: string): Promise<T[]> {
	const rows: T[] = [];
	for (let offset = 0; offset < 10_000; offset += 200) {
		const separator = path.includes("?") ? "&" : "?";
		const page = await apiJson<Record<string, T[]>>(`${path}${separator}limit=200&offset=${offset}`);
		const values = page[key];
		if (!Array.isArray(values)) throw new Error("Invalid paginated API response");
		rows.push(...values);
		if (values.length < 200) return rows;
	}
	throw new Error("List exceeds the supported 10,000-row UI limit");
}

export const agentIdPattern = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/;

export function agentPath(agentId: string): string {
	if (!agentIdPattern.test(agentId)) throw new Error("终端编号格式无效");
	return `/api/agents/${agentId}`;
}

export function downloadBlob(blob: Blob, filename: string): void {
	const url = URL.createObjectURL(blob);
	const anchor = document.createElement("a");
	anchor.href = url;
	anchor.download = filename;
	anchor.click();
	window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
}
