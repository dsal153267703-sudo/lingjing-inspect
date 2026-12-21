/** Excel (.xlsx) and CSV (.csv) SBOM import template generator and bounded spreadsheet parser. */
import { inflateRawSync } from "node:zlib";
import ExcelJS from "exceljs";
import type { createInventoryStore, SbomComponent } from "../inventory-store.js";

type InventoryStore = ReturnType<typeof createInventoryStore>;

const MAX_SPREADSHEET_BYTES = 32 * 1024 * 1024;
const MAX_SPREADSHEET_ROWS = 20_000;
const MAX_XLSX_ENTRIES = 512;
const MAX_XLSX_ENTRY_UNCOMPRESSED = 32 * 1024 * 1024;
const MAX_XLSX_TOTAL_UNCOMPRESSED = 64 * 1024 * 1024;

/** Bounded ZIP-bomb & XXE guard executed before passing an .xlsx archive to ExcelJS. */
function validateXlsxArchiveSafety(bytes: Buffer): void {
	if (bytes.length < 22) throw new Error("Excel (.xlsx) 文件结构损坏或不完整");
	const searchStart = Math.max(0, bytes.length - 65557);
	let eocd = -1;
	for (let pos = bytes.length - 22; pos >= searchStart; pos -= 1) {
		if (bytes.readUInt32LE(pos) === 0x06054b50) {
			eocd = pos;
			break;
		}
	}
	if (eocd < 0) throw new Error("无效的 Excel (.xlsx) 压缩结构");
	const entryCount = bytes.readUInt16LE(eocd + 10);
	const cdSize = bytes.readUInt32LE(eocd + 12);
	const cdOffset = bytes.readUInt32LE(eocd + 16);
	if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
		throw new Error("不支持超大 ZIP64 Excel 文件，请拆分后导入");
	}
	if (entryCount === 0 || entryCount > MAX_XLSX_ENTRIES || cdOffset + cdSize > bytes.length) {
		throw new Error("Excel (.xlsx) 内部条目数量异常或目录越界");
	}
	let offset = cdOffset;
	let totalUncompressed = 0;
	for (let i = 0; i < entryCount; i += 1) {
		if (offset + 46 > bytes.length || bytes.readUInt32LE(offset) !== 0x02014b50) {
			throw new Error("Excel (.xlsx) 内部目录记录损坏");
		}
		const flags = bytes.readUInt16LE(offset + 8);
		const method = bytes.readUInt16LE(offset + 10);
		const compSize = bytes.readUInt32LE(offset + 20);
		const uncompSize = bytes.readUInt32LE(offset + 24);
		const nameLen = bytes.readUInt16LE(offset + 28);
		const extraLen = bytes.readUInt16LE(offset + 30);
		const commentLen = bytes.readUInt16LE(offset + 32);
		const localOffset = bytes.readUInt32LE(offset + 42);
		const name = bytes.subarray(offset + 46, offset + 46 + nameLen).toString("utf8");
		offset += 46 + nameLen + extraLen + commentLen;
		if ((flags & 0x1) !== 0) throw new Error("暂不支持加密或受密码保护的 Excel 文件");
		if (name.includes("..") || name.startsWith("/") || name.startsWith("\\")) {
			throw new Error("Excel (.xlsx) 包含非法内部路径");
		}
		if (uncompSize > MAX_XLSX_ENTRY_UNCOMPRESSED) {
			throw new Error("Excel (.xlsx) 单个工作表解压体积超过安全上限");
		}
		totalUncompressed += uncompSize;
		if (totalUncompressed > MAX_XLSX_TOTAL_UNCOMPRESSED) {
			throw new Error("Excel (.xlsx) 总解压体积超过 64 MB 安全上限（疑似压缩炸弹）");
		}
		if (name.endsWith("/") || (method !== 0 && method !== 8)) continue;
		if (localOffset + 30 > bytes.length || bytes.readUInt32LE(localOffset) !== 0x04034b50) {
			throw new Error("Excel (.xlsx) 本地文件头损坏");
		}
		const localNameLen = bytes.readUInt16LE(localOffset + 26);
		const localExtraLen = bytes.readUInt16LE(localOffset + 28);
		const dataStart = localOffset + 30 + localNameLen + localExtraLen;
		const compressed = bytes.subarray(dataStart, dataStart + compSize);
		if (compressed.length < compSize) throw new Error("Excel (.xlsx) 数据截断");
		let inflated: Buffer;
		try {
			inflated =
				method === 0 ? compressed : inflateRawSync(compressed, { maxOutputLength: MAX_XLSX_ENTRY_UNCOMPRESSED });
		} catch {
			throw new Error("Excel (.xlsx) 解压失败或触发压缩炸弹防护上限");
		}
		totalUncompressed = totalUncompressed - uncompSize + inflated.length;
		if (totalUncompressed > MAX_XLSX_TOTAL_UNCOMPRESSED) {
			throw new Error("Excel (.xlsx) 实际解压体积超过 64 MB 安全上限");
		}
		if (/\.(?:xml|rels)$/i.test(name)) {
			const head = inflated.subarray(0, 8192).toString("utf8");
			if (/<!(?:DOCTYPE|ENTITY)\b/i.test(head)) {
				throw new Error("Excel (.xlsx) XML 中禁止包含 DOCTYPE/ENTITY 声明");
			}
		}
	}
}

export interface ParsedSpreadsheetComponent {
	source: "import_excel" | "import_csv";
	ecosystem: string;
	name: string;
	version: string;
	purl: string;
	cpe: string;
	installPath: string;
}

const TEMPLATE_ECOSYSTEM_OPTIONS = [
	"中间件/Web服务",
	"Java框架/组件",
	"Python框架/组件",
	"Node/前端框架",
	"PHP框架/Web应用",
	"Go框架/模块",
	".NET组件",
	"Ruby组件",
	"数据库/缓存",
	"运行时/容器",
	"系统软件包",
	"操作系统内核",
	"安全基础库",
	"Windows补丁",
	"业务应用/OA",
	"其他",
];

function stripUnsafeControlChars(value: string): string {
	let out = "";
	for (let i = 0; i < value.length; i += 1) {
		const code = value.charCodeAt(i);
		if (code < 32 || code === 127) {
			out += " ";
		} else {
			out += value[i] ?? "";
		}
	}
	return out.trim();
}

function cleanCell(raw: unknown, maxLen: number): string {
	if (raw === null || raw === undefined) return "";
	if (typeof raw === "object") {
		if ("text" in raw && typeof (raw as { text?: unknown }).text === "string") {
			return stripUnsafeControlChars((raw as { text: string }).text).slice(0, maxLen);
		}
		if ("richText" in raw && Array.isArray((raw as { richText?: unknown }).richText)) {
			const joined = (raw as { richText: Array<{ text?: unknown }> }).richText
				.map((part) => (typeof part?.text === "string" ? part.text : ""))
				.join("");
			return stripUnsafeControlChars(joined).slice(0, maxLen);
		}
		if ("result" in raw && (raw as { result?: unknown }).result !== undefined) {
			return cleanCell((raw as { result: unknown }).result, maxLen);
		}
		if (raw instanceof Date) return raw.toISOString().slice(0, maxLen);
		return "";
	}
	return stripUnsafeControlChars(String(raw)).slice(0, maxLen);
}

function normalizeHeader(raw: string): string {
	return raw
		.replace(/^\uFEFF/, "")
		.replace(/[（(][^）)]*[）)]/g, "")
		.replace(/[\s_/:：*-]+/g, "")
		.toLowerCase();
}

export function normalizeSpreadsheetEcosystem(raw: string): string {
	const cleaned = stripUnsafeControlChars(raw).toLowerCase();
	if (!cleaned) return "other";
	if (
		[
			"middleware",
			"database",
			"runtime",
			"security_lib",
			"os_kernel",
			"os_distro",
			"windows_kb",
			"maven",
			"pypi",
			"npm",
			"golang",
			"composer",
			"nuget",
			"gem",
			"rpm",
			"deb",
			"windows_app",
			"os_pkg",
			"other",
		].includes(cleaned)
	) {
		return cleaned;
	}
	if (/windows\s*补丁|补丁|hotfix|\bkb\b/.test(cleaned)) return "windows_kb";
	if (/内核|kernel/.test(cleaned)) return "os_kernel";
	if (/操作系统|发行版|distro/.test(cleaned)) return "os_distro";
	if (/系统软件|软件包|dpkg|yum|apt/.test(cleaned)) return "os_pkg";
	if (/中间件|web服务|代理|网关|nginx|tomcat|apache|iis|weblogic|tongweb/.test(cleaned)) return "middleware";
	if (/数据库|缓存|消息队列|redis|mysql|postgres|mongo|kafka|rabbitmq|es/.test(cleaned)) return "database";
	if (/运行时|容器|docker|k8s|jdk|jre/.test(cleaned)) return "runtime";
	if (/安全基础库|基础库|openssl|openssh|glibc/.test(cleaned)) return "security_lib";
	if (/java|maven|jar|spring|struts|log4j/.test(cleaned)) return "maven";
	if (/python|pip|pypi|django|flask|fastapi/.test(cleaned)) return "pypi";
	if (/node|npm|前端|react|vue|next/.test(cleaned)) return "npm";
	if (/php|composer|laravel|thinkphp|wordpress/.test(cleaned)) return "composer";
	if (/\bgo\b|golang/.test(cleaned)) return "golang";
	if (/\.net|dotnet|nuget|csharp|c#/.test(cleaned)) return "nuget";
	if (/ruby|gem|rails/.test(cleaned)) return "gem";
	return "other";
}

interface ColumnMap {
	name: number;
	version: number;
	ecosystem: number;
	installPath: number;
	purl: number;
	cpe: number;
}

function resolveColumns(headers: string[]): ColumnMap | null {
	const map: ColumnMap = { name: -1, version: -1, ecosystem: -1, installPath: -1, purl: -1, cpe: -1 };
	for (let i = 0; i < headers.length; i += 1) {
		const h = normalizeHeader(headers[i] ?? "");
		if (!h) continue;
		if (
			map.name === -1 &&
			[
				"组件名称",
				"软件名称",
				"应用名称",
				"框架名称",
				"中间件名称",
				"组件",
				"软件",
				"名称",
				"name",
				"component",
				"componentname",
				"package",
				"product",
				"software",
			].includes(h)
		) {
			map.name = i;
		} else if (
			map.version === -1 &&
			["版本号", "版本", "当前版本", "软件版本", "组件版本", "version", "ver"].includes(h)
		) {
			map.version = i;
		} else if (
			map.ecosystem === -1 &&
			["组件类型", "类型", "软件类型", "生态", "分类", "类别", "ecosystem", "type", "category"].includes(h)
		) {
			map.ecosystem = i;
		} else if (
			map.installPath === -1 &&
			["部署安装路径", "部署路径", "安装路径", "路径", "文件位置", "installpath", "path", "location"].includes(h)
		) {
			map.installPath = i;
		} else if (map.purl === -1 && ["组件标识purl", "组件标识", "purl"].includes(h)) {
			map.purl = i;
		} else if (map.cpe === -1 && ["cpe", "cpe标识"].includes(h)) {
			map.cpe = i;
		}
	}
	return map.name >= 0 ? map : null;
}

function parseCsvRows(text: string): string[][] {
	const normalized = text.replace(/^\uFEFF/, "");
	const firstLine = normalized.split(/\r?\n/, 1)[0] ?? "";
	const commaCount = (firstLine.match(/,/g) ?? []).length;
	const tabCount = (firstLine.match(/\t/g) ?? []).length;
	const semiCount = (firstLine.match(/;/g) ?? []).length;
	const delimiter = tabCount > commaCount && tabCount >= semiCount ? "\t" : semiCount > commaCount ? ";" : ",";

	const rows: string[][] = [];
	let row: string[] = [];
	let field = "";
	let inQuotes = false;

	for (let i = 0; i < normalized.length; i += 1) {
		const ch = normalized[i] ?? "";
		if (inQuotes) {
			if (ch === '"') {
				if (normalized[i + 1] === '"') {
					field += '"';
					i += 1;
				} else {
					inQuotes = false;
				}
			} else {
				field += ch;
			}
			continue;
		}
		if (ch === '"') {
			inQuotes = true;
		} else if (ch === delimiter) {
			row.push(field);
			field = "";
		} else if (ch === "\r" || ch === "\n") {
			if (ch === "\r" && normalized[i + 1] === "\n") i += 1;
			row.push(field);
			field = "";
			if (row.some((cell) => cell.trim() !== "")) {
				rows.push(row);
				if (rows.length > MAX_SPREADSHEET_ROWS + 5) {
					throw new Error(`表格行数超过上限（最多 ${MAX_SPREADSHEET_ROWS} 行）`);
				}
			}
			row = [];
		} else {
			field += ch;
		}
	}
	if (field.length > 0 || row.length > 0) {
		row.push(field);
		if (row.some((cell) => cell.trim() !== "")) rows.push(row);
	}
	return rows;
}

function extractComponentsFromRows(
	rows: string[][],
	source: "import_excel" | "import_csv",
): ParsedSpreadsheetComponent[] {
	if (rows.length < 2) {
		throw new Error("表格内容为空或缺少数据行，请下载导入模板填写后重试");
	}
	let headerIndex = -1;
	let cols: ColumnMap | null = null;
	for (let i = 0; i < Math.min(rows.length, 10); i += 1) {
		const candidate = resolveColumns(rows[i] ?? []);
		if (candidate) {
			headerIndex = i;
			cols = candidate;
			break;
		}
	}
	if (!cols || headerIndex === -1) {
		throw new Error("未识别到「组件名称」表头列，请下载标准 Excel 模板按表头填写");
	}

	const entries: ParsedSpreadsheetComponent[] = [];
	const dedup = new Set<string>();
	for (let i = headerIndex + 1; i < rows.length; i += 1) {
		const row = rows[i] ?? [];
		const name = stripUnsafeControlChars(row[cols.name] ?? "").slice(0, 512);
		if (!name) continue;
		const version = cols.version >= 0 ? stripUnsafeControlChars(row[cols.version] ?? "").slice(0, 256) : "";
		const rawEco = cols.ecosystem >= 0 ? (row[cols.ecosystem] ?? "") : "";
		const ecosystem = normalizeSpreadsheetEcosystem(rawEco);
		const installPath =
			cols.installPath >= 0 ? stripUnsafeControlChars(row[cols.installPath] ?? "").slice(0, 1024) : "";
		const purl = cols.purl >= 0 ? stripUnsafeControlChars(row[cols.purl] ?? "").slice(0, 512) : "";
		const cpe = cols.cpe >= 0 ? stripUnsafeControlChars(row[cols.cpe] ?? "").slice(0, 512) : "";
		const key = `${ecosystem}\0${name.toLowerCase()}\0${version.toLowerCase()}\0${installPath}`;
		if (dedup.has(key)) continue;
		dedup.add(key);
		entries.push({ source, ecosystem, name, version, purl, cpe, installPath });
		if (entries.length > MAX_SPREADSHEET_ROWS) {
			throw new Error(`单次最多导入 ${MAX_SPREADSHEET_ROWS} 条组件记录`);
		}
	}
	if (entries.length === 0) {
		throw new Error("表格中未找到有效的组件记录，请至少填写一条组件名称与版本号");
	}
	return entries;
}

export function isZipMagic(bytes: Buffer): boolean {
	return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
}

export function isLegacyXlsMagic(bytes: Buffer): boolean {
	return bytes.length >= 4 && bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0;
}

/** Parse an uploaded .xlsx or .csv SBOM spreadsheet safely. */
export async function parseSbomSpreadsheet(bytes: Buffer, filenameHint = ""): Promise<ParsedSpreadsheetComponent[]> {
	if (bytes.length === 0 || bytes.length > MAX_SPREADSHEET_BYTES) {
		throw new Error("表格文件为空或超过 32 MB 大小限制");
	}
	if (isLegacyXlsMagic(bytes) || /\.xls$/i.test(filenameHint)) {
		throw new Error("暂不支持旧版 .xls 二进制格式，请在 Excel / WPS 中另存为 .xlsx 或 .csv 后重新导入");
	}

	if (isZipMagic(bytes) || /\.xlsx$/i.test(filenameHint)) {
		validateXlsxArchiveSafety(bytes);
		const workbook = new ExcelJS.Workbook();
		const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
		await workbook.xlsx.load(ab);
		const sheet = workbook.worksheets.find((ws) => /组件|清单|sbom|component/i.test(ws.name)) ?? workbook.worksheets[0];
		if (!sheet) throw new Error("Excel 工作簿中未包含有效工作表");
		const rows: string[][] = [];
		sheet.eachRow({ includeEmpty: false }, (row) => {
			if (rows.length > MAX_SPREADSHEET_ROWS + 5) {
				throw new Error(`Excel 行数超过上限（最多 ${MAX_SPREADSHEET_ROWS} 行）`);
			}
			const values: string[] = [];
			const colCount = Math.min(row.cellCount || 0, 32);
			for (let c = 1; c <= Math.max(colCount, 8); c += 1) {
				values.push(cleanCell(row.getCell(c).value, 1024));
			}
			if (values.some((v) => v !== "")) rows.push(values);
		});
		return extractComponentsFromRows(rows, "import_excel");
	}

	const text = bytes.toString("utf8");
	const rows = parseCsvRows(text);
	return extractComponentsFromRows(rows, "import_csv");
}

/** Persist parsed spreadsheet components idempotently into a business system's SBOM inventory. */
export function importSbomSpreadsheetRows(
	inventory: InventoryStore,
	systemId: string,
	entries: ParsedSpreadsheetComponent[],
): SbomComponent[] {
	if (!inventory.getSystem(systemId)) throw new Error("业务系统不存在");
	const existingAll: SbomComponent[] = [];
	for (let offset = 0; ; offset += 200) {
		const batch = inventory.listComponents(systemId, { limit: 200, offset });
		existingAll.push(...batch);
		if (batch.length < 200) break;
	}
	const known = new Map<string, SbomComponent>();
	for (const current of existingAll) {
		known.set(
			[current.source, current.agentId ?? "", current.name, current.version, current.installPath, current.purl].join(
				"\0",
			),
			current,
		);
	}
	const imported: SbomComponent[] = [];
	for (const entry of entries) {
		const key = [entry.source, "", entry.name, entry.version, entry.installPath, entry.purl].join("\0");
		let row = known.get(key);
		if (!row) {
			row = inventory.createComponent({ systemId, ...entry });
			known.set(key, row);
		}
		imported.push(row);
	}
	return imported;
}

// Cache the in-flight work as well as its result. Without this, a cold burst of
// template downloads builds and serializes one 500-row workbook per request.
let cachedSbomTemplate: Promise<Buffer> | null = null;

/** Generate the downloadable standard Excel (.xlsx) SBOM import template with sample rows & guide sheet. */
export function buildSbomImportTemplate(): Promise<Buffer> {
	if (!cachedSbomTemplate) {
		cachedSbomTemplate = generateSbomImportTemplate().catch((error: unknown) => {
			cachedSbomTemplate = null;
			throw error;
		});
	}
	return cachedSbomTemplate;
}

async function generateSbomImportTemplate(): Promise<Buffer> {
	const workbook = new ExcelJS.Workbook();
	workbook.creator = "LingJing Inspect";
	workbook.created = new Date();
	workbook.subject = "软件组件与中间件清单导入模板";

	const dataSheet = workbook.addWorksheet("组件清单导入模板");
	dataSheet.columns = [
		{ header: "组件名称（必填）", key: "name", width: 28 },
		{ header: "版本号（必填）", key: "version", width: 18 },
		{ header: "组件类型", key: "ecosystem", width: 22 },
		{ header: "部署/安装路径（选填）", key: "installPath", width: 38 },
		{ header: "组件标识 PURL（选填）", key: "purl", width: 42 },
		{ header: "备注（选填）", key: "remark", width: 26 },
	];
	dataSheet.views = [{ state: "frozen", ySplit: 1 }];
	const headerRow = dataSheet.getRow(1);
	headerRow.height = 24;
	headerRow.font = { bold: true, color: { argb: "FFFFFFFF" }, size: 11 };
	headerRow.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FF1E3A5F" } };
	headerRow.alignment = { vertical: "middle", horizontal: "left" };

	const samples = [
		{
			name: "nginx",
			version: "1.24.0",
			ecosystem: "中间件/Web服务",
			installPath: "/usr/sbin/nginx",
			purl: "",
			remark: "示例：反向代理/Web中间件（可覆盖或删除）",
		},
		{
			name: "apache-tomcat",
			version: "9.0.85",
			ecosystem: "中间件/Web服务",
			installPath: "/opt/tomcat/lib/catalina.jar",
			purl: "pkg:maven/org.apache.tomcat/tomcat-catalina@9.0.85",
			remark: "示例：Java 应用服务器中间件",
		},
		{
			name: "spring-boot",
			version: "2.7.14",
			ecosystem: "Java框架/组件",
			installPath: "/opt/app/portal.jar",
			purl: "pkg:maven/org.springframework.boot/spring-boot@2.7.14",
			remark: "示例：Java 开发框架",
		},
		{
			name: "redis",
			version: "7.0.12",
			ecosystem: "数据库/缓存",
			installPath: "/usr/bin/redis-server",
			purl: "",
			remark: "示例：缓存与数据库服务",
		},
		{
			name: "KB5034441",
			version: "installed",
			ecosystem: "Windows补丁",
			installPath: "C:\\Windows\\servicing",
			purl: "",
			remark: "示例：Windows 安全补丁",
		},
	];
	for (const sample of samples) {
		dataSheet.addRow(sample);
	}

	const optionFormula = `"${TEMPLATE_ECOSYSTEM_OPTIONS.join(",")}"`;
	for (let r = 2; r <= 500; r += 1) {
		dataSheet.getCell(`C${r}`).dataValidation = {
			type: "list",
			allowBlank: true,
			formulae: [optionFormula],
			promptTitle: "选择组件类型",
			prompt: "请从下拉列表中选择最接近的组件/中间件/框架类型",
		};
	}

	const guideSheet = workbook.addWorksheet("填写说明");
	guideSheet.columns = [
		{ header: "字段列", key: "col", width: 24 },
		{ header: "是否必填", key: "req", width: 12 },
		{ header: "填写说明与示例", key: "desc", width: 72 },
	];
	guideSheet.views = [{ state: "frozen", ySplit: 1 }];
	const guideHeader = guideSheet.getRow(1);
	guideHeader.font = { bold: true, color: { argb: "FFFFFFFF" }, size: 11 };
	guideHeader.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FF254A70" } };
	for (const item of [
		{
			col: "组件名称（必填）",
			req: "必填",
			desc: "填写软件、中间件、开发框架、数据库、国产 OA 或补丁名称，如 nginx、apache-tomcat、spring-boot、fastjson、redis、geoserver、KB5034441。",
		},
		{
			col: "版本号（必填）",
			req: "建议必填",
			desc: "填写准确版本号用于 CVE/CNVD 漏洞区间比对，如 1.24.0、9.0.85、2.7.14；Windows 补丁可填 installed。",
		},
		{
			col: "组件类型",
			req: "选填",
			desc: `支持下拉选择：${TEMPLATE_ECOSYSTEM_OPTIONS.join(" / ")}。留空时系统自动归类为「其他」，不影响按名称和别名进行漏洞匹配。`,
		},
		{
			col: "部署/安装路径（选填）",
			req: "选填",
			desc: "便于定位整改路径，如 /usr/sbin/nginx、/opt/app/WEB-INF/lib/log4j-core-2.14.1.jar。",
		},
		{
			col: "组件标识 PURL（选填）",
			req: "选填",
			desc: "标准 Package URL（如 pkg:maven/com.alibaba/fastjson@1.2.80），不了解可留空。",
		},
		{
			col: "导入格式说明",
			req: "提示",
			desc: "请直接保存本 .xlsx 文件（或另存为 UTF-8 编码 .csv）后上传至「资产与组件 → 软件组件清单导入」。请勿删除第 1 行表头；重复导入相同条目会自动去重。",
		},
	]) {
		guideSheet.addRow(item);
	}

	return Buffer.from(await workbook.xlsx.writeBuffer());
}
