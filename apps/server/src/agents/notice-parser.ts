/** Parse untrusted inspection notices without a network or native PDF dependency. */
import { spawn } from "node:child_process";
import mammoth from "mammoth";
import { extractText, getDocumentProxy } from "unpdf";
import { openZip } from "./zip-utils.js";

const MAX_NOTICE_BYTES = 16 * 1024 * 1024;
const MAX_TEXT_BYTES = 2 * 1024 * 1024;
const MAX_PDF_PAGES = 100;
const MAX_DOCX_ENTRIES = 256;
const MAX_DOCX_INFLATED_BYTES = 24 * 1024 * 1024;

export interface ParsedNotice {
	format: "docx" | "pdf" | "txt" | "md";
	text: string;
	markdown: string;
	tables: string[][][];
	warnings: string[];
}

export interface NoticeParserOptions {
	/** Invoke the local pdftotext binary only when PDF.js extracts too little text. */
	enablePdftotext?: boolean;
	/** Admin-configured binary path; the basename must remain pdftotext. */
	pdftotextExecutable?: string;
	/** A deterministic fixture or a private OCR gateway may replace the local fallback. */
	pdfTextFallback?: (data: Buffer) => Promise<string>;
	signal?: AbortSignal;
}

function xmlText(value: string): string {
	return value.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);/g, (_source, entity: string) => {
		switch (entity) {
			case "amp":
				return "&";
			case "lt":
				return "<";
			case "gt":
				return ">";
			case "quot":
				return '"';
			case "apos":
				return "'";
			default: {
				const point = entity.startsWith("#x") ? Number.parseInt(entity.slice(2), 16) : Number(entity.slice(1));
				return point > 0 && point <= 0x10ffff && (point < 0xd800 || point > 0xdfff) ? String.fromCodePoint(point) : "";
			}
		}
	});
}

function markdownCell(value: string): string {
	return value.replace(/\s+/g, " ").trim().replaceAll("|", "\\|");
}

/** Walk the bounded OOXML body in order so tables do not drift to the end. */
function docxStructure(xml: string): { markdown: string; tables: string[][][] } {
	if (/<!DOCTYPE|<!ENTITY/i.test(xml)) throw new Error("DOCX contains an unsupported XML declaration");
	const sections: string[] = [];
	const tables: string[][][] = [];
	let table: string[][] | undefined;
	let row: string[] | undefined;
	let cell: string[] | undefined;
	let paragraph: { text: string; heading: number } | undefined;
	let insideText = false;
	for (const match of xml.matchAll(/<[^>]*>|[^<]+/g)) {
		const token = match[0];
		if (/^<w:tbl(?:\s|>)/.test(token)) {
			if (table) throw new Error("Nested DOCX tables are not supported");
			table = [];
		} else if (/^<\/w:tbl\s*>/.test(token)) {
			if (!table) continue;
			const width = Math.max(0, ...table.map((item) => item.length));
			if (width > 0 && table.length > 0) {
				const normalized = table.map((items) =>
					Array.from({ length: width }, (_, index) => markdownCell(items[index] ?? "")),
				);
				tables.push(normalized);
				const head = normalized[0];
				if (head) {
					const rest = normalized.slice(1);
					sections.push(
						[
							`| ${head.join(" | ")} |`,
							`| ${head.map(() => "---").join(" | ")} |`,
							...rest.map((items) => `| ${items.join(" | ")} |`),
						].join("\n"),
					);
				}
			}
			table = undefined;
		} else if (/^<w:tr(?:\s|>)/.test(token)) {
			if (table) row = [];
		} else if (/^<\/w:tr\s*>/.test(token)) {
			if (table && row) table.push(row);
			row = undefined;
		} else if (/^<w:tc(?:\s|>)/.test(token)) {
			if (row) cell = [];
		} else if (/^<\/w:tc\s*>/.test(token)) {
			if (row && cell) row.push(cell.join(" "));
			cell = undefined;
		} else if (/^<w:p(?:\s|>)/.test(token)) {
			paragraph = { text: "", heading: 0 };
		} else if (/^<\/w:p\s*>/.test(token)) {
			const value = paragraph?.text.replace(/\s+/g, " ").trim() ?? "";
			if (value) {
				if (cell) cell.push(value);
				else if (!table) sections.push(`${paragraph?.heading ? `${"#".repeat(paragraph.heading)} ` : ""}${value}`);
			}
			paragraph = undefined;
		} else if (/^<w:pStyle\b/.test(token) && paragraph) {
			const style = /\bw:val=["'](?:Heading|heading)([1-6])["']/.exec(token);
			if (style) paragraph.heading = Number(style[1]);
		} else if (/^<w:t(?:\s|>)/.test(token)) {
			insideText = true;
		} else if (/^<\/w:t\s*>/.test(token)) {
			insideText = false;
		} else if (/^<w:(?:tab|br)\b/.test(token) && paragraph) {
			paragraph.text += " ";
		} else if (insideText && paragraph && !token.startsWith("<")) {
			paragraph.text += xmlText(token);
		}
	}
	return { markdown: sections.join("\n\n"), tables };
}

async function localPdfToText(data: Buffer, executable: string, signal?: AbortSignal): Promise<string> {
	if (!/(?:^|[\\/])pdftotext(?:\.exe)?$/i.test(executable))
		throw new Error("Only pdftotext is an approved PDF fallback");
	return new Promise<string>((resolve, reject) => {
		const child = spawn(executable, ["-layout", "-enc", "UTF-8", "-", "-"], {
			windowsHide: true,
			shell: false,
			stdio: ["pipe", "pipe", "pipe"],
			signal,
		});
		const output: Buffer[] = [];
		let size = 0;
		let error = "";
		const timer = setTimeout(() => child.kill(), 10_000);
		child.stdout.on("data", (chunk: Buffer) => {
			size += chunk.length;
			if (size > MAX_TEXT_BYTES) child.kill();
			else output.push(chunk);
		});
		child.stderr.on("data", (chunk: Buffer) => {
			error = (error + chunk.toString("utf8")).slice(0, 1024);
		});
		child.once("error", (cause) => {
			clearTimeout(timer);
			reject(cause);
		});
		child.once("close", (code) => {
			clearTimeout(timer);
			if (size > MAX_TEXT_BYTES || code !== 0)
				reject(new Error(error || "pdftotext failed or exceeded its output budget"));
			else resolve(Buffer.concat(output).toString("utf8"));
		});
		child.stdin.end(data);
	});
}

export async function parseNoticeDocument(
	input: { filename: string; data: Buffer | Uint8Array },
	options: NoticeParserOptions = {},
): Promise<ParsedNotice> {
	const data = Buffer.from(input.data);
	if (data.length < 1 || data.length > MAX_NOTICE_BYTES) throw new Error("Notice file is empty or exceeds 16 MiB");
	options.signal?.throwIfAborted();
	if (/\.(?:txt|md)$/i.test(input.filename)) {
		const format = /\.md$/i.test(input.filename) ? "md" : "txt";
		let text: string;
		try {
			text = new TextDecoder("utf-8", { fatal: true })
				.decode(data)
				.replace(/^\uFEFF/, "")
				.trim();
		} catch {
			throw new Error("Notice text must be UTF-8");
		}
		if (!text || Buffer.byteLength(text) > MAX_TEXT_BYTES) throw new Error("Notice text is empty or exceeds 2 MiB");
		return { format, text, markdown: text, tables: [], warnings: [] };
	}
	if (data.length < 8) throw new Error("Notice file is too small");
	if (/\.docx$/i.test(input.filename)) {
		let documentXml: string | undefined;
		const archive = openZip(data);
		let entries = 0;
		let inflatedBytes = 0;
		for (const entry of archive.entries) {
			entries++;
			inflatedBytes += entry.data.length;
			if (entries > MAX_DOCX_ENTRIES || inflatedBytes > MAX_DOCX_INFLATED_BYTES)
				throw new Error("DOCX entry count or inflated size exceeds its safety budget");
			if (entry.name === "word/document.xml" && entry.data.length > MAX_TEXT_BYTES)
				throw new Error("DOCX document.xml exceeds 2 MiB");
			if (entry.name === "word/document.xml") documentXml = entry.data.toString("utf8");
		}
		if (archive.skipped.length) throw new Error("DOCX contains unsupported or oversized ZIP entries");
		if (!documentXml) throw new Error("DOCX word/document.xml is missing");
		const structure = docxStructure(documentXml);
		const raw = await mammoth.extractRawText({ buffer: data });
		const text = raw.value.trim();
		if (!text && !structure.markdown) throw new Error("DOCX has no extractable text");
		if (Buffer.byteLength(text) > MAX_TEXT_BYTES || Buffer.byteLength(structure.markdown) > MAX_TEXT_BYTES)
			throw new Error("DOCX text exceeds 2 MiB");
		return {
			format: "docx",
			text,
			markdown: structure.markdown || text,
			tables: structure.tables,
			warnings: raw.messages.map((message) => message.message).slice(0, 20),
		};
	}
	if (!/\.pdf$/i.test(input.filename)) throw new Error("Only .docx, .pdf, .txt and .md notices are supported");
	let extracted = "";
	let extractionError: unknown;
	let totalPages = 0;
	try {
		const pdf = await getDocumentProxy(new Uint8Array(data), { maxImageSize: 16_777_216 });
		try {
			totalPages = pdf.numPages;
			if (totalPages > MAX_PDF_PAGES) throw new Error("PDF exceeds 100 pages");
			extracted = (await extractText(pdf, { mergePages: true })).text.trim();
		} finally {
			await pdf.loadingTask.destroy();
		}
	} catch (error) {
		extractionError = error;
	}
	if (totalPages > MAX_PDF_PAGES) throw new Error("PDF exceeds 100 pages");
	const warnings: string[] = [];
	if (extracted.length < 20 && (options.enablePdftotext || options.pdfTextFallback)) {
		try {
			const fallback = options.pdfTextFallback
				? await options.pdfTextFallback(data)
				: await localPdfToText(data, options.pdftotextExecutable ?? "pdftotext", options.signal);
			if (fallback.trim().length > extracted.length) extracted = fallback.trim();
		} catch (error) {
			warnings.push(`PDF fallback failed: ${error instanceof Error ? error.message : "unknown error"}`);
		}
	}
	if (!extracted)
		throw new Error(extractionError instanceof Error ? extractionError.message : "PDF has no extractable text");
	if (Buffer.byteLength(extracted) > MAX_TEXT_BYTES) throw new Error("PDF text exceeds 2 MiB");
	return {
		format: "pdf",
		text: extracted,
		markdown: extracted,
		tables: [],
		warnings: totalPages ? warnings : [...warnings, "PDF.js could not determine page count"],
	};
}
