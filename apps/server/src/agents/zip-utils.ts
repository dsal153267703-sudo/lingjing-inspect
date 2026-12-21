/** Read stored and deflated ZIP entries from memory without extracting files to disk. */

import { deflateRawSync, inflateRawSync } from "node:zlib";

function t(message: string, values: Record<string, string | number> = {}): string {
	return message.replace(/\{([A-Za-z0-9_]+)\}/g, (matched, key: string) => String(values[key] ?? matched));
}

/** Largest single compressed or uncompressed entry accepted. */
export const MAX_ZIP_ENTRY_BYTES = 4 * 1024 * 1024;
/**
 * Largest archive accepted, so a stray upload cannot exhaust memory: the
 * archive is held whole in the process while it is read.
 */
export const MAX_ZIP_TOTAL_BYTES = 512 * 1024 * 1024;
/**
 * Largest total uncompressed payload accepted across one archive. The compressed
 * size cap alone does not bound a high-ratio archive: 18MB can expand into
 * gigabytes across thousands of entries, and every inflated byte blocks the
 * event loop until the entry is stored or skipped.
 */
export const MAX_ZIP_UNCOMPRESSED_BYTES = 512 * 1024 * 1024;

/** One readable entry. */
export interface ZipEntry {
	name: string;
	data: Buffer;
}

/** Why an entry was not read. */
export interface ZipSkip {
	name: string;
	reason: string;
}

/** A zip being read: pull `entries` to inflate one file at a time. */
export interface ZipStream {
	entries: Generator<ZipEntry>;
	/** Filled while `entries` is drained. */
	skipped: ZipSkip[];
}

const EOCD_SIGNATURE = 0x06054b50;
const ZIP64_EOCD_SIGNATURE = 0x06064b50;
const ZIP64_LOCATOR_SIGNATURE = 0x07064b50;
const CENTRAL_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;

/** The 64-bit sentinel a zip64 field leaves in its 32-bit slot. */
const ZIP64_SENTINEL = 0xffffffff;

function findEocd(buffer: Buffer): number {
	// The comment is capped at 65535 bytes, so scanning the last 64KB + 22
	// bytes of the file is always enough to find the EOCD record.
	const searchStart = Math.max(0, buffer.length - (65535 + 22));
	for (let offset = buffer.length - 22; offset >= searchStart; offset--) {
		if (buffer.readUInt32LE(offset) === EOCD_SIGNATURE) return offset;
	}
	return -1;
}

interface CentralDirectory {
	entryCount: number;
	offset: number;
	size: number;
}

/**
 * Where the central directory starts and how many entries it holds, following
 * the zip64 record when the 32-bit fields are sentinels. Throws when the file
 * says zip64 but carries no usable zip64 directory: reading on would report
 * 65535 entries as if that were the whole archive.
 */
function centralDirectory(buffer: Buffer, eocd: number): CentralDirectory {
	const entryCount16 = buffer.readUInt16LE(eocd + 10);
	const size32 = buffer.readUInt32LE(eocd + 12);
	const offset32 = buffer.readUInt32LE(eocd + 16);
	if (entryCount16 !== 0xffff && size32 !== ZIP64_SENTINEL && offset32 !== ZIP64_SENTINEL) {
		return { entryCount: entryCount16, offset: offset32, size: size32 };
	}
	const locator = eocd - 20;
	if (locator < 0 || buffer.readUInt32LE(locator) !== ZIP64_LOCATOR_SIGNATURE) {
		throw new Error(t("zip 使用了 zip64，但缺少 zip64 目录定位记录，无法确定条目总数"));
	}
	const record = Number(buffer.readBigUInt64LE(locator + 8));
	if (record + 56 > buffer.length || buffer.readUInt32LE(record) !== ZIP64_EOCD_SIGNATURE) {
		throw new Error(t("zip 的 zip64 目录记录损坏"));
	}
	const entryCount = Number(buffer.readBigUInt64LE(record + 32));
	const size = Number(buffer.readBigUInt64LE(record + 40));
	const offset = Number(buffer.readBigUInt64LE(record + 48));
	if (!Number.isSafeInteger(entryCount) || entryCount < 0 || !Number.isSafeInteger(offset) || offset < 0) {
		throw new Error(t("zip 的 zip64 目录字段超出可读范围"));
	}
	return { entryCount, offset, size };
}

/** Walk the central directory, inflating each entry only when it is pulled. */
function* walkCentralDirectory(buffer: Buffer, directory: CentralDirectory, skipped: ZipSkip[]): Generator<ZipEntry> {
	let offset = directory.offset;
	let totalUncompressed = 0;
	for (let index = 0; index < directory.entryCount; index++) {
		if (offset + 46 > buffer.length || buffer.readUInt32LE(offset) !== CENTRAL_SIGNATURE) {
			skipped.push({ name: `#${index}`, reason: t("zip 目录损坏") });
			return;
		}
		const flags = buffer.readUInt16LE(offset + 8);
		const method = buffer.readUInt16LE(offset + 10);
		const compressedSize = buffer.readUInt32LE(offset + 20);
		const nameLength = buffer.readUInt16LE(offset + 28);
		const extraLength = buffer.readUInt16LE(offset + 30);
		const commentLength = buffer.readUInt16LE(offset + 32);
		const localOffset = buffer.readUInt32LE(offset + 42);
		const name = buffer.subarray(offset + 46, offset + 46 + nameLength).toString("utf8");
		offset += 46 + nameLength + extraLength + commentLength;

		if (name.endsWith("/")) continue; // directory entry
		if (compressedSize === ZIP64_SENTINEL || localOffset === ZIP64_SENTINEL) {
			skipped.push({ name, reason: t("条目的 64 位长度或偏移未支持") });
			continue;
		}
		if ((flags & 0x1) !== 0) {
			skipped.push({ name, reason: t("加密的条目") });
			continue;
		}
		if (compressedSize > MAX_ZIP_ENTRY_BYTES) {
			skipped.push({ name, reason: t("文件过大") });
			continue;
		}
		// The local header's own name/extra lengths decide where the data
		// starts; the central directory's copies are not always equal.
		if (localOffset + 30 > buffer.length || buffer.readUInt32LE(localOffset) !== LOCAL_SIGNATURE) {
			skipped.push({ name, reason: t("本地头损坏") });
			continue;
		}
		const localNameLength = buffer.readUInt16LE(localOffset + 26);
		const localExtraLength = buffer.readUInt16LE(localOffset + 28);
		const dataStart = localOffset + 30 + localNameLength + localExtraLength;
		const raw = buffer.subarray(dataStart, dataStart + compressedSize);
		if (raw.length < compressedSize) {
			skipped.push({ name, reason: t("数据不完整") });
			continue;
		}
		try {
			// `maxOutputLength` bounds a deflate bomb: a few KB of compressed
			// data must not inflate to gigabytes before the size check sees it.
			const data =
				method === 0
					? Buffer.from(raw)
					: method === 8
						? inflateRawSync(raw, { maxOutputLength: MAX_ZIP_ENTRY_BYTES })
						: null;
			if (!data) {
				skipped.push({ name, reason: t("不支持的压缩方式 {method}", { method }) });
				continue;
			}
			totalUncompressed += data.length;
			if (totalUncompressed > MAX_ZIP_UNCOMPRESSED_BYTES) {
				skipped.push({ name, reason: t("解压后总大小超过上限") });
				return;
			}
			yield { name, data };
		} catch {
			skipped.push({ name, reason: t("解压失败或解压后过大") });
		}
	}
}

/** Open an archive for entry-at-a-time reading. Throws if it is not readable. */
export function openZip(buffer: Buffer): ZipStream {
	if (buffer.length < 22) throw new Error(t("不是有效的 zip 文件（太小）"));
	if (buffer.length > MAX_ZIP_TOTAL_BYTES) {
		throw new Error(t("zip 文件过大（上限 {size}MB）", { size: Math.round(MAX_ZIP_TOTAL_BYTES / 1024 / 1024) }));
	}
	const eocd = findEocd(buffer);
	if (eocd < 0) throw new Error(t("找不到 zip 目录（可能不是 zip 文件）"));
	const directory = centralDirectory(buffer, eocd);
	if (directory.offset + directory.size > buffer.length) throw new Error(t("zip 目录越界"));
	const skipped: ZipSkip[] = [];
	return { entries: walkCentralDirectory(buffer, directory, skipped), skipped };
}

/** Read an archive into memory; `openZip` is the streaming form. */
export function readZip(buffer: Buffer): { entries: ZipEntry[]; skipped: ZipSkip[] } {
	const stream = openZip(buffer);
	const entries = [...stream.entries];
	return { entries, skipped: stream.skipped };
}

const CRC32_TABLE = (() => {
	const table = new Uint32Array(256);
	for (let i = 0; i < 256; i++) {
		let c = i;
		for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
		table[i] = c >>> 0;
	}
	return table;
})();

export function crc32(buf: Buffer): number {
	let c = 0xffffffff;
	for (let i = 0; i < buf.length; i++) {
		c = (CRC32_TABLE[(c ^ (buf[i] ?? 0)) & 0xff] ?? 0) ^ (c >>> 8);
	}
	return (c ^ 0xffffffff) >>> 0;
}

export function buildZipArchive(entries: ReadonlyArray<{ name: string; data: Buffer; store?: boolean }>): Buffer {
	const locals: Buffer[] = [];
	const centrals: Buffer[] = [];
	let offset = 0;
	for (const entry of entries) {
		const nameBuf = Buffer.from(entry.name, "utf8");
		const useStore = entry.store === true;
		const compressed = useStore ? entry.data : deflateRawSync(entry.data);
		const method = useStore ? 0 : 8;
		const checksum = crc32(entry.data);

		const local = Buffer.alloc(30 + nameBuf.length);
		local.writeUInt32LE(0x04034b50, 0);
		local.writeUInt16LE(20, 4);
		local.writeUInt16LE(0x0800, 6);
		local.writeUInt16LE(method, 8);
		local.writeUInt16LE(0, 10);
		local.writeUInt16LE(0x5421, 12);
		local.writeUInt32LE(checksum, 14);
		local.writeUInt32LE(compressed.length, 18);
		local.writeUInt32LE(entry.data.length, 22);
		local.writeUInt16LE(nameBuf.length, 26);
		local.writeUInt16LE(0, 28);
		nameBuf.copy(local, 30);
		locals.push(local, compressed);

		const central = Buffer.alloc(46 + nameBuf.length);
		central.writeUInt32LE(0x02014b50, 0);
		central.writeUInt16LE(20, 4);
		central.writeUInt16LE(20, 6);
		central.writeUInt16LE(0x0800, 8);
		central.writeUInt16LE(method, 10);
		central.writeUInt16LE(0, 12);
		central.writeUInt16LE(0x5421, 14);
		central.writeUInt32LE(checksum, 16);
		central.writeUInt32LE(compressed.length, 20);
		central.writeUInt32LE(entry.data.length, 24);
		central.writeUInt16LE(nameBuf.length, 28);
		central.writeUInt16LE(0, 30);
		central.writeUInt16LE(0, 32);
		central.writeUInt16LE(0, 34);
		central.writeUInt16LE(0, 36);
		central.writeUInt32LE(0, 38);
		central.writeUInt32LE(offset, 42);
		nameBuf.copy(central, 46);
		centrals.push(central);

		offset += local.length + compressed.length;
	}
	const centralBuf = Buffer.concat(centrals);
	const eocd = Buffer.alloc(22);
	eocd.writeUInt32LE(0x06054b50, 0);
	eocd.writeUInt16LE(0, 4);
	eocd.writeUInt16LE(0, 6);
	eocd.writeUInt16LE(entries.length, 8);
	eocd.writeUInt16LE(entries.length, 10);
	eocd.writeUInt32LE(centralBuf.length, 12);
	eocd.writeUInt32LE(offset, 16);
	eocd.writeUInt16LE(0, 20);
	return Buffer.concat([...locals, centralBuf, eocd]);
}

export function xmlEscape(text: string): string {
	let clean = "";
	for (let i = 0; i < text.length; i++) {
		const code = text.charCodeAt(i);
		if (code === 9 || code === 10 || code === 13 || code >= 32) clean += text[i] ?? "";
	}
	return clean
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;")
		.replace(/'/g, "&apos;");
}
