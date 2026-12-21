/** Safe atomic private-file writes and symlink-proof regular-file reads. */
import { randomUUID } from "node:crypto";
import {
	chmodSync,
	closeSync,
	constants,
	createReadStream,
	fstatSync,
	lstatSync,
	mkdirSync,
	openSync,
	type ReadStream,
	renameSync,
	unlinkSync,
	writeFileSync,
} from "node:fs";
import { dirname } from "node:path";

/** Atomically writes a private (0600) JSON file via exclusive temp file + rename. */
export function writePrivateJsonAtomic(filePath: string, data: unknown): void {
	mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 });
	const temporary = `${filePath}.${randomUUID()}.tmp`;
	try {
		writeFileSync(temporary, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600, flag: "wx" });
		chmodSync(temporary, 0o600);
		renameSync(temporary, filePath);
		chmodSync(filePath, 0o600);
	} catch (error) {
		try {
			unlinkSync(temporary);
		} catch {
			/* temporary file may not exist */
		}
		throw error;
	}
}

/** Opens a regular non-symlink file with O_NOFOLLOW (POSIX) and verifies dev/ino identity before returning a stream. */
export function openRegularFileStreamNoFollow(filePath: string, label = "file"): { bytes: number; stream: ReadStream } {
	const before = lstatSync(filePath);
	if (!before.isFile() || before.isSymbolicLink()) throw new Error(`Invalid ${label}`);
	const flags = constants.O_RDONLY | (process.platform === "win32" ? 0 : constants.O_NOFOLLOW);
	const fd = openSync(filePath, flags);
	try {
		const opened = fstatSync(fd);
		if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino) {
			throw new Error(`${label} changed while opening`);
		}
		return {
			bytes: opened.size,
			stream: createReadStream(filePath, { fd, autoClose: true }),
		};
	} catch (error) {
		closeSync(fd);
		throw error;
	}
}
