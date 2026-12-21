/** Shared pagination helpers to avoid duplicating paged-collection loops across server modules. */

export interface PageBounds {
	limit: number;
	offset: number;
}

export interface PageInput {
	limit?: number;
	offset?: number;
}

export function boundedPage(options: PageInput = {}, defaultLimit = 50, maxLimit = 200): PageBounds {
	const limit = options.limit ?? defaultLimit;
	const offset = options.offset ?? 0;
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > maxLimit) {
		throw new RangeError(`Invalid page limit: must be 1..${maxLimit}`);
	}
	if (!Number.isSafeInteger(offset) || offset < 0) {
		throw new RangeError("Invalid page offset");
	}
	return { limit, offset };
}

export function collectAllPages<T>(readPage: (offset: number) => T[], pageSize = 200): T[] {
	const rows: T[] = [];
	for (let offset = 0; ; offset += pageSize) {
		const batch = readPage(offset);
		rows.push(...batch);
		if (batch.length < pageSize) return rows;
	}
}
