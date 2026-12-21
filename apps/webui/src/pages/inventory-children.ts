/** Fetch every server page for one selected system, never applying stale system data. */
export interface InventoryChildren<Owner, Asset, Component> {
	owners: Owner[];
	assets: Asset[];
	components: Component[];
}

export type InventoryPageFetch = <Row>(path: string, key: string) => Promise<Row[]>;

export function createInventoryChildrenLoader<Owner, Asset, Component>(
	fetchPage: InventoryPageFetch,
	apply: (children: InventoryChildren<Owner, Asset, Component>) => void,
	reportError: (error: unknown) => void,
): {
	load(systemId: string, componentsOnly: boolean): Promise<void>;
	clear(): void;
} {
	let generation = 0;
	const empty = (): InventoryChildren<Owner, Asset, Component> => ({
		owners: [],
		assets: [],
		components: [],
	});
	const clear = (): void => {
		generation += 1;
		apply(empty());
	};
	const load = async (systemId: string, componentsOnly: boolean): Promise<void> => {
		const current = ++generation;
		apply(empty());
		const base = `/api/inventory/systems/${encodeURIComponent(systemId)}`;
		try {
			if (componentsOnly) {
				const components = await fetchPage<Component>(`${base}/sbom`, "components");
				if (current === generation) apply({ owners: [], assets: [], components });
				return;
			}
			const [owners, assets, components] = await Promise.all([
				fetchPage<Owner>(`${base}/owners`, "owners"),
				fetchPage<Asset>(`${base}/assets`, "assets"),
				fetchPage<Component>(`${base}/sbom`, "components"),
			]);
			if (current === generation) apply({ owners, assets, components });
		} catch (error) {
			if (current === generation) reportError(error);
		}
	};
	return { load, clear };
}
