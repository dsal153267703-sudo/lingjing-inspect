import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const expected = new Map([
	[
		"package.json",
		{
			dependencies: {},
			devDependencies: {
				"@biomejs/biome": "2.3.5",
				"@types/node": "22.19.19",
				shx: "0.3.4",
				typescript: "5.9.3",
				vitest: "5.1.2",
			},
		},
	],
	[
		"apps/server/package.json",
		{
			dependencies: { exceljs: "4.4.0", mammoth: "1.13.0", unpdf: "2.2.3", ws: "8.22.0", zod: "4.6.7" },
			devDependencies: { "@types/ws": "8.18.2" },
		},
	],
	[
		"apps/webui/package.json",
		{
			dependencies: {
				"@ant-design/cssinjs": "2.1.2",
				"@ant-design/icons": "6.3.4",
				"@ant-design/pro-components": "3.1.15-8",
				antd: "6.6.8",
				dayjs: "1.11.23",
				react: "19.3.0",
				"react-dom": "19.3.0",
			},
			devDependencies: {
				"@types/react": "19.3.0",
				"@types/react-dom": "19.3.0",
				"@vitejs/plugin-react": "6.1.2",
				vite: "8.3.4",
			},
		},
	],
]);
const banned = new Set(["pdf-parse", "@napi-rs/canvas", "better-sqlite3"]);
const errors = [];
const manifests = [];

function visit(directory) {
	for (const entry of readdirSync(directory, { withFileTypes: true })) {
		if (entry.isDirectory()) {
			if (![".git", "node_modules", "dist", "coverage", "data"].includes(entry.name))
				visit(join(directory, entry.name));
		} else if (entry.isFile() && entry.name === "package.json") {
			manifests.push(join(directory, entry.name));
		}
	}
}

visit(root);
for (const manifestPath of manifests) {
	const path = relative(root, manifestPath).replaceAll("\\", "/");
	const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
	for (const section of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
		for (const [name, version] of Object.entries(manifest[section] ?? {})) {
			if (banned.has(name) || name.startsWith("@earendil-works/pi-")) errors.push(`${path}: forbidden package ${name}`);
			if (typeof version !== "string" || /[~^]/.test(version)) errors.push(`${path}: unpinned ${name}: ${version}`);
		}
	}
	const spec = expected.get(path);
	if (!spec) {
		errors.push(`${path}: undeclared workspace package.json`);
		continue;
	}
	for (const section of ["dependencies", "devDependencies"]) {
		const actual = manifest[section] ?? {};
		const required = spec[section];
		for (const name of new Set([...Object.keys(actual), ...Object.keys(required)])) {
			if (actual[name] !== required[name])
				errors.push(`${path}: ${section}.${name} must be ${required[name] ?? "absent"}`);
		}
	}
}
for (const path of expected.keys())
	if (!manifests.some((file) => relative(root, file).replaceAll("\\", "/") === path)) errors.push(`missing ${path}`);
const main = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
if (JSON.stringify(main.workspaces) !== JSON.stringify(["apps/server", "apps/webui"]))
	errors.push("root workspaces must be apps/server, apps/webui");
if (main.engines?.node !== ">=22.19.0") errors.push("root engines.node must be >=22.19.0");
for (const path of ["packages/coding-agent", "docker/Dockerfile", "docs/contract"]) {
	if (existsSync(join(root, path))) errors.push(`forbidden upstream path: ${path}`);
}
if (errors.length > 0) {
	for (const error of errors) console.error(error);
	process.exitCode = 1;
} else {
	console.log(`Pinned dependencies verified: ${manifests.length} manifests, no forbidden packages or upstream paths.`);
}
