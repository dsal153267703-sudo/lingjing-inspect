/**
 * Generates standard Windows PE resources (icon, Win10/11 asInvoker + Common-Controls v6
 * application manifest, and VS_VERSIONINFO .rc files) for the 4 Windows agent binaries,
 * and compiles them to .syso objects using windres when available.
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const resDir = join(root, "apps", "agent", "resources", "windows");
mkdirSync(resDir, { recursive: true });

function makeIconBitmap(size) {
	const width = size;
	const height = size;
	const pixels = Buffer.alloc(width * height * 4);
	const cx = (width - 1) / 2;

	for (let y = 0; y < height; y += 1) {
		for (let x = 0; x < width; x += 1) {
			const nx = (x - cx) / (width * 0.44);
			const ny = y / (height - 1);
			// Clean enterprise shield silhouette
			let maxHalfWidth = 0;
			if (ny >= 0.06 && ny <= 0.94) {
				if (ny < 0.22) {
					maxHalfWidth = 0.72 + ((ny - 0.06) / 0.16) * 0.24;
				} else if (ny < 0.56) {
					maxHalfWidth = 0.96 - ((ny - 0.22) / 0.34) * 0.1;
				} else {
					const t = (ny - 0.56) / 0.38;
					maxHalfWidth = Math.max(0, 0.86 * (1 - t * t));
				}
			}
			const inside = Math.abs(nx) <= maxHalfWidth;
			const border = inside && Math.abs(nx) >= maxHalfWidth - 0.13;
			const topEdge = inside && ny <= 0.13;
			// White checkmark inside shield
			const checkLeft = ny >= 0.47 && ny <= 0.68 && Math.abs(nx - (-0.36 + (ny - 0.47) * 1.45)) < 0.12;
			const checkRight = ny >= 0.32 && ny <= 0.68 && Math.abs(nx - (-0.06 + (0.68 - ny) * 1.35)) < 0.12;
			const isCheck = inside && !border && (checkLeft || checkRight);

			let r = 0;
			let g = 0;
			let b = 0;
			let a = 0;
			if (inside) {
				a = 255;
				if (isCheck) {
					r = 255;
					g = 255;
					b = 255;
				} else if (border || topEdge) {
					r = 14;
					g = 116;
					b = 214;
				} else {
					const grad = Math.round(ny * 35);
					r = 22;
					g = Math.max(60, 93 - Math.round(grad * 0.4));
					b = Math.min(255, 235 - grad);
				}
			}
			// BMP in ICO is stored bottom-up in BGRA order
			const row = height - 1 - y;
			const offset = (row * width + x) * 4;
			pixels[offset] = b;
			pixels[offset + 1] = g;
			pixels[offset + 2] = r;
			pixels[offset + 3] = a;
		}
	}

	const maskRowBytes = Math.ceil(width / 32) * 4;
	const mask = Buffer.alloc(maskRowBytes * height);
	const dib = Buffer.alloc(40);
	dib.writeUInt32LE(40, 0);
	dib.writeInt32LE(width, 4);
	dib.writeInt32LE(height * 2, 8);
	dib.writeUInt16LE(1, 12);
	dib.writeUInt16LE(32, 14);
	dib.writeUInt32LE(0, 16);
	dib.writeUInt32LE(pixels.length + mask.length, 20);
	return Buffer.concat([dib, pixels, mask]);
}

function buildIco(sizes) {
	const images = sizes.map((size) => ({ size, data: makeIconBitmap(size) }));
	const header = Buffer.alloc(6);
	header.writeUInt16LE(0, 0);
	header.writeUInt16LE(1, 2);
	header.writeUInt16LE(images.length, 4);
	const dirEntries = [];
	let offset = 6 + images.length * 16;
	for (const img of images) {
		const entry = Buffer.alloc(16);
		entry.writeUInt8(img.size >= 256 ? 0 : img.size, 0);
		entry.writeUInt8(img.size >= 256 ? 0 : img.size, 1);
		entry.writeUInt8(0, 2);
		entry.writeUInt8(0, 3);
		entry.writeUInt16LE(1, 4);
		entry.writeUInt16LE(32, 6);
		entry.writeUInt32LE(img.data.length, 8);
		entry.writeUInt32LE(offset, 12);
		dirEntries.push(entry);
		offset += img.data.length;
	}
	return Buffer.concat([header, ...dirEntries, ...images.map((img) => img.data)]);
}

const icoPath = join(resDir, "sentinel.ico");
writeFileSync(icoPath, buildIco([16, 32, 48]));

function buildManifest(assemblyName, description, enableVisualStyles) {
	const visualStylesBlock = enableVisualStyles
		? `  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
`
		: "";
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.2.0.0" processorArchitecture="amd64" name="${assemblyName}" type="win32"/>
  <description>${description}</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, System</dpiAwareness>
    </windowsSettings>
  </application>
${visualStylesBlock}</assembly>
`;
}

const targets = [
	{
		dir: "sentinel-agent",
		filename: "sentinel-agent.exe",
		internalName: "sentinel-agent",
		assemblyName: "LingJingInspect.Endpoint.Agent",
		description: "LingJing Inspect Endpoint Compliance Agent",
		visualStyles: false,
	},
	{
		dir: "sentinel-guard",
		filename: "sentinel-guard.exe",
		internalName: "sentinel-guard",
		assemblyName: "LingJingInspect.Endpoint.Guard",
		description: "LingJing Inspect Endpoint Guard Supervisor Service",
		visualStyles: false,
	},
	{
		dir: "sentinel-tray",
		filename: "sentinel-tray.exe",
		internalName: "sentinel-tray",
		assemblyName: "LingJingInspect.Endpoint.Tray",
		description: "LingJing Inspect Desktop Status and Authorized Exit Console",
		visualStyles: true,
	},
	{
		dir: "sentinel-ctl",
		filename: "sentinel-ctl.exe",
		internalName: "sentinel-ctl",
		assemblyName: "LingJingInspect.Endpoint.Control",
		description: "LingJing Inspect Authorized Exit Command-Line Utility",
		visualStyles: false,
	},
];

function findWindres() {
	const candidates = [
		process.env.WINDRES,
		"C:\\TDM-GCC-64\\bin\\windres.exe",
		"windres.exe",
		"x86_64-w64-mingw32-windres",
		"windres",
	].filter(Boolean);
	for (const candidate of candidates) {
		try {
			if (candidate.includes("\\") || candidate.includes("/")) {
				if (!existsSync(candidate)) continue;
			}
			execFileSync(candidate, ["--version"], { stdio: "ignore" });
			return candidate;
		} catch {
			// Try next candidate
		}
	}
	return null;
}

const windres = findWindres();
if (!windres) {
	console.error("windres not found; generated .rc/.manifest/.ico files only");
	process.exit(1);
}

for (const target of targets) {
	const manifestName = `${target.dir}.manifest`;
	const manifestPath = join(resDir, manifestName);
	writeFileSync(manifestPath, buildManifest(target.assemblyName, target.description, target.visualStyles), "utf8");

	const rcPath = join(resDir, `${target.dir}.rc`);
	const rcContent = `1 ICON "sentinel.ico"
1 24 "${manifestName}"

1 VERSIONINFO
FILEVERSION 1,2,0,0
PRODUCTVERSION 1,2,0,0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "LingJing Inspect Security Operations"
      VALUE "FileDescription", "${target.description}"
      VALUE "FileVersion", "1.2.0.0"
      VALUE "InternalName", "${target.internalName}"
      VALUE "LegalCopyright", "Copyright (C) 2026 LingJing Inspect Security Operations"
      VALUE "OriginalFilename", "${target.filename}"
      VALUE "ProductName", "LingJing Inspect Endpoint Agent"
      VALUE "ProductVersion", "1.2.0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 1200
  END
END
`;
	writeFileSync(rcPath, rcContent, "utf8");

	const sysoPath = join(root, "apps", "agent", "cmd", target.dir, "resource_windows_amd64.syso");
	execFileSync(windres, ["-F", "pe-x86-64", "-I", resDir, "-i", rcPath, "-o", sysoPath], {
		cwd: resDir,
		stdio: "inherit",
	});
	console.log(`compiled ${sysoPath}`);
}
