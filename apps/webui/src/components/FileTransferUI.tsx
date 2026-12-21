import {
	CheckCircleFilled,
	CloudDownloadOutlined,
	CloudUploadOutlined,
	DeleteOutlined,
	DesktopOutlined,
	FileExcelOutlined,
	FileTextOutlined,
	FileZipOutlined,
	FolderOpenOutlined,
	LinuxOutlined,
	LoadingOutlined,
	PaperClipOutlined,
	WindowsOutlined,
} from "@ant-design/icons";
import { Button, Tag } from "antd";
import type { DragEvent, ReactNode } from "react";
import { useId, useRef, useState } from "react";
import { formatBytes } from "../lib/labels.js";

export interface UploadDropzoneProps {
	title: string;
	subtitle?: string;
	formats: string[];
	accept: string;
	maxSizeLabel?: string;
	loading?: boolean;
	disabled?: boolean;
	multiple?: boolean;
	compact?: boolean;
	inputAriaLabel: string;
	selectedFileName?: string | undefined;
	selectedFileSize?: number | undefined;
	statusHint?: string | undefined;
	onSelectFile?: (file: File) => void | Promise<void>;
	onSelectFiles?: (files: File[]) => void | Promise<void>;
	onClear?: () => void;
}

export function UploadDropzone(props: UploadDropzoneProps) {
	const inputId = useId();
	const inputRef = useRef<HTMLInputElement | null>(null);
	const [dragging, setDragging] = useState(false);

	const emitFiles = (fileList: FileList | null) => {
		if (!fileList || fileList.length === 0 || props.disabled || props.loading) return;
		const files = Array.from(fileList);
		if (props.onSelectFiles) {
			void props.onSelectFiles(files);
		} else if (props.onSelectFile && files[0]) {
			void props.onSelectFile(files[0]);
		}
	};

	const handleDrop = (event: DragEvent<HTMLElement>) => {
		event.preventDefault();
		event.stopPropagation();
		setDragging(false);
		if (props.disabled || props.loading) return;
		emitFiles(event.dataTransfer.files);
	};

	const handleDragOver = (event: DragEvent<HTMLElement>) => {
		event.preventDefault();
		event.stopPropagation();
		if (!props.disabled && !props.loading) setDragging(true);
	};

	const handleDragLeave = (event: DragEvent<HTMLElement>) => {
		event.preventDefault();
		event.stopPropagation();
		setDragging(false);
	};

	const openPicker = () => {
		if (props.disabled || props.loading) return;
		inputRef.current?.click();
	};

	return (
		<section
			aria-label={props.title}
			className={[
				"transfer-dropzone",
				props.compact ? "transfer-dropzone-compact" : "",
				dragging ? "is-dragging" : "",
				props.loading ? "is-loading" : "",
				props.disabled ? "is-disabled" : "",
			]
				.filter(Boolean)
				.join(" ")}
			onDragEnter={handleDragOver}
			onDragOver={handleDragOver}
			onDragLeave={handleDragLeave}
			onDrop={handleDrop}
		>
			<input
				id={inputId}
				ref={inputRef}
				className="transfer-hidden-input"
				type="file"
				accept={props.accept}
				multiple={props.multiple}
				disabled={props.disabled || props.loading}
				aria-label={props.inputAriaLabel}
				onChange={(event) => {
					emitFiles(event.target.files);
					event.target.value = "";
				}}
			/>
			<div className="transfer-dropzone-main">
				<div className="transfer-icon-badge" aria-hidden="true">
					{props.loading ? <LoadingOutlined spin /> : <CloudUploadOutlined />}
				</div>
				<div className="transfer-dropzone-copy">
					<div className="transfer-dropzone-title">{props.loading ? "正在上传并处理文件…" : props.title}</div>
					{props.subtitle && <div className="transfer-dropzone-sub">{props.subtitle}</div>}
					<div className="transfer-format-row">
						{props.formats.map((format) => (
							<span key={format} className="transfer-format-pill">
								{format}
							</span>
						))}
						{props.maxSizeLabel && <span className="transfer-size-pill">{props.maxSizeLabel}</span>}
					</div>
				</div>
				<div className="transfer-dropzone-action">
					<Button
						type="primary"
						icon={<FolderOpenOutlined />}
						loading={Boolean(props.loading)}
						disabled={Boolean(props.disabled)}
						onClick={openPicker}
					>
						{props.selectedFileName ? "重新选择" : "选择文件"}
					</Button>
				</div>
			</div>
			{props.selectedFileName && (
				<div className="transfer-selected-bar">
					<CheckCircleFilled className="transfer-selected-icon" />
					<span className="transfer-selected-name" title={props.selectedFileName}>
						{props.selectedFileName}
					</span>
					{props.selectedFileSize !== undefined && (
						<span className="transfer-selected-size">{formatBytes(props.selectedFileSize)}</span>
					)}
					{props.statusHint && <Tag color="blue">{props.statusHint}</Tag>}
					{props.onClear && !props.loading && (
						<button type="button" className="transfer-clear-btn" aria-label="清除已选文件" onClick={props.onClear}>
							<DeleteOutlined />
						</button>
					)}
				</div>
			)}
		</section>
	);
}

export interface DownloadActionCardProps {
	title: string;
	description: string;
	buttonLabel: string;
	kind?: "excel" | "zip" | "doc" | "generic";
	badges?: string[];
	loading?: boolean;
	disabled?: boolean;
	extra?: ReactNode;
	onDownload: () => void | Promise<void>;
}

export function DownloadActionCard(props: DownloadActionCardProps) {
	const icon =
		props.kind === "excel" ? (
			<FileExcelOutlined />
		) : props.kind === "zip" ? (
			<FileZipOutlined />
		) : props.kind === "doc" ? (
			<FileTextOutlined />
		) : (
			<CloudDownloadOutlined />
		);

	return (
		<div className={`transfer-download-card transfer-kind-${props.kind ?? "generic"}`}>
			<div className="transfer-download-icon" aria-hidden="true">
				{icon}
			</div>
			<div className="transfer-download-body">
				<div className="transfer-download-title">{props.title}</div>
				<div className="transfer-download-desc">{props.description}</div>
				{props.badges && props.badges.length > 0 && (
					<div className="transfer-format-row">
						{props.badges.map((badge) => (
							<span key={badge} className="transfer-format-pill">
								{badge}
							</span>
						))}
					</div>
				)}
			</div>
			<div className="transfer-download-actions">
				{props.extra}
				<Button
					type="primary"
					icon={<CloudDownloadOutlined />}
					loading={Boolean(props.loading)}
					disabled={Boolean(props.disabled)}
					onClick={() => void props.onDownload()}
				>
					{props.buttonLabel}
				</Button>
			</div>
		</div>
	);
}

export interface PlatformDownloadCardProps {
	platform: "windows" | "linux-amd64" | "linux-arm64";
	title: string;
	subtitle: string;
	archLabel: string;
	loading?: boolean;
	onDownload: () => void | Promise<void>;
}

export function PlatformDownloadCard(props: PlatformDownloadCardProps) {
	const icon =
		props.platform === "windows" ? (
			<WindowsOutlined />
		) : props.platform === "linux-arm64" ? (
			<DesktopOutlined />
		) : (
			<LinuxOutlined />
		);
	return (
		<div className={`platform-dl-card platform-${props.platform}`}>
			<div className="platform-dl-head">
				<span className="platform-dl-icon" aria-hidden="true">
					{icon}
				</span>
				<div>
					<div className="platform-dl-title">{props.title}</div>
					<div className="platform-dl-sub">{props.subtitle}</div>
				</div>
				<span className="platform-dl-arch">{props.archLabel}</span>
			</div>
			<Button
				block
				type="primary"
				ghost
				icon={<CloudDownloadOutlined />}
				loading={Boolean(props.loading)}
				onClick={() => void props.onDownload()}
			>
				下载安装包 (.zip)
			</Button>
		</div>
	);
}

export function FileDownloadChip({ href, label, title }: { href: string; label: string; title?: string }) {
	return (
		<a className="file-download-chip" href={href} download title={title ?? label}>
			<PaperClipOutlined />
			<span>{label}</span>
			<CloudDownloadOutlined className="file-download-chip-arrow" />
		</a>
	);
}
