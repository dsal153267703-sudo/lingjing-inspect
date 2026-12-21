/** Authenticated same-origin console WS; endpoint WSS uses a separate bearer path. */
export interface ConsoleEvent {
	t: string;
	event?: { id?: string; eventType?: string; hostname?: string; severity?: string; detailJson?: string };
}

export function connectConsoleSocket(onEvent: (event: ConsoleEvent) => void): () => void {
	const scheme = window.location.protocol === "https:" ? "wss:" : "ws:";
	let socket: WebSocket | null = null;
	let retry: ReturnType<typeof setTimeout> | null = null;
	let stopped = false;
	let delay = 1000;
	const connect = (): void => {
		if (stopped) return;
		socket = new WebSocket(`${scheme}//${window.location.host}/ws/console`);
		socket.addEventListener("open", () => {
			delay = 1000;
		});
		socket.addEventListener("message", (message) => {
			try {
				const value: unknown = JSON.parse(String(message.data));
				if (value && typeof value === "object" && "t" in value && typeof value.t === "string")
					onEvent(value as ConsoleEvent);
			} catch {
				/* Ignore malformed broadcast frames. */
			}
		});
		socket.addEventListener("close", () => {
			if (stopped) return;
			retry = setTimeout(connect, delay);
			delay = Math.min(delay * 2, 10000);
		});
	};
	connect();
	return () => {
		stopped = true;
		if (retry) clearTimeout(retry);
		socket?.close();
	};
}
