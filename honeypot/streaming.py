from __future__ import annotations

import json
import logging
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Callable

logger = logging.getLogger(__name__)


@dataclass
class EventLog:
    max_entries: int = 1000
    _events: list[dict] = field(default_factory=list, repr=False)

    def append(self, event: dict) -> None:
        self._events.append(event)
        if len(self._events) > self.max_entries:
            self._events.pop(0)

    def get_all(self) -> list[dict]:
        return list(self._events)

    def get_by_channel(self, channel: str) -> list[dict]:
        return [e for e in self._events if e.get("channel") == channel]

    def get_by_type(self, event_type: str) -> list[dict]:
        return [e for e in self._events if e.get("type") == event_type]

    def get_recent(self, limit: int = 50) -> list[dict]:
        return list(self._events[-limit:])

    def clear(self) -> None:
        self._events.clear()

    def get_stats(self) -> dict:
        channel_counts: dict[str, int] = defaultdict(int)
        type_counts: dict[str, int] = defaultdict(int)
        for e in self._events:
            channel_counts[e.get("channel", "unknown")] += 1
            type_counts[e.get("type", "unknown")] += 1
        return {
            "total_events": len(self._events),
            "by_channel": dict(channel_counts),
            "by_type": dict(type_counts),
        }


class EventStream:
    DEFAULT_CHANNELS = frozenset({
        "attacks", "logins", "commands", "uploads",
        "downloads", "alerts", "connections", "all",
    })

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscriptions: dict[str, list[Callable[[dict], None]]] = {
            ch: [] for ch in self.DEFAULT_CHANNELS
        }
        self._log = EventLog(max_entries=10000)

    def publish(self, channel: str, event: dict) -> None:
        if not isinstance(event, dict):
            raise TypeError("event must be a dict")
        full_event = {
            "type": event.get("type", "unknown"),
            "data": event.get("data", {}),
            "timestamp": event.get("timestamp", time.time()),
            "source": event.get("source", "unknown"),
            "session_id": event.get("session_id", ""),
            "channel": channel,
        }
        with self._lock:
            self._log.append(full_event)
            callbacks = list(self._subscriptions.get(channel, []))
            all_callbacks = list(self._subscriptions.get("all", []))
        for cb in callbacks + all_callbacks:
            try:
                cb(full_event)
            except Exception:
                logger.exception(f"Callback error on channel {channel}")

    def subscribe(self, channel: str, callback: Callable[[dict], None]) -> None:
        with self._lock:
            if channel not in self._subscriptions:
                self._subscriptions[channel] = []
            self._subscriptions[channel].append(callback)

    def unsubscribe(self, channel: str, callback: Callable[[dict], None]) -> None:
        with self._lock:
            callbacks = self._subscriptions.get(channel, [])
            if callback in callbacks:
                callbacks.remove(callback)

    def get_recent(self, channel: str, limit: int = 50) -> list[dict]:
        with self._lock:
            if channel == "all":
                return self._log.get_recent(limit)
            return self._log.get_by_channel(channel)[-limit:]

    def get_all_channels(self) -> list[str]:
        with self._lock:
            return list(self._subscriptions.keys())

    def clear_channel(self, channel: str) -> None:
        with self._lock:
            if channel == "all":
                self._log.clear()
            else:
                self._log._events = [
                    e for e in self._log._events
                    if e.get("channel") != channel
                ]

    @property
    def stats(self) -> dict:
        with self._lock:
            return self._log.get_stats()


class SSEHandler(BaseHTTPRequestHandler):
    stream: EventStream = EventStream()

    def log_message(self, fmt: str, *args: object) -> None:
        logger.debug(fmt, *args)

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "86400")

    def _send_json(self, status: int, data: dict) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self._send_cors_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = self.path.split("?", 1)
        path = parsed[0]
        params: dict[str, str] = {}
        if len(parsed) > 1 and parsed[1]:
            for pair in parsed[1].split("&"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    params[k] = v

        if path == "/health":
            self._send_json(200, {"status": "ok", "service": "honeypot-streaming"})
        elif path == "/stats":
            self._send_json(200, self.stream.stats)
        elif path == "/stream":
            channel = params.get("channel", "all")
            self._handle_sse(channel)
        else:
            self._send_json(404, {"error": "not_found"})

    def _handle_sse(self, channel: str) -> None:
        queue: list[dict] = []
        lock = threading.Lock()
        cond = threading.Condition(lock)

        def callback(event: dict) -> None:
            with lock:
                queue.append(event)
                cond.notify_all()

        self.stream.subscribe(channel, callback)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self._send_cors_headers()
            self.end_headers()

            recent = self.stream.get_recent(channel, limit=10)
            for ev in recent:
                line = f"data: {json.dumps(ev)}\n\n"
                self.wfile.write(line.encode("utf-8"))
                self.wfile.flush()

            while not self.server._stop_event.is_set():
                with lock:
                    if not queue:
                        cond.wait(timeout=5)
                    if not queue:
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
                        continue
                    events = list(queue)
                    queue.clear()
                for ev in events:
                    line = f"data: {json.dumps(ev)}\n\n"
                    try:
                        self.wfile.write(line.encode("utf-8"))
                        self.wfile.flush()
                    except BrokenPipeError:
                        return
        finally:
            self.stream.unsubscribe(channel, callback)


class StreamingServer:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        event_stream: EventStream | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self._stream = event_stream or EventStream()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

        class _Handler(SSEHandler):
            stream = self._stream

        self._handler_class = _Handler
        self._server: HTTPServer | None = None

    def start(self) -> None:
        if self._server is not None:
            raise RuntimeError("Server already started")
        self._stop_event.clear()
        self._server = HTTPServer((self.host, self.port), self._handler_class)
        self._server._stop_event = self._stop_event
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="streaming-server",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Streaming server started on %s", self.get_url()
        )

    def stop(self) -> None:
        self._stop_event.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=5)
            self._thread = None
        logger.info("Streaming server stopped")

    def get_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def is_running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def broadcast(self, channel: str, event: dict) -> None:
        self._stream.publish(channel, event)

    @property
    def stream(self) -> EventStream:
        return self._stream


def run_streaming_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    event_stream: EventStream | None = None,
) -> StreamingServer:
    server = StreamingServer(host=host, port=port, event_stream=event_stream)
    server.start()
    return server


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    srv = run_streaming_server()
    print(f"Streaming server running at {srv.get_url()}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.stop()
