"""Tests for the Honeypot streaming module."""

from __future__ import annotations

import json
import time
from typing import Any, List

import pytest

from honeypot.streaming import EventLog, EventStream, StreamingServer


class TestEventLog:
    def setup_method(self) -> None:
        self.log = EventLog(max_entries=5)

    def test_append_and_get_all(self) -> None:
        self.log.append({"type": "test", "data": {"key": "val"}})
        all_events = self.log.get_all()
        assert len(all_events) == 1
        assert all_events[0]["type"] == "test"

    def test_max_entries(self) -> None:
        for i in range(10):
            self.log.append({"type": "t", "data": {"i": i}})
        assert len(self.log.get_all()) == 5
        assert self.log.get_all()[0]["data"]["i"] == 5

    def test_get_by_channel(self) -> None:
        self.log.append({"channel": "attacks", "type": "a"})
        self.log.append({"channel": "logins", "type": "b"})
        self.log.append({"channel": "attacks", "type": "c"})
        assert len(self.log.get_by_channel("attacks")) == 2
        assert len(self.log.get_by_channel("logins")) == 1
        assert len(self.log.get_by_channel("nonexistent")) == 0

    def test_get_by_type(self) -> None:
        self.log.append({"type": "login", "channel": "a"})
        self.log.append({"type": "command", "channel": "b"})
        self.log.append({"type": "login", "channel": "c"})
        assert len(self.log.get_by_type("login")) == 2
        assert len(self.log.get_by_type("command")) == 1

    def test_get_recent(self) -> None:
        for i in range(10):
            self.log.append({"type": "t", "data": {"i": i}})
        recent = self.log.get_recent(3)
        assert len(recent) == 3
        assert recent[0]["data"]["i"] == 7
        assert recent[-1]["data"]["i"] == 9

    def test_get_recent_more_than_available(self) -> None:
        self.log.append({"type": "a"})
        self.log.append({"type": "b"})
        assert len(self.log.get_recent(10)) == 2

    def test_clear(self) -> None:
        self.log.append({"type": "a"})
        self.log.clear()
        assert self.log.get_all() == []

    def test_get_stats_empty(self) -> None:
        stats = self.log.get_stats()
        assert stats["total_events"] == 0
        assert stats["by_channel"] == {}
        assert stats["by_type"] == {}

    def test_get_stats(self) -> None:
        self.log.append({"channel": "attacks", "type": "login"})
        self.log.append({"channel": "attacks", "type": "command"})
        self.log.append({"channel": "logins", "type": "login"})
        stats = self.log.get_stats()
        assert stats["total_events"] == 3
        assert stats["by_channel"]["attacks"] == 2
        assert stats["by_channel"]["logins"] == 1
        assert stats["by_type"]["login"] == 2
        assert stats["by_type"]["command"] == 1


class TestEventStream:
    def setup_method(self) -> None:
        self.stream = EventStream()

    def test_publish_and_subscribe(self) -> None:
        received: List[dict] = []

        def cb(event: dict) -> None:
            received.append(event)

        self.stream.subscribe("attacks", cb)
        self.stream.publish("attacks", {"type": "login", "data": {"user": "root"}})
        assert len(received) == 1
        assert received[0]["type"] == "login"
        assert received[0]["channel"] == "attacks"

    def test_publish_non_dict_raises(self) -> None:
        with pytest.raises(TypeError):
            self.stream.publish("attacks", "not_a_dict")  # type: ignore[arg-type]

    def test_publish_to_all_channel(self) -> None:
        received: List[dict] = []

        def cb(event: dict) -> None:
            received.append(event)

        self.stream.subscribe("all", cb)
        self.stream.publish("attacks", {"type": "test"})
        self.stream.publish("logins", {"type": "test2"})
        assert len(received) == 2

    def test_unsubscribe(self) -> None:
        received: List[dict] = []

        def cb(event: dict) -> None:
            received.append(event)

        self.stream.subscribe("attacks", cb)
        self.stream.unsubscribe("attacks", cb)
        self.stream.publish("attacks", {"type": "test"})
        assert len(received) == 0

    def test_unsubscribe_not_subscribed(self) -> None:
        self.stream.unsubscribe("nonexistent", lambda e: None)  # no error

    def test_get_recent(self) -> None:
        self.stream.publish("attacks", {"type": "a"})
        self.stream.publish("attacks", {"type": "b"})
        recent = self.stream.get_recent("attacks")
        assert len(recent) == 2
        assert recent[0]["type"] == "a"

    def test_get_recent_all(self) -> None:
        self.stream.publish("attacks", {"type": "a"})
        self.stream.publish("logins", {"type": "b"})
        recent = self.stream.get_recent("all")
        assert len(recent) == 2

    def test_get_recent_limit(self) -> None:
        for i in range(20):
            self.stream.publish("attacks", {"type": "t", "data": {"i": i}})
        recent = self.stream.get_recent("attacks", limit=5)
        assert len(recent) == 5

    def test_publish_enriches_event(self) -> None:
        self.stream.publish("attacks", {"type": "login", "data": {"user": "root"}, "source": "ssh"})
        recent = self.stream.get_recent("attacks")
        evt = recent[0]
        assert evt["channel"] == "attacks"
        assert evt["source"] == "ssh"
        assert "timestamp" in evt

    def test_get_all_channels(self) -> None:
        channels = self.stream.get_all_channels()
        assert "attacks" in channels
        assert "all" in channels
        assert len(channels) >= 8

    def test_clear_channel(self) -> None:
        self.stream.publish("attacks", {"type": "a"})
        self.stream.publish("logins", {"type": "b"})
        self.stream.clear_channel("attacks")
        assert len(self.stream.get_recent("attacks")) == 0
        assert len(self.stream.get_recent("logins")) == 1

    def test_clear_all(self) -> None:
        self.stream.publish("attacks", {"type": "a"})
        self.stream.publish("logins", {"type": "b"})
        self.stream.clear_channel("all")
        assert len(self.stream.get_recent("all")) == 0

    def test_subscribe_new_channel(self) -> None:
        received: List[dict] = []

        def cb(event: dict) -> None:
            received.append(event)

        self.stream.subscribe("custom", cb)
        self.stream.publish("custom", {"type": "test"})
        assert len(received) == 1

    def test_stats_property(self) -> None:
        self.stream.publish("attacks", {"type": "login"})
        stats = self.stream.stats
        assert stats["total_events"] == 1

    def test_callback_error_does_not_crash(self) -> None:
        def bad_cb(event: dict) -> None:
            raise RuntimeError("callback error")

        self.stream.subscribe("attacks", bad_cb)
        self.stream.publish("attacks", {"type": "test"})  # no crash


class TestStreamingServer:
    def test_start_stop(self) -> None:
        server = StreamingServer(host="127.0.0.1", port=18999)
        server.start()
        assert server.is_running()
        assert server.get_url() == "http://127.0.0.1:18999"
        server.stop()
        assert not server.is_running()

    def test_double_start_raises(self) -> None:
        server = StreamingServer(host="127.0.0.1", port=18998)
        server.start()
        try:
            with pytest.raises(RuntimeError):
                server.start()
        finally:
            server.stop()

    def test_broadcast(self) -> None:
        received: List[dict] = []

        def cb(event: dict) -> None:
            received.append(event)

        server = StreamingServer(host="127.0.0.1", port=18997)
        server.stream.subscribe("attacks", cb)
        server.start()
        try:
            server.broadcast("attacks", {"type": "test"})
            assert len(received) == 1
        finally:
            server.stop()

    def test_stream_property(self) -> None:
        server = StreamingServer(host="127.0.0.1", port=18996)
        assert server.stream is not None
        server.stop()

    def test_custom_event_stream(self) -> None:
        stream = EventStream()
        server = StreamingServer(host="127.0.0.1", port=18995, event_stream=stream)
        server.start()
        try:
            assert server.stream is stream
        finally:
            server.stop()

    def test_stop_not_started(self) -> None:
        server = StreamingServer(host="127.0.0.1", port=18994)
        server.stop()  # no error
