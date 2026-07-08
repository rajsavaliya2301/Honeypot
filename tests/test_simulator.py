"""Tests for the Attack Simulator module."""

from __future__ import annotations

from honeypot.attack_simulator import AttackSimulator


class TestAttackSimulator:
    def setup_method(self) -> None:
        self.simulator = AttackSimulator(delay=0.1)

    def test_initial_results(self) -> None:
        assert self.simulator.results["ssh_attempts"] == 0
        assert self.simulator.results["http_attempts"] == 0

    def test_ssh_login_to_nonexistent_host(self) -> None:
        """Should gracefully fail when connecting to a closed port."""
        results = self.simulator.simulate_ssh_attacks(
            host="127.0.0.1",
            port=1,  # Port 1 is typically closed
            users=["test"],
            passwords=["test"],
            count=1,
        )
        assert len(results) == 1
        assert results[0]["success"] is False
        assert results[0]["service"] == "SSH"

    def test_ssh_attempts_tracked(self) -> None:
        self.simulator.simulate_ssh_attacks(
            host="127.0.0.1", port=1,
            users=["a"], passwords=["b"],
            count=3,
        )
        assert self.simulator.results["ssh_attempts"] == 3

    def test_http_login_to_nonexistent_server(self) -> None:
        """Should gracefully fail when connecting to a closed port."""
        results = self.simulator.simulate_http_attacks(
            url="http://127.0.0.1:1/login",
            users=["admin"],
            passwords=["admin"],
            count=1,
        )
        assert len(results) == 1
        assert results[0]["service"] == "HTTP"

    def test_http_attempts_tracked(self) -> None:
        self.simulator.simulate_http_attacks(
            url="http://127.0.0.1:1/login",
            users=["a"], passwords=["b"],
            count=3,
        )
        assert self.simulator.results["http_attempts"] == 3

    def test_run_demo_summary(self) -> None:
        summary = self.simulator.run_demo(ssh_count=2, http_count=2)
        assert summary["ssh_attempts"] == 2
        assert summary["http_attempts"] == 2
        assert summary["total"] == 4

    def test_results_property(self) -> None:
        assert isinstance(self.simulator.results, dict)
        assert "ssh_attempts" in self.simulator.results
        assert "http_attempts" in self.simulator.results
