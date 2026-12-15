import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from eaglelink import (
    ConfigurationError,
    bridge,
    build_agent_config,
    build_parser,
    normalize_agent_config,
    normalize_relay_config,
    recv_line,
    send_line,
    validate_agent_id,
)


class ProtocolTests(unittest.TestCase):
    def test_line_round_trip(self):
        left, right = socket.socketpair()
        try:
            sender = threading.Thread(target=send_line, args=(left, "PING"))
            sender.start()
            self.assertEqual(recv_line(right), "PING")
            sender.join()
        finally:
            left.close()
            right.close()

    def test_multiple_lines(self):
        left, right = socket.socketpair()
        try:
            left.sendall(b"ONE\nTWO\n")
            self.assertEqual(recv_line(right), "ONE")
            self.assertEqual(recv_line(right), "TWO")
        finally:
            left.close()
            right.close()

    def test_rejects_newline_in_outgoing_message(self):
        left, right = socket.socketpair()
        try:
            with self.assertRaises(ValueError):
                send_line(left, "OPEN 1\nDATA 2")
        finally:
            left.close()
            right.close()

    def test_rejects_non_ascii_outgoing_message(self):
        left, right = socket.socketpair()
        try:
            with self.assertRaises(ValueError):
                send_line(left, "PING ☃")
        finally:
            left.close()
            right.close()

    def test_rejects_non_ascii_incoming_message(self):
        left, right = socket.socketpair()
        try:
            left.sendall(b"\xff\n")
            with self.assertRaises(ValueError):
                recv_line(right)
        finally:
            left.close()
            right.close()

    def test_rejects_overlong_line(self):
        left, right = socket.socketpair()
        try:
            left.sendall(b"A" * 8)
            with self.assertRaises(ValueError):
                recv_line(right, limit=8)
        finally:
            left.close()
            right.close()

    def test_eof_is_reported(self):
        left, right = socket.socketpair()
        left.close()
        try:
            with self.assertRaises(ConnectionError):
                recv_line(right)
        finally:
            right.close()


class ConfigurationTests(unittest.TestCase):
    def relay_config(self):
        return {
            "cert": "relay-cert.pem",
            "key": "relay-key.pem",
            "agents": {
                "minecraft": {"token": "m" * 40, "public_port": 25565},
                "web": {"token": "w" * 40, "public_port": 8080},
            },
        }

    def test_relay_supports_multiple_agents(self):
        config = normalize_relay_config(self.relay_config())
        self.assertEqual(set(config["agents"]), {"minecraft", "web"})
        self.assertEqual(config["agents"]["minecraft"]["public_port"], 25565)

    def test_relay_rejects_duplicate_ports(self):
        config = self.relay_config()
        config["agents"]["web"]["public_port"] = 25565
        with self.assertRaises(ConfigurationError):
            normalize_relay_config(config)

    def test_relay_rejects_port_collision_with_control(self):
        config = self.relay_config()
        config["agents"]["web"]["public_port"] = 7443
        with self.assertRaises(ConfigurationError):
            normalize_relay_config(config)

    def test_relay_rejects_unknown_keys(self):
        config = self.relay_config()
        config["debug_mode"] = True
        with self.assertRaises(ConfigurationError):
            normalize_relay_config(config)

    def test_relay_rejects_invalid_limits(self):
        config = self.relay_config()
        config["max_streams_per_agent"] = 0
        with self.assertRaises(ConfigurationError):
            normalize_relay_config(config)

    def test_legacy_single_agent_relay_config(self):
        config = normalize_relay_config({
            "cert": "relay-cert.pem",
            "key": "relay-key.pem",
            "public_port": 25565,
            "token": "t" * 40,
        })
        self.assertIn("default", config["agents"])

    def test_agent_config_uses_system_trust_roots_when_ca_is_omitted(self):
        config = normalize_agent_config({
            "server": "relay.example.com",
            "target_port": 25565,
            "token": "t" * 40,
        })
        self.assertIsNone(config["ca"])
        self.assertFalse(config["insecure"])

    def test_agent_config_accepts_verified_tls(self):
        config = normalize_agent_config({
            "server": "relay.example.com",
            "target_port": 25565,
            "token": "t" * 40,
            "ca": "relay-cert.pem",
            "agent_id": "minecraft",
        })
        self.assertEqual(config["agent_id"], "minecraft")
        self.assertFalse(config["insecure"])

    def test_agent_config_allows_explicit_insecure_without_ca(self):
        config = normalize_agent_config({
            "server": "relay.example.com",
            "target_port": 25565,
            "token": "t" * 40,
            "insecure": True,
        })
        self.assertIsNone(config["ca"])
        self.assertTrue(config["insecure"])

    def test_json_agent_settings_are_not_overridden_by_cli_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "agent.json"
            path.write_text(json.dumps({
                "server": "relay.example.com",
                "control_port": 18443,
                "data_port": 18444,
                "target_host": "127.0.0.2",
                "target_port": 25565,
                "token": "t" * 40,
                "ca": "relay-cert.pem",
            }), encoding="utf-8")
            args = build_parser().parse_args(["agent", "--config", str(path)])
            config = build_agent_config(args)
        self.assertEqual(config["control_port"], 18443)
        self.assertEqual(config["data_port"], 18444)
        self.assertEqual(config["target_host"], "127.0.0.2")

    def test_agent_config_rejects_same_control_and_data_port(self):
        with self.assertRaises(ConfigurationError):
            normalize_agent_config({
                "server": "relay.example.com",
                "control_port": 7443,
                "data_port": 7443,
                "target_port": 25565,
                "token": "t" * 40,
                "ca": "relay-cert.pem",
            })

    def test_agent_config_rejects_zero_stream_limit(self):
        with self.assertRaises(ConfigurationError):
            normalize_agent_config({
                "server": "relay.example.com",
                "target_port": 25565,
                "token": "t" * 40,
                "ca": "relay-cert.pem",
                "max_streams": 0,
            })

    def test_agent_ids_are_constrained(self):
        self.assertEqual(validate_agent_id("minecraft-1"), "minecraft-1")
        with self.assertRaises(ConfigurationError):
            validate_agent_id("../other-agent")


class BridgeTests(unittest.TestCase):
    def test_bridge_copies_data_both_directions(self):
        left, peer_left = socket.socketpair()
        right, peer_right = socket.socketpair()
        worker = threading.Thread(target=bridge, args=(left, right))
        worker.start()
        try:
            peer_left.sendall(b"from-left")
            self.assertEqual(peer_right.recv(64), b"from-left")
            peer_right.sendall(b"from-right")
            self.assertEqual(peer_left.recv(64), b"from-right")
            peer_left.shutdown(socket.SHUT_WR)
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
        finally:
            for sock in (left, peer_left, right, peer_right):
                try:
                    sock.close()
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
