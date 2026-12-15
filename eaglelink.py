#!/usr/bin/env python3
"""EagleLink 0.2: multi-agent TLS TCP reverse tunnelling."""
from __future__ import annotations

import argparse
import json
import logging
import random
import re
import secrets
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

VERSION = "0.2.0"
LOG = logging.getLogger("eaglelink")
MAX_LINE = 512
BUFFER_SIZE = 64 * 1024
AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
STREAM_ID_RE = re.compile(r"^[0-9]{1,20}$")


class ConfigurationError(ValueError):
    """Raised when a configuration file or command line is invalid."""


def recv_line(sock: socket.socket, limit: int = MAX_LINE) -> str:
    """Read one bounded ASCII protocol line without buffering past its newline."""
    if limit < 1:
        raise ValueError("line limit must be positive")
    data = bytearray()
    while len(data) < limit:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("peer closed while reading protocol line")
        if chunk == b"\n":
            try:
                return data.decode("ascii", errors="strict").rstrip("\r")
            except UnicodeDecodeError as exc:
                raise ValueError("protocol lines must be ASCII") from exc
        data.extend(chunk)
    raise ValueError("protocol line too long")


def send_line(sock: socket.socket, line: str) -> None:
    """Send one ASCII protocol line."""
    if "\n" in line or "\r" in line:
        raise ValueError("protocol lines cannot contain newlines")
    try:
        payload = (line + "\n").encode("ascii", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("protocol lines must be ASCII") from exc
    if len(payload) > MAX_LINE:
        raise ValueError("protocol line too long")
    sock.sendall(payload)


def close_quietly(sock: Optional[socket.socket]) -> None:
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


def tcp_connect(host: str, port: int, timeout: float = 10.0) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(None)
    return sock


def bridge(left: socket.socket, right: socket.socket, idle_timeout: float = 0.0) -> None:
    """Copy data in both directions; close both sockets when either direction ends."""
    stopped = threading.Event()
    if idle_timeout > 0:
        left.settimeout(idle_timeout)
        right.settimeout(idle_timeout)

    def pump(source: socket.socket, destination: socket.socket) -> None:
        try:
            while not stopped.is_set():
                block = source.recv(BUFFER_SIZE)
                if not block:
                    break
                destination.sendall(block)
        except (OSError, ssl.SSLError):
            pass
        finally:
            stopped.set()
            close_quietly(left)
            close_quietly(right)

    forward = threading.Thread(target=pump, args=(left, right), daemon=True)
    reverse = threading.Thread(target=pump, args=(right, left), daemon=True)
    forward.start()
    reverse.start()
    forward.join()
    reverse.join()


def validate_port(value: Any, label: str) -> int:
    if isinstance(value, bool):
        raise ConfigurationError(label + " must be an integer port")
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(label + " must be an integer port") from exc
    if not 1 <= port <= 65535:
        raise ConfigurationError(label + " must be between 1 and 65535")
    return port


def validate_agent_id(agent_id: Any) -> str:
    if not isinstance(agent_id, str) or not AGENT_ID_RE.fullmatch(agent_id):
        raise ConfigurationError(
            "agent_id must be 1-64 characters: letters, digits, underscore, dot, or hyphen"
        )
    return agent_id


def validate_token(token: Any, label: str = "token") -> str:
    if not isinstance(token, str) or not token or any(ch.isspace() for ch in token):
        raise ConfigurationError(label + " must be a non-empty string without whitespace")
    try:
        token.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ConfigurationError(label + " must contain ASCII characters only") from exc
    if len(token) > 400:
        raise ConfigurationError(label + " is too long (maximum 400 characters)")
    if len(token) < 32:
        LOG.warning("%s is shorter than 32 characters; use a high-entropy token", label)
    return token


def load_json_config(path: Optional[str]) -> dict[str, Any]:
    if not path:
        return {}
    config_path = Path(path).expanduser()
    try:
        with config_path.open("r", encoding="utf-8") as file:
            value = json.load(file)
    except OSError as exc:
        raise ConfigurationError("cannot read config file " + str(config_path) + ": " + str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise ConfigurationError(
            "invalid JSON in " + str(config_path) + " at line " + str(exc.lineno) + ": " + exc.msg
        ) from exc
    if not isinstance(value, dict):
        raise ConfigurationError("the top level of the config file must be a JSON object")
    return value


def _apply_cli(config: dict[str, Any], args: argparse.Namespace, names: tuple[str, ...]) -> dict[str, Any]:
    merged = dict(config)
    for name in names:
        value = getattr(args, name, None)
        if value is not None:
            merged[name] = value
    return merged


def normalize_relay_config(config: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "bind", "control_port", "data_port", "cert", "key", "agents",
        "public_port", "agent_id", "token", "max_pending", "max_streams_per_agent",
        "pending_timeout", "connect_timeout", "idle_timeout", "worker_limit",
        "heartbeat_interval", "heartbeat_timeout",
    }
    unknown = sorted(set(config) - allowed)
    if unknown:
        raise ConfigurationError("unknown relay config key(s): " + ", ".join(unknown))

    cfg = dict(config)
    cfg.setdefault("bind", "0.0.0.0")
    cfg.setdefault("control_port", 7443)
    cfg.setdefault("data_port", 7444)
    cfg.setdefault("max_pending", 256)
    cfg.setdefault("max_streams_per_agent", 128)
    cfg.setdefault("pending_timeout", 20)
    cfg.setdefault("connect_timeout", 10)
    cfg.setdefault("idle_timeout", 0)
    cfg.setdefault("worker_limit", 512)
    cfg.setdefault("heartbeat_interval", 15)
    cfg.setdefault("heartbeat_timeout", 45)

    cfg["control_port"] = validate_port(cfg["control_port"], "control_port")
    cfg["data_port"] = validate_port(cfg["data_port"], "data_port")
    if cfg["control_port"] == cfg["data_port"]:
        raise ConfigurationError("control_port and data_port must be different")
    if not isinstance(cfg["bind"], str) or not cfg["bind"]:
        raise ConfigurationError("bind must be a non-empty IP address")
    if not isinstance(cfg.get("cert"), str) or not cfg["cert"]:
        raise ConfigurationError("cert is required")
    if not isinstance(cfg.get("key"), str) or not cfg["key"]:
        raise ConfigurationError("key is required")

    if "agents" not in cfg:
        if "public_port" not in cfg or "token" not in cfg:
            raise ConfigurationError("provide an agents object in config, or --public-port and --token")
        legacy_id = validate_agent_id(cfg.get("agent_id", "default"))
        cfg["agents"] = {
            legacy_id: {"token": cfg["token"], "public_port": cfg["public_port"]}
        }
    if not isinstance(cfg["agents"], dict) or not cfg["agents"]:
        raise ConfigurationError("agents must be a non-empty JSON object")
    if len(cfg["agents"]) > 128:
        raise ConfigurationError("a relay may configure at most 128 agents")

    agents: dict[str, dict[str, Any]] = {}
    used_ports = {cfg["control_port"], cfg["data_port"]}
    for raw_id, raw_settings in cfg["agents"].items():
        agent_id = validate_agent_id(raw_id)
        if not isinstance(raw_settings, dict):
            raise ConfigurationError("agents." + agent_id + " must be an object")
        token = validate_token(raw_settings.get("token"), "agents." + agent_id + ".token")
        public_port = validate_port(raw_settings.get("public_port"), "agents." + agent_id + ".public_port")
        if public_port in used_ports:
            raise ConfigurationError("all control, data, and public ports must be different")
        used_ports.add(public_port)
        agents[agent_id] = {"token": token, "public_port": public_port}
    cfg["agents"] = agents

    for name, minimum in (
        ("max_pending", 1), ("max_streams_per_agent", 1), ("worker_limit", 4),
    ):
        try:
            value = int(cfg[name])
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(name + " must be an integer") from exc
        if value < minimum:
            raise ConfigurationError(name + " must be at least " + str(minimum))
        cfg[name] = value

    for name in ("pending_timeout", "connect_timeout", "heartbeat_interval", "heartbeat_timeout"):
        try:
            value = float(cfg[name])
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(name + " must be a number") from exc
        if value <= 0:
            raise ConfigurationError(name + " must be greater than zero")
        cfg[name] = value
    try:
        cfg["idle_timeout"] = float(cfg["idle_timeout"])
    except (TypeError, ValueError) as exc:
        raise ConfigurationError("idle_timeout must be a number") from exc
    if cfg["idle_timeout"] < 0:
        raise ConfigurationError("idle_timeout cannot be negative")
    if cfg["heartbeat_timeout"] <= cfg["heartbeat_interval"]:
        raise ConfigurationError("heartbeat_timeout must be greater than heartbeat_interval")
    return cfg


def normalize_agent_config(config: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "server", "control_port", "data_port", "agent_id", "token", "ca", "insecure",
        "target_host", "target_port", "max_streams", "connect_timeout", "idle_timeout",
        "reconnect_max_delay",
    }
    unknown = sorted(set(config) - allowed)
    if unknown:
        raise ConfigurationError("unknown agent config key(s): " + ", ".join(unknown))
    cfg = dict(config)
    cfg.setdefault("control_port", 7443)
    cfg.setdefault("data_port", 7444)
    cfg.setdefault("agent_id", "default")
    cfg.setdefault("target_host", "127.0.0.1")
    cfg.setdefault("insecure", False)
    cfg.setdefault("ca", None)
    cfg.setdefault("max_streams", 64)
    cfg.setdefault("connect_timeout", 10)
    cfg.setdefault("idle_timeout", 0)
    cfg.setdefault("reconnect_max_delay", 30)

    if not isinstance(cfg.get("server"), str) or not cfg["server"]:
        raise ConfigurationError("server is required")
    if not isinstance(cfg["target_host"], str) or not cfg["target_host"]:
        raise ConfigurationError("target_host must be a non-empty hostname or IP address")
    cfg["agent_id"] = validate_agent_id(cfg["agent_id"])
    cfg["token"] = validate_token(cfg.get("token"))
    cfg["control_port"] = validate_port(cfg["control_port"], "control_port")
    cfg["data_port"] = validate_port(cfg["data_port"], "data_port")
    cfg["target_port"] = validate_port(cfg.get("target_port"), "target_port")
    if cfg["control_port"] == cfg["data_port"]:
        raise ConfigurationError("control_port and data_port must be different")
    if cfg["ca"] is not None and not isinstance(cfg["ca"], str):
        raise ConfigurationError("ca must be a certificate file path or null")
    if not isinstance(cfg["insecure"], bool):
        raise ConfigurationError("insecure must be true or false")
    if not cfg["ca"] and not cfg["insecure"]:
        raise ConfigurationError("provide ca to verify TLS, or set insecure=true for isolated testing only")
    try:
        cfg["max_streams"] = int(cfg["max_streams"])
    except (TypeError, ValueError) as exc:
        raise ConfigurationError("max_streams must be an integer") from exc
    if cfg["max_streams"] < 1:
        raise ConfigurationError("max_streams must be at least 1")
    for name in ("connect_timeout", "reconnect_max_delay"):
        try:
            cfg[name] = float(cfg[name])
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(name + " must be a number") from exc
        if cfg[name] <= 0:
            raise ConfigurationError(name + " must be greater than zero")
    try:
        cfg["idle_timeout"] = float(cfg["idle_timeout"])
    except (TypeError, ValueError) as exc:
        raise ConfigurationError("idle_timeout must be a number") from exc
    if cfg["idle_timeout"] < 0:
        raise ConfigurationError("idle_timeout cannot be negative")
    return cfg


def build_relay_config(args: argparse.Namespace) -> dict[str, Any]:
    config = load_json_config(args.config)
    config = _apply_cli(config, args, (
        "bind", "control_port", "data_port", "public_port", "agent_id", "token",
        "cert", "key", "max_pending", "max_streams_per_agent", "pending_timeout",
        "connect_timeout", "idle_timeout", "worker_limit", "heartbeat_interval",
        "heartbeat_timeout",
    ))
    return normalize_relay_config(config)


def build_agent_config(args: argparse.Namespace) -> dict[str, Any]:
    config = load_json_config(args.config)
    config = _apply_cli(config, args, (
        "server", "control_port", "data_port", "agent_id", "token", "ca",
        "target_host", "target_port", "max_streams", "connect_timeout",
        "idle_timeout", "reconnect_max_delay",
    ))
    if getattr(args, "insecure", None) is not None:
        config["insecure"] = args.insecure
    return normalize_agent_config(config)


@dataclass
class AgentSession:
    agent_id: str
    connection: ssl.SSLSocket
    send_lock: threading.Lock = field(default_factory=threading.Lock)
    last_pong: float = field(default_factory=time.monotonic)


@dataclass
class PendingConnection:
    connection: socket.socket
    created_at: float = field(default_factory=time.monotonic)


class Relay:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.agents_config: dict[str, dict[str, Any]] = args.agents
        self.agent_lock = threading.Lock()
        self.sessions: dict[str, AgentSession] = {}
        self.pending_lock = threading.Lock()
        self.pending: dict[tuple[str, str], PendingConnection] = {}
        self.active_by_agent = {agent_id: 0 for agent_id in self.agents_config}
        self.counter_lock = threading.Lock()
        self.counter = 0
        self.stop = threading.Event()
        self.workers = threading.BoundedSemaphore(args.worker_limit)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(args.cert, args.key)
        self.listeners: list[socket.socket] = []

    def next_id(self) -> str:
        with self.counter_lock:
            self.counter += 1
            return str(self.counter)

    def spawn(self, handler: Callable[[socket.socket], None], connection: socket.socket) -> None:
        if not self.workers.acquire(blocking=False):
            LOG.warning("Worker limit reached; rejecting connection")
            close_quietly(connection)
            return

        def run_worker() -> None:
            try:
                handler(connection)
            finally:
                self.workers.release()

        threading.Thread(target=run_worker, daemon=True).start()

    def bind_listener(self, port: int) -> socket.socket:
        family = socket.AF_INET6 if ":" in self.args.bind else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.args.bind, port))
            listener.listen(128)
            listener.settimeout(1.0)
        except Exception:
            close_quietly(listener)
            raise
        self.listeners.append(listener)
        LOG.info("Listening on %s:%d", self.args.bind, port)
        return listener

    def accept_loop(
        self, listener: socket.socket, handler: Callable[[socket.socket], None]
    ) -> None:
        while not self.stop.is_set():
            try:
                connection, address = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            LOG.debug("Accepted connection from %s", address)
            self.spawn(handler, connection)

    def release_stream_slot(self, agent_id: str) -> None:
        with self.pending_lock:
            self.active_by_agent[agent_id] = max(0, self.active_by_agent[agent_id] - 1)

    def send_open(self, agent_id: str, connection: socket.socket) -> None:
        with self.agent_lock:
            session = self.sessions.get(agent_id)
        if session is None:
            LOG.warning("No agent named %s is connected; rejecting public connection", agent_id)
            close_quietly(connection)
            return

        request_id = self.next_id()
        key = (agent_id, request_id)
        with self.pending_lock:
            if len(self.pending) >= self.args.max_pending:
                LOG.warning("Pending connection limit reached; rejecting stream for %s", agent_id)
                close_quietly(connection)
                return
            if self.active_by_agent[agent_id] >= self.args.max_streams_per_agent:
                LOG.warning("Agent %s reached its active stream limit", agent_id)
                close_quietly(connection)
                return
            self.active_by_agent[agent_id] += 1
            self.pending[key] = PendingConnection(connection)
        try:
            with session.send_lock:
                send_line(session.connection, "OPEN " + request_id)
            LOG.debug("Requested stream %s for agent %s", request_id, agent_id)
        except (OSError, ssl.SSLError, ValueError):
            with self.pending_lock:
                pending = self.pending.pop(key, None)
                if pending is not None:
                    self.active_by_agent[agent_id] = max(0, self.active_by_agent[agent_id] - 1)
            close_quietly(pending.connection if pending else connection)
            close_quietly(session.connection)
            LOG.warning("Could not send stream request to agent %s", agent_id)

    def remove_pending(self, agent_id: str, request_id: str) -> None:
        with self.pending_lock:
            pending = self.pending.pop((agent_id, request_id), None)
            if pending is not None:
                self.active_by_agent[agent_id] = max(0, self.active_by_agent[agent_id] - 1)
        if pending:
            close_quietly(pending.connection)

    def handle_control(self, raw: socket.socket) -> None:
        connection: Optional[ssl.SSLSocket] = None
        session: Optional[AgentSession] = None
        registered = False
        try:
            raw.settimeout(self.args.connect_timeout)
            connection = self.tls.wrap_socket(raw, server_side=True)
            parts = recv_line(connection).split(" ")
            if len(parts) != 3 or parts[0] != "AGENT":
                send_line(connection, "DENIED")
                return
            agent_id = validate_agent_id(parts[1])
            configured = self.agents_config.get(agent_id)
            if configured is None or not secrets.compare_digest(parts[2], configured["token"]):
                send_line(connection, "DENIED")
                return
            session = AgentSession(agent_id, connection)
            with self.agent_lock:
                if agent_id in self.sessions:
                    send_line(connection, "BUSY")
                    return
                self.sessions[agent_id] = session
                registered = True
            connection.settimeout(self.args.heartbeat_interval + self.args.heartbeat_timeout + 5)
            send_line(connection, "OK")
            LOG.info("Agent %s authenticated from %s", agent_id, connection.getpeername())

            while not self.stop.is_set():
                message = recv_line(connection)
                if message == "PONG":
                    session.last_pong = time.monotonic()
                elif message.startswith("REJECT "):
                    request_id = message[7:]
                    if not STREAM_ID_RE.fullmatch(request_id):
                        raise ValueError("invalid REJECT stream id")
                    self.remove_pending(agent_id, request_id)
                    LOG.debug("Agent %s rejected stream %s", agent_id, request_id)
                else:
                    raise ValueError("unexpected control message")
        except (OSError, ssl.SSLError, ValueError, ConnectionError) as exc:
            LOG.info("Agent control connection ended: %s", exc)
        finally:
            if session is not None and registered:
                with self.agent_lock:
                    if self.sessions.get(session.agent_id) is session:
                        self.sessions.pop(session.agent_id, None)
                with self.pending_lock:
                    stale_keys = [key for key in self.pending if key[0] == session.agent_id]
                    stale = [self.pending.pop(key) for key in stale_keys]
                    self.active_by_agent[session.agent_id] = max(
                        0, self.active_by_agent[session.agent_id] - len(stale)
                    )
                for item in stale:
                    close_quietly(item.connection)
                LOG.info("Agent %s disconnected", session.agent_id)
            close_quietly(connection or raw)

    def handle_data(self, raw: socket.socket) -> None:
        connection: Optional[ssl.SSLSocket] = None
        client: Optional[socket.socket] = None
        pending_owned = False
        agent_id: Optional[str] = None
        try:
            raw.settimeout(self.args.connect_timeout)
            connection = self.tls.wrap_socket(raw, server_side=True)
            parts = recv_line(connection).split(" ")
            if (
                len(parts) != 4
                or parts[0] != "DATA"
                or not AGENT_ID_RE.fullmatch(parts[1])
                or not STREAM_ID_RE.fullmatch(parts[3])
            ):
                send_line(connection, "DENIED")
                return
            agent_id, token, request_id = parts[1], parts[2], parts[3]
            configured = self.agents_config.get(agent_id)
            if configured is None or not secrets.compare_digest(token, configured["token"]):
                send_line(connection, "DENIED")
                return
            with self.pending_lock:
                pending = self.pending.pop((agent_id, request_id), None)
            if pending is None:
                send_line(connection, "EXPIRED")
                return
            pending_owned = True
            client = pending.connection
            send_line(connection, "OK")
            connection.settimeout(None)
            LOG.debug("Stream %s for agent %s connected", request_id, agent_id)
            bridge(client, connection, self.args.idle_timeout)
            client = None
            connection = None
        except (OSError, ssl.SSLError, ValueError, ConnectionError) as exc:
            LOG.debug("Data connection rejected or closed: %s", exc)
        finally:
            close_quietly(client)
            close_quietly(connection or raw)
            if pending_owned and agent_id is not None:
                self.release_stream_slot(agent_id)

    def heartbeat_loop(self) -> None:
        while not self.stop.wait(self.args.heartbeat_interval):
            now = time.monotonic()
            with self.agent_lock:
                sessions = list(self.sessions.values())
            for session in sessions:
                if now - session.last_pong > self.args.heartbeat_timeout:
                    LOG.warning("Agent %s missed heartbeat; closing its control connection", session.agent_id)
                    close_quietly(session.connection)
                    continue
                try:
                    with session.send_lock:
                        send_line(session.connection, "PING")
                except (OSError, ssl.SSLError, ValueError):
                    close_quietly(session.connection)

    def cleanup_loop(self) -> None:
        while not self.stop.wait(1.0):
            cutoff = time.monotonic() - self.args.pending_timeout
            with self.pending_lock:
                expired_keys = [
                    key for key, pending in self.pending.items() if pending.created_at < cutoff
                ]
                expired = [self.pending.pop(key) for key in expired_keys]
                for agent_id, _ in expired_keys:
                    self.active_by_agent[agent_id] = max(0, self.active_by_agent[agent_id] - 1)
            for pending in expired:
                LOG.warning("Pending stream expired before its agent opened it")
                close_quietly(pending.connection)

    def run(self) -> None:
        listeners: list[tuple[socket.socket, Callable[[socket.socket], None]]] = []
        try:
            listeners.append((self.bind_listener(self.args.control_port), self.handle_control))
            listeners.append((self.bind_listener(self.args.data_port), self.handle_data))
            for agent_id, settings in self.agents_config.items():
                listeners.append((
                    self.bind_listener(settings["public_port"]),
                    lambda connection, route=agent_id: self.send_open(route, connection),
                ))
            for listener, handler in listeners:
                threading.Thread(
                    target=self.accept_loop, args=(listener, handler), daemon=True
                ).start()
            threading.Thread(target=self.heartbeat_loop, daemon=True).start()
            threading.Thread(target=self.cleanup_loop, daemon=True).start()
            LOG.info("EagleLink relay ready for %d configured agent(s)", len(self.agents_config))
            while not self.stop.wait(1.0):
                pass
        except KeyboardInterrupt:
            LOG.info("Stopping relay")
        finally:
            self.stop.set()
            for listener in self.listeners:
                close_quietly(listener)
            with self.agent_lock:
                sessions = list(self.sessions.values())
                self.sessions.clear()
            for session in sessions:
                close_quietly(session.connection)
            with self.pending_lock:
                pending = list(self.pending.values())
                self.pending.clear()
                self.active_by_agent = {agent_id: 0 for agent_id in self.agents_config}
            for item in pending:
                close_quietly(item.connection)


class Agent:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.stop = threading.Event()
        self.stream_slots = threading.BoundedSemaphore(args.max_streams)

    def tls_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=self.args.ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.args.insecure:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            LOG.warning("TLS certificate verification is DISABLED")
        return context

    def tls_connect(self) -> ssl.SSLSocket:
        raw = tcp_connect(self.args.server, self.args.control_port, self.args.connect_timeout)
        raw.settimeout(self.args.connect_timeout)
        try:
            connection = self.tls_context().wrap_socket(raw, server_hostname=self.args.server)
        except Exception:
            close_quietly(raw)
            raise
        connection.settimeout(None)
        return connection

    def send_control(self, control: ssl.SSLSocket, lock: threading.Lock, message: str) -> None:
        try:
            with lock:
                send_line(control, message)
        except (OSError, ssl.SSLError, ValueError) as exc:
            LOG.debug("Could not send control message %s: %s", message, exc)

    def open_stream(
        self, request_id: str, control: ssl.SSLSocket, control_lock: threading.Lock
    ) -> None:
        data: Optional[ssl.SSLSocket] = None
        local: Optional[socket.socket] = None
        data_accepted = False
        try:
            local = tcp_connect(
                self.args.target_host, self.args.target_port, self.args.connect_timeout
            )
            raw = tcp_connect(self.args.server, self.args.data_port, self.args.connect_timeout)
            raw.settimeout(self.args.connect_timeout)
            try:
                data = self.tls_context().wrap_socket(raw, server_hostname=self.args.server)
            except Exception:
                close_quietly(raw)
                raise
            send_line(
                data,
                "DATA " + self.args.agent_id + " " + self.args.token + " " + request_id,
            )
            response = recv_line(data)
            if response != "OK":
                raise ConnectionError("relay rejected data stream: " + response)
            data_accepted = True
            data.settimeout(None)
            LOG.info(
                "Forwarding stream %s to %s:%d",
                request_id, self.args.target_host, self.args.target_port,
            )
            bridge(data, local, self.args.idle_timeout)
            data = None
            local = None
        except (OSError, ssl.SSLError, ValueError, ConnectionError) as exc:
            LOG.warning("Stream %s failed: %s", request_id, exc)
            if not data_accepted:
                self.send_control(control, control_lock, "REJECT " + request_id)
        finally:
            close_quietly(data)
            close_quietly(local)
            self.stream_slots.release()

    def run_session(self) -> None:
        with self.tls_connect() as control:
            control_lock = threading.Lock()
            send_line(control, "AGENT " + self.args.agent_id + " " + self.args.token)
            response = recv_line(control)
            if response != "OK":
                raise ConnectionError("relay refused agent: " + response)
            LOG.info(
                "Connected as agent %s to %s:%d",
                self.args.agent_id, self.args.server, self.args.control_port,
            )
            while not self.stop.is_set():
                message = recv_line(control)
                if message == "PING":
                    self.send_control(control, control_lock, "PONG")
                elif message.startswith("OPEN "):
                    request_id = message[5:]
                    if not STREAM_ID_RE.fullmatch(request_id):
                        raise ValueError("invalid OPEN stream id")
                    if not self.stream_slots.acquire(blocking=False):
                        self.send_control(control, control_lock, "REJECT " + request_id)
                        LOG.warning("Maximum active streams reached; rejected stream %s", request_id)
                        continue
                    threading.Thread(
                        target=self.open_stream,
                        args=(request_id, control, control_lock),
                        daemon=True,
                    ).start()
                else:
                    raise ValueError("unexpected relay message")

    def run(self) -> None:
        delay = 1.0
        while not self.stop.is_set():
            started = time.monotonic()
            try:
                self.run_session()
                if self.stop.is_set():
                    break
                raise ConnectionError("relay control session ended")
            except KeyboardInterrupt:
                break
            except (OSError, ssl.SSLError, ValueError, ConnectionError) as exc:
                lifetime = time.monotonic() - started
                if lifetime >= 30:
                    delay = 1.0
                wait_for = random.uniform(delay * 0.8, delay * 1.2)
                LOG.warning("Relay connection lost: %s; retrying in %.1fs", exc, wait_for)
                self.stop.wait(wait_for)
                delay = min(delay * 2.0, self.args.reconnect_max_delay)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eaglelink", description="Multi-agent TLS TCP reverse tunnel"
    )
    parser.add_argument("--version", action="version", version="EagleLink " + VERSION)
    sub = parser.add_subparsers(dest="command", required=True)

    relay = sub.add_parser("relay", help="Run the public relay")
    relay.add_argument("--config", help="JSON relay configuration file")
    relay.add_argument("--bind")
    relay.add_argument("--control-port", type=int)
    relay.add_argument("--data-port", type=int)
    relay.add_argument("--public-port", type=int, help="Single-agent compatibility option")
    relay.add_argument("--agent-id", help="Agent ID for single-agent compatibility mode")
    relay.add_argument("--token", help="Agent token (prefer a private config file)")
    relay.add_argument("--cert")
    relay.add_argument("--key")
    relay.add_argument("--max-pending", type=int)
    relay.add_argument("--max-streams-per-agent", type=int)
    relay.add_argument("--pending-timeout", type=float)
    relay.add_argument("--connect-timeout", type=float)
    relay.add_argument("--idle-timeout", type=float)
    relay.add_argument("--worker-limit", type=int)
    relay.add_argument("--heartbeat-interval", type=float)
    relay.add_argument("--heartbeat-timeout", type=float)

    agent = sub.add_parser("agent", help="Publish a local TCP service through a relay")
    agent.add_argument("--config", help="JSON agent configuration file")
    agent.add_argument("--server")
    agent.add_argument("--control-port", type=int)
    agent.add_argument("--data-port", type=int)
    agent.add_argument("--agent-id")
    agent.add_argument("--token", help="Agent token (prefer a private config file)")
    agent.add_argument("--ca", help="CA/certificate file used to verify the relay")
    agent.add_argument("--insecure", action="store_true", default=None, help="Disable TLS verification (testing only)")
    agent.add_argument("--target-host")
    agent.add_argument("--target-port", type=int)
    agent.add_argument("--max-streams", type=int)
    agent.add_argument("--connect-timeout", type=float)
    agent.add_argument("--idle-timeout", type=float)
    agent.add_argument("--reconnect-max-delay", type=float)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command == "relay":
            config = build_relay_config(args)
            Relay(argparse.Namespace(**config)).run()
        else:
            config = build_agent_config(args)
            Agent(argparse.Namespace(**config)).run()
    except ConfigurationError as exc:
        parser.error(str(exc))
    except (OSError, ssl.SSLError) as exc:
        LOG.error("Startup failed: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(threadName)s %(message)s",
    )
    raise SystemExit(main())
