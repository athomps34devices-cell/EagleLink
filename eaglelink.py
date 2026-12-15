#!/usr/bin/env python3
"""EagleLink: user-mode TLS TCP reverse tunnel (experimental)."""
from __future__ import annotations

import argparse
import logging
import secrets
import socket
import ssl
import threading
import time
from typing import Optional

LOG = logging.getLogger("eaglelink")
MAX_LINE = 512
BUFFER_SIZE = 64 * 1024


def recv_line(sock: socket.socket, limit: int = MAX_LINE) -> str:
    data = bytearray()
    while len(data) < limit:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("peer closed while reading protocol line")
        if chunk == b"\n":
            return data.decode("ascii", errors="strict").rstrip("\r")
        data.extend(chunk)
    raise ValueError("protocol line too long")


def send_line(sock: socket.socket, line: str) -> None:
    if "\n" in line or "\r" in line:
        raise ValueError("protocol lines cannot contain newlines")
    sock.sendall((line + "\n").encode("ascii"))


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


def bridge(left: socket.socket, right: socket.socket) -> None:
    """Copy bytes in both directions until either side closes."""
    stop = threading.Event()

    def pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while not stop.is_set():
                block = src.recv(BUFFER_SIZE)
                if not block:
                    break
                dst.sendall(block)
        except (OSError, ssl.SSLError):
            pass
        finally:
            stop.set()
            close_quietly(src)
            close_quietly(dst)

    a = threading.Thread(target=pump, args=(left, right), daemon=True)
    b = threading.Thread(target=pump, args=(right, left), daemon=True)
    a.start()
    b.start()
    a.join()
    b.join()


def tcp_connect(host: str, port: int, timeout: float = 10.0) -> socket.socket:
    return socket.create_connection((host, port), timeout=timeout)


class Relay:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.token = args.token
        self.agent_lock = threading.Lock()
        self.agent_control: Optional[ssl.SSLSocket] = None
        self.pending: dict[str, socket.socket] = {}
        self.pending_lock = threading.Lock()
        self.counter = 0
        self.stop = threading.Event()
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(args.cert, args.key)

    def next_id(self) -> str:
        with self.pending_lock:
            self.counter += 1
            return str(self.counter)

    def send_open(self, connection: socket.socket) -> None:
        with self.agent_lock:
            control = self.agent_control
            if control is None:
                close_quietly(connection)
                LOG.warning("No agent connected; rejected public connection")
                return
            request_id = self.next_id()
            with self.pending_lock:
                self.pending[request_id] = connection
            try:
                send_line(control, "OPEN " + request_id)
                LOG.info("Requested tunnel stream %s", request_id)
            except OSError:
                with self.pending_lock:
                    self.pending.pop(request_id, None)
                close_quietly(connection)
                self.agent_control = None

    def handle_control(self, raw: socket.socket) -> None:
        conn: Optional[ssl.SSLSocket] = None
        try:
            conn = self.tls.wrap_socket(raw, server_side=True)
            hello = recv_line(conn).split(" ")
            if len(hello) != 2 or hello[0] != "AGENT" or not secrets.compare_digest(hello[1], self.token):
                send_line(conn, "DENIED")
                return
            with self.agent_lock:
                if self.agent_control is not None:
                    send_line(conn, "BUSY")
                    return
                self.agent_control = conn
            send_line(conn, "OK")
            LOG.info("Agent authenticated from %s", conn.getpeername())
            while not self.stop.is_set():
                # Agent sends PING periodically; any unexpected line closes the session.
                message = recv_line(conn)
                if message != "PING":
                    raise ValueError("unexpected control message")
                send_line(conn, "PONG")
        except (OSError, ssl.SSLError, ValueError, ConnectionError) as exc:
            LOG.info("Control connection ended: %s", exc)
        finally:
            with self.agent_lock:
                if self.agent_control is conn:
                    self.agent_control = None
            close_quietly(conn or raw)

    def handle_data(self, raw: socket.socket) -> None:
        conn: Optional[ssl.SSLSocket] = None
        try:
            conn = self.tls.wrap_socket(raw, server_side=True)
            parts = recv_line(conn).split(" ")
            if len(parts) != 3 or parts[0] != "DATA" or not secrets.compare_digest(parts[1], self.token):
                send_line(conn, "DENIED")
                return
            with self.pending_lock:
                client = self.pending.pop(parts[2], None)
            if client is None:
                send_line(conn, "EXPIRED")
                return
            send_line(conn, "OK")
            LOG.info("Stream %s connected", parts[2])
            bridge(client, conn)
            LOG.info("Stream %s closed", parts[2])
            conn = None
        except (OSError, ssl.SSLError, ValueError, ConnectionError) as exc:
            LOG.debug("Data connection rejected/closed: %s", exc)
        finally:
            close_quietly(conn or raw)

    def accept_loop(self, port: int, handler) -> None:
        listener = socket.socket(socket.AF_INET6 if ":" in self.args.bind else socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.args.bind, port))
            listener.listen(128)
            listener.settimeout(1.0)
            LOG.info("Listening on %s:%d", self.args.bind, port)
            while not self.stop.is_set():
                try:
                    client, _ = listener.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=handler, args=(client,), daemon=True).start()
        finally:
            close_quietly(listener)

    def run(self) -> None:
        threads = [
            threading.Thread(target=self.accept_loop, args=(self.args.control_port, self.handle_control), daemon=True),
            threading.Thread(target=self.accept_loop, args=(self.args.data_port, self.handle_data), daemon=True),
        ]
        for thread in threads:
            thread.start()
        public = socket.socket(socket.AF_INET6 if ":" in self.args.bind else socket.AF_INET, socket.SOCK_STREAM)
        public.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            public.bind((self.args.bind, self.args.public_port))
            public.listen(128)
            public.settimeout(1.0)
            LOG.info("Public TCP service listening on %s:%d", self.args.bind, self.args.public_port)
            while True:
                try:
                    client, address = public.accept()
                except socket.timeout:
                    continue
                LOG.info("Incoming client %s", address)
                threading.Thread(target=self.send_open, args=(client,), daemon=True).start()
        except KeyboardInterrupt:
            LOG.info("Stopping relay")
        finally:
            self.stop.set()
            close_quietly(public)
            with self.agent_lock:
                close_quietly(self.agent_control)
                self.agent_control = None
            with self.pending_lock:
                for pending in self.pending.values():
                    close_quietly(pending)
                self.pending.clear()


class Agent:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.stop = threading.Event()
        self.control_lock = threading.Lock()

    def tls_connect(self) -> ssl.SSLSocket:
        raw = tcp_connect(self.args.server, self.args.control_port)
        context = ssl.create_default_context(cafile=self.args.ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.args.insecure:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            LOG.warning("TLS certificate verification is DISABLED")
        return context.wrap_socket(raw, server_hostname=self.args.server)

    def open_stream(self, request_id: str) -> None:
        data: Optional[ssl.SSLSocket] = None
        local: Optional[socket.socket] = None
        try:
            raw = tcp_connect(self.args.server, self.args.data_port)
            context = ssl.create_default_context(cafile=self.args.ca)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            if self.args.insecure:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            data = context.wrap_socket(raw, server_hostname=self.args.server)
            send_line(data, "DATA " + self.args.token + " " + request_id)
            response = recv_line(data)
            if response != "OK":
                raise ConnectionError("relay rejected data stream: " + response)
            local = tcp_connect(self.args.target_host, self.args.target_port)
            LOG.info("Forwarding stream %s to %s:%d", request_id, self.args.target_host, self.args.target_port)
            bridge(data, local)
            data = None
            local = None
        except (OSError, ssl.SSLError, ValueError, ConnectionError) as exc:
            LOG.warning("Stream %s failed: %s", request_id, exc)
        finally:
            close_quietly(data)
            close_quietly(local)

    def run_session(self) -> None:
        with self.tls_connect() as control:
            send_line(control, "AGENT " + self.args.token)
            response = recv_line(control)
            if response != "OK":
                raise ConnectionError("relay refused agent: " + response)
            LOG.info("Connected to relay %s:%d", self.args.server, self.args.control_port)
            last_ping = time.monotonic()
            control.settimeout(1.0)
            while not self.stop.is_set():
                if time.monotonic() - last_ping >= 15:
                    send_line(control, "PING")
                    control.settimeout(5.0)
                    if recv_line(control) != "PONG":
                        raise ConnectionError("invalid heartbeat response")
                    control.settimeout(1.0)
                    last_ping = time.monotonic()
                try:
                    line = recv_line(control)
                except socket.timeout:
                    continue
                parts = line.split(" ")
                if len(parts) == 2 and parts[0] == "OPEN" and parts[1].isdigit():
                    threading.Thread(target=self.open_stream, args=(parts[1],), daemon=True).start()
                else:
                    raise ValueError("unexpected relay message")

    def run(self) -> None:
        delay = 1.0
        while not self.stop.is_set():
            try:
                self.run_session()
                delay = 1.0
            except KeyboardInterrupt:
                break
            except (OSError, ssl.SSLError, ValueError, ConnectionError) as exc:
                LOG.warning("Relay connection lost: %s; retrying in %.0fs", exc, delay)
                self.stop.wait(delay)
                delay = min(delay * 2, 30.0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eaglelink", description="User-mode TLS TCP reverse tunnel")
    sub = parser.add_subparsers(dest="command", required=True)

    relay = sub.add_parser("relay", help="Run the public relay")
    relay.add_argument("--bind", default="0.0.0.0")
    relay.add_argument("--control-port", type=int, default=7443)
    relay.add_argument("--data-port", type=int, default=7444)
    relay.add_argument("--public-port", type=int, required=True)
    relay.add_argument("--token", required=True)
    relay.add_argument("--cert", required=True)
    relay.add_argument("--key", required=True)

    agent = sub.add_parser("agent", help="Publish a local TCP service through a relay")
    agent.add_argument("--server", required=True)
    agent.add_argument("--control-port", type=int, default=7443)
    agent.add_argument("--data-port", type=int, default=7444)
    agent.add_argument("--token", required=True)
    agent.add_argument("--ca", help="CA/certificate file used to verify the relay")
    agent.add_argument("--insecure", action="store_true", help="Disable TLS verification (testing only)")
    agent.add_argument("--target-host", default="127.0.0.1")
    agent.add_argument("--target-port", type=int, required=True)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    for name in ("control_port", "data_port"):
        if not 1 <= getattr(args, name) <= 65535:
            parser.error(name.replace("_", "-") + " must be between 1 and 65535")
    if args.command == "relay":
        if not 1 <= args.public_port <= 65535:
            parser.error("--public-port must be between 1 and 65535")
        if args.control_port == args.data_port or args.public_port in (args.control_port, args.data_port):
            parser.error("control, data, and public ports must be different")
    else:
        if not 1 <= args.target_port <= 65535:
            parser.error("--target-port must be between 1 and 65535")
        if not args.insecure and not args.ca:
            parser.error("provide --ca to verify TLS, or use --insecure for isolated testing only")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        if args.command == "relay":
            Relay(args).run()
        else:
            Agent(args).run()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
