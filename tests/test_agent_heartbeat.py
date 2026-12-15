import argparse
import unittest
from unittest.mock import patch

from eaglelink import Agent


class FakeControl:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def sendall(self, payload):
        pass


class AgentHeartbeatTests(unittest.TestCase):
    def test_agent_answers_relay_ping_with_pong(self):
        agent = Agent(argparse.Namespace(
            max_streams=1,
            agent_id="minecraft",
            token="test-token",
            server="localhost",
            control_port=7443,
        ))
        sent_messages = []

        def record_control_message(control, lock, message):
            sent_messages.append(message)
            agent.stop.set()

        agent.tls_connect = lambda: FakeControl()
        agent.send_control = record_control_message

        with patch("eaglelink.recv_line", side_effect=["OK", "PING"]):
            agent.run_session()

        self.assertEqual(sent_messages, ["PONG"])


if __name__ == "__main__":
    unittest.main()
