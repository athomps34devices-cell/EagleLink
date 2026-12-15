import socket
import threading
import unittest

from eaglelink import recv_line, send_line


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

    def test_eof_is_reported(self):
        left, right = socket.socketpair()
        left.close()
        try:
            with self.assertRaises(ConnectionError):
                recv_line(right)
        finally:
            right.close()


if __name__ == "__main__":
    unittest.main()
