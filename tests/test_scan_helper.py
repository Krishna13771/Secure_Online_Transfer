import http.client
import json
import socketserver
import threading
import unittest
from io import BytesIO
from http.server import ThreadingHTTPServer

from scan_helper import ClamAVClient, ScanHandler, ScannerUnavailable


class FakeClamDHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.assert_command(b"zINSTREAM\0")
        chunks = bytearray()
        while True:
            length = int.from_bytes(self.rfile.read(4), "big")
            if length == 0:
                break
            chunks.extend(self.rfile.read(length))
        self.server.scanned_data = bytes(chunks)
        self.wfile.write(self.server.response + b"\0")

    def assert_command(self, expected):
        actual = bytearray()
        while len(actual) < len(expected):
            actual.extend(self.rfile.read(len(expected) - len(actual)))
        if bytes(actual) != expected:
            raise AssertionError("Unexpected clamd command.")


class FakeScanner:
    def __init__(self, result):
        self.result = result

    def scan_stream(self, stream, content_length):
        stream.read(content_length)
        return {"status": self.result}


class ScannerHelperTests(unittest.TestCase):
    def setUp(self):
        self.clamd = socketserver.TCPServer(("127.0.0.1", 0), FakeClamDHandler)
        self.clamd.response = b"stream: OK"
        self.clamd_thread = threading.Thread(target=self.clamd.serve_forever, daemon=True)
        self.clamd_thread.start()

    def tearDown(self):
        self.clamd.shutdown()
        self.clamd.server_close()
        self.clamd_thread.join(timeout=2)

    def test_clamav_stream_protocol_reports_clean_files(self):
        client = ClamAVClient(port=self.clamd.server_address[1])
        result = client.scan_stream(BytesIO(b"safe payload"), len(b"safe payload"))

        self.assertEqual(result, {"status": "clean"})
        self.assertEqual(self.clamd.scanned_data, b"safe payload")

    def test_clamav_stream_protocol_reports_detected_threats(self):
        self.clamd.response = b"stream: Eicar-Test-Signature FOUND"
        client = ClamAVClient(port=self.clamd.server_address[1])

        result = client.scan_stream(BytesIO(b"test signature"), len(b"test signature"))

        self.assertEqual(result, {"status": "infected"})

    def test_missing_clamav_fails_closed(self):
        client = ClamAVClient(port=1, timeout=0.1)

        with self.assertRaises(ScannerUnavailable):
            client.scan_stream(BytesIO(b"payload"), len(b"payload"))

    def test_helper_only_allows_the_configured_https_origin(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), ScanHandler)
        server.allowed_origins = {"https://shieldnet.example"}
        server.max_scan_bytes = 1024
        server.scanner = FakeScanner("clean")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = http.client.HTTPConnection(*server.server_address, timeout=2)
            connection.request(
                "POST",
                "/scan",
                body=b"clean payload",
                headers={
                    "Origin": "https://attacker.example",
                    "Content-Type": "application/octet-stream"
                }
            )
            response = connection.getresponse()
            body = json.loads(response.read())
            self.assertEqual(response.status, 403)
            self.assertIn("error", body)
            connection.close()

            connection = http.client.HTTPConnection(*server.server_address, timeout=2)
            connection.request(
                "POST",
                "/scan",
                body=b"clean payload",
                headers={
                    "Origin": "https://shieldnet.example",
                    "Content-Type": "application/octet-stream"
                }
            )
            response = connection.getresponse()
            body = json.loads(response.read())
            self.assertEqual(response.status, 200)
            self.assertEqual(body["status"], "clean")
            self.assertEqual(
                response.getheader("Access-Control-Allow-Origin"),
                "https://shieldnet.example"
            )
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
