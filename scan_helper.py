import argparse
import json
import os
import socket
import struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


DEFAULT_CLAMD_HOST = "127.0.0.1"
DEFAULT_CLAMD_PORT = 3310
DEFAULT_HELPER_HOST = "127.0.0.1"
DEFAULT_HELPER_PORT = 8765
MAX_SCAN_BYTES = 250 * 1024 * 1024
CLAMD_CHUNK_BYTES = 64 * 1024


class ScannerUnavailable(Exception):
    pass


class ClamAVClient:
    def __init__(self, host=DEFAULT_CLAMD_HOST, port=DEFAULT_CLAMD_PORT, timeout=30):
        self.host = host
        self.port = port
        self.timeout = timeout

    def scan_stream(self, stream, content_length):
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as connection:
                connection.settimeout(self.timeout)
                connection.sendall(b"zINSTREAM\0")
                remaining = content_length
                while remaining:
                    chunk = stream.read(min(CLAMD_CHUNK_BYTES, remaining))
                    if not chunk:
                        raise ValueError("The submitted file ended before its declared length.")
                    connection.sendall(struct.pack("!I", len(chunk)))
                    connection.sendall(chunk)
                    remaining -= len(chunk)
                connection.sendall(b"\0\0\0\0")
                response = bytearray()
                while not response.endswith(b"\0"):
                    part = connection.recv(4096)
                    if not part:
                        raise ScannerUnavailable("ClamAV closed the scan connection without a result.")
                    response.extend(part)
                    if len(response) > 4096:
                        raise ScannerUnavailable("ClamAV returned an invalid scan response.")
        except (OSError, TimeoutError) as error:
            raise ScannerUnavailable("Local ClamAV is unavailable.") from error

        result = bytes(response[:-1]).decode("utf-8", errors="replace")
        if result.endswith(": OK"):
            return {"status": "clean"}
        if result.endswith(" FOUND"):
            return {"status": "infected"}
        raise ScannerUnavailable("ClamAV could not complete the scan.")


class ScanHandler(BaseHTTPRequestHandler):
    server_version = "ShieldNetScanHelper/1.0"

    def _set_cors_headers(self, origin):
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Vary", "Origin")

    def _send_json(self, status_code, body, origin=None):
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status_code)
        if origin:
            self._set_cors_headers(origin)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _allowed_origin(self):
        origin = self.headers.get("Origin")
        if origin not in self.server.allowed_origins:
            return None
        return origin

    def do_OPTIONS(self):
        origin = self._allowed_origin()
        if not origin or self.path != "/scan":
            self.send_error(403)
            return
        self.send_response(204)
        self._set_cors_headers(origin)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        origin = self._allowed_origin()
        if not origin:
            self._send_json(403, {"error": "Origin is not allowed."})
            return
        if self.path != "/scan":
            self._send_json(404, {"error": "Not found."}, origin)
            return
        if self.headers.get_content_type() != "application/octet-stream":
            self._send_json(415, {"error": "Send the file as application/octet-stream."}, origin)
            return

        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send_json(411, {"error": "Content-Length is required."}, origin)
            return
        if content_length <= 0 or content_length > self.server.max_scan_bytes:
            self._send_json(413, {"error": "File is empty or exceeds the local scan size limit."}, origin)
            return

        try:
            result = self.server.scanner.scan_stream(self.rfile, content_length)
        except ScannerUnavailable as error:
            self._send_json(503, {"error": str(error)}, origin)
            return
        except ValueError as error:
            self._send_json(400, {"error": str(error)}, origin)
            return

        if result["status"] == "infected":
            self._send_json(422, {"status": "infected", "error": "ClamAV detected a threat."}, origin)
            return
        self._send_json(200, {"status": "clean"}, origin)

    def log_message(self, _format, *_args):
        return


class LocalScanServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description="Local-only ClamAV scanner for ShieldNet uploads.")
    parser.add_argument("--origin", action="append", required=True, help="Exact ShieldNet origin, repeatable.")
    parser.add_argument("--host", default=DEFAULT_HELPER_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_HELPER_PORT)
    parser.add_argument("--clamd-host", default=os.getenv("CLAMD_HOST", DEFAULT_CLAMD_HOST))
    parser.add_argument("--clamd-port", type=int, default=int(os.getenv("CLAMD_PORT", DEFAULT_CLAMD_PORT)))
    parser.add_argument("--max-bytes", type=int, default=MAX_SCAN_BYTES)
    args = parser.parse_args()

    if args.host not in ("127.0.0.1", "::1", "localhost"):
        parser.error("The scanner helper must bind to loopback only.")
    if args.max_bytes <= 0:
        parser.error("--max-bytes must be greater than zero.")
    if any(not origin.startswith("https://") for origin in args.origin):
        parser.error("Allowed origins must use HTTPS.")

    server = LocalScanServer((args.host, args.port), ScanHandler)
    server.allowed_origins = set(args.origin)
    server.max_scan_bytes = args.max_bytes
    server.scanner = ClamAVClient(args.clamd_host, args.clamd_port)
    print("ShieldNet local scanner listening on {}:{}; ClamAV at {}:{}".format(
        args.host, args.port, args.clamd_host, args.clamd_port
    ))
    server.serve_forever()


if __name__ == "__main__":
    main()
