import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, Tuple

# handler(host_header) -> (status, headers, body)
Responder = Callable[[str], Tuple[int, Dict[str, str], bytes]]


class LocalHTTPServer:
    """Throwaway HTTP server on 127.0.0.1 whose response depends on the Host header."""

    def __init__(self, responder: Responder):
        responder_ref = responder

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):  # noqa: N802
                status, headers, body = responder_ref(self.headers.get("Host", ""))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def page(title: str, words: int = 200, seed: str = "lorem") -> bytes:
    text = " ".join(f"{seed}{i % 37} ipsum dolor sit amet" for i in range(words))
    return f"<html><head><title>{title}</title></head><body><p>{text}</p></body></html>".encode()
