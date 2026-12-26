"""Forward local HTTP traffic to the demo container's Unix socket."""
import select
import socket
import socketserver
import sys
import threading
import time


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(1.0)
            with socket.socket(socket.AF_UNIX) as upstream:
                upstream.settimeout(1.0)
                upstream.connect(self.server.upstream)
                sockets = {self.request: upstream, upstream: self.request}
                deadline = time.monotonic() + 8
                remaining = 128 * 1024
                while time.monotonic() < deadline and remaining > 0:
                    readable, _, _ = select.select(sockets, [], [], 0.5)
                    for source in readable:
                        data = source.recv(min(8192, remaining))
                        if not data:
                            return
                        sockets[source].sendall(data)
                        remaining -= len(data)
        except OSError:
            return


class RelayServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    slots = threading.BoundedSemaphore(12)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


if __name__ == "__main__":
    with RelayServer(("127.0.0.1", 4327), Relay) as server:
        server.upstream = sys.argv[1]
        server.serve_forever()
