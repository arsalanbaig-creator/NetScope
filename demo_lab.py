#!/usr/bin/env python3
"""Fake services on 127.0.0.1 so you can demo NetScope safely. They only send a greeting.

Run this in one terminal, then in another:  python netscope.py 127.0.0.1 -p 2121,2222,2323,8081
"""
import os
import socketserver
import threading

# Unusual port numbers on purpose: NetScope has to identify these from the banner.
SERVICES = {
    2121: b"220 Demo FTP server ready\r\n",
    2222: b"SSH-2.0-OpenSSH_9.6 demo\r\n",
    2323: b"\xff\xfd\x18login: ",  # Telnet option negotiation
    8081: None,  # HTTP: waits for a request
}


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            if self.server.banner is not None:
                self.request.sendall(self.server.banner)
            elif self.request.recv(1024):
                self.request.sendall(b"HTTP/1.0 200 OK\r\nServer: DemoHTTP/1.0\r\n\r\n")
        except OSError:
            pass  # the scanner hung up first


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True


def start(services=SERVICES):
    """Start the services in background threads. Port 0 means any free port."""
    servers = []
    for port, banner in services.items():
        server = Server(("127.0.0.1", port), Handler)
        server.banner = banner
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
    return servers


if __name__ == "__main__":
    start()
    print("Demo services on 127.0.0.1 ports " + ", ".join(map(str, SERVICES)) + "  (Ctrl+C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nStopped.")
