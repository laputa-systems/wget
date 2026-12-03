"""Check that a peer offering HTTP/2 receives Wget's HTTP/1.1 request."""

import os
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

certs = Path(__file__).resolve().parents[1] / "testenv" / "certs"
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certs / "server-cert.pem", certs / "server-key.pem")
context.set_alpn_protocols(["h2", "http/1.1"])


def serve(listener: socket.socket) -> None:
    connection, _ = listener.accept()
    connection.settimeout(5)
    with context.wrap_socket(connection, server_side=True) as stream:
        if stream.selected_alpn_protocol() == "h2":
            raise RuntimeError("Wget negotiated HTTP/2")
        with stream.makefile("rb") as request:
            if request.readline() != b"GET / HTTP/1.1\r\n":
                raise RuntimeError("Expected an HTTP/1.1 GET")
            for header in request:
                if header == b"\r\n":
                    break
        stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
    listener.bind(("127.0.0.1", 0))
    listener.settimeout(5)
    listener.listen()
    peer = pool.submit(serve, listener)
    result = subprocess.run(
        [os.environ["WGET"], "--no-config", "--no-proxy", "--tries=1",
         f"--ca-certificate={certs / 'ca-cert.pem'}", "-O", "-",
         f"https://localhost:{listener.getsockname()[1]}/"],
        stdout=subprocess.PIPE, timeout=10,
    )
    peer.result()
    result.check_returncode()
    if result.stdout != b"ok":
        raise RuntimeError("Incomplete HTTP response")
