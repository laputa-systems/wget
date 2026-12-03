#!/usr/bin/env python3
# Copyright (C) 2026 Laputa Systems
#
# This file is part of GNU Wget.
#
# GNU Wget is free software; you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free
# Software Foundation; either version 3 of the License, or (at your option)
# any later version.

"""Loopback regression for FTPS TLS session reuse and client credentials.

Run with WGET set to the built executable. The script requires only Python's
standard library and the test certificates shipped in tests/certs and
testenv/certs.
"""

import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import threading


SOURCE_ROOT = (pathlib.Path(os.environ["WGET_TEST_SOURCE"])
               if "WGET_TEST_SOURCE" in os.environ
               else pathlib.Path(__file__).resolve().parents[1])
WGET = os.environ.get("WGET", str(SOURCE_ROOT / "src" / "wget"))
CERTS = SOURCE_ROOT / "testenv" / "certs"
CLIENT_CERTS = SOURCE_ROOT / "tests" / "certs"
CA_FILE = pathlib.Path(os.environ.get(
    "WGET_FTPS_CA_FILE", f"/tmp/wget-ftps-ca-{os.getpid()}.pem"))
PAYLOAD = b"inherited FTPS session\n"


class OneShotFtps(threading.Thread):
    def __init__(self, rotate_ca=False, require_client_cert=False):
        super().__init__(daemon=True)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.maximum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(CERTS / "server-cert.pem", CERTS / "server-key.pem")
        if require_client_cert:
            self.context.load_verify_locations(CLIENT_CERTS / "test-ca-cert.pem")
            self.context.verify_mode = ssl.CERT_REQUIRED
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(12)
        self.port = self.listener.getsockname()[1]
        self.data_reused = None
        self.commands = []
        self.error = None
        self.rotate_ca = rotate_ca
        self.client_cert = None

    def reply(self, stream, text):
        stream.write((text + "\r\n").encode())
        stream.flush()

    def run(self):
        control = None
        data_listener = None
        try:
            raw, _ = self.listener.accept()
            raw.settimeout(10)
            self.reply(raw.makefile("rwb", buffering=0), "220 local FTPS ready")
            clear_stream = raw.makefile("rwb", buffering=0)
            control_stream = clear_stream
            secure = False
            while True:
                line = control_stream.readline()
                if not line:
                    break
                command = line.decode("ascii", "replace").strip()
                self.commands.append(command)
                verb, _, arg = command.partition(" ")
                verb = verb.upper()
                if verb == "AUTH":
                    self.reply(control_stream, "234 AUTH TLS successful")
                    control = self.context.wrap_socket(raw, server_side=True)
                    control.settimeout(10)
                    self.client_cert = control.getpeercert()
                    control_stream = control.makefile("rwb", buffering=0)
                    secure = True
                elif verb == "USER":
                    self.reply(control_stream, "331 password required")
                elif verb == "PASS":
                    self.reply(control_stream, "230 logged in")
                elif verb == "PBSZ":
                    self.reply(control_stream, "200 PBSZ=0")
                elif verb == "PROT":
                    self.reply(control_stream, "200 data protection enabled")
                elif verb == "FEAT":
                    control_stream.write(b"211-Features\r\n211 End\r\n")
                    control_stream.flush()
                elif verb == "TYPE":
                    self.reply(control_stream, "200 type set")
                elif verb == "EPSV":
                    data_listener = socket.socket()
                    data_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    data_listener.bind(("127.0.0.1", 0))
                    data_listener.listen(1)
                    data_listener.settimeout(10)
                    data_port = data_listener.getsockname()[1]
                    self.reply(control_stream, f"229 Entering Extended Passive Mode (|||{data_port}|)")
                elif verb == "PASV":
                    data_listener = socket.socket()
                    data_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    data_listener.bind(("127.0.0.1", 0))
                    data_listener.listen(1)
                    data_listener.settimeout(10)
                    data_port = data_listener.getsockname()[1]
                    self.reply(control_stream,
                               f"227 Entering Passive Mode (127,0,0,1,{data_port // 256},{data_port % 256})")
                elif verb == "SIZE":
                    self.reply(control_stream, f"213 {len(PAYLOAD)}")
                elif verb == "MDTM":
                    self.reply(control_stream, "213 20261202180000")
                elif verb == "RETR":
                    if not data_listener:
                        self.reply(control_stream, "425 no passive data socket")
                        continue
                    if self.rotate_ca:
                        shutil.copyfile(CERTS / "server-cert.pem", CA_FILE)
                    self.reply(control_stream, "150 opening protected data connection")
                    data_raw, _ = data_listener.accept()
                    data_raw.settimeout(10)
                    data_tls = self.context.wrap_socket(data_raw, server_side=True)
                    self.data_reused = data_tls.session_reused
                    data_tls.sendall(PAYLOAD)
                    try:
                        data_raw = data_tls.unwrap()
                        data_raw.close()
                    except ssl.SSLEOFError:
                        # Wget may close after consuming the known Content-Length
                        # without waiting for the peer close_notify.
                        data_tls.close()
                    data_listener.close()
                    data_listener = None
                    self.reply(control_stream, "226 transfer complete")
                elif verb == "QUIT":
                    self.reply(control_stream, "221 goodbye")
                    break
                else:
                    self.reply(control_stream, "200 command accepted")
            if control:
                control.close()
            elif raw:
                raw.close()
        except Exception as exc:  # surfaced to the parent after the client exits
            self.error = repr(exc)
        finally:
            if data_listener:
                data_listener.close()
            self.listener.close()


def main():
    rotate_ca = os.environ.get("WGET_FTPS_ROTATE_CA") == "1"
    mtls = os.environ.get("WGET_FTPS_MTLS") == "1"
    mtls_missing = os.environ.get("WGET_FTPS_MTLS_MISSING") == "1"
    require_client_cert = mtls or mtls_missing
    shutil.copyfile(CERTS / "ca-cert.pem", CA_FILE)
    server = OneShotFtps(rotate_ca=rotate_ca,
                         require_client_cert=require_client_cert)
    server.start()
    url = f"ftps://user:pass@localhost:{server.port}/file.txt"
    args = [WGET, "--no-config", "--no-proxy", "--timeout=8",
            "--secure-protocol=TLSv1_2", "--ftps-resume-ssl",
            f"--ca-certificate={CA_FILE}", "-O", "/dev/null", url]
    if mtls:
        args[-1:-1] = [f"--certificate={CLIENT_CERTS / 'client-cert.pem'}",
                       f"--private-key={CLIENT_CERTS / 'client-key.pem'}"]
    result = subprocess.run(
        args,
        env={"HOME": "/tmp/wget-ftps-home",
             "LD_LIBRARY_PATH": os.environ.get("LD_LIBRARY_PATH", "")},
        text=True, capture_output=True, timeout=12, check=False,
    )
    server.join(timeout=2)
    print(f"Wget exit: {result.returncode}")
    print(f"data TLS session reused: {server.data_reused}")
    print(f"FTP commands: {server.commands}")
    print(f"server error: {server.error}")
    print(f"client certificate presented: {bool(server.client_cert)}")
    if rotate_ca:
        print(f"Wget stdout: {result.stdout}")
        print(f"Wget stderr: {result.stderr}")
        if result.returncode != 5 or server.data_reused is True:
            raise SystemExit("CA rotation did not produce Wget's certificate-failure exit 5")
        if "certificate" not in result.stderr.lower():
            raise SystemExit("Wget's certificate-failure diagnostic is missing")
        print("WGET_FTPS_ROTATION_REJECTED")
        return
    if mtls_missing:
        if result.returncode <= 0 or server.client_cert:
            print(result.stdout)
            print(result.stderr)
            raise SystemExit("FTPS server did not reject the missing client certificate")
        print("WGET_FTPS_MTLS_REQUIRED")
        return
    if mtls:
        if (result.returncode != 0 or not server.client_cert
                or server.data_reused is not True or server.error):
            print(result.stdout)
            print(result.stderr)
            raise SystemExit("FTPS mutual TLS failed or failed to resume the client session")
        print("WGET_FTPS_MTLS_OK")
        return
    if result.returncode != 0 or server.data_reused is not True or server.error:
        print(result.stdout)
        print(result.stderr)
        raise SystemExit(1)
    print("WGET_FTPS_RESUME_OK")


if __name__ == "__main__":
    main()
