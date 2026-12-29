"""Khởi chạy OGK-Server với Uvicorn ép buộc TLS 1.2+ (F5)."""

from __future__ import annotations

import ssl
from pathlib import Path

import uvicorn

from server.certs.gen_lab_certs import generate_lab_certificates

CERTS_DIR = Path(__file__).resolve().parent / "certs"


def main() -> None:
    srv_cert = CERTS_DIR / "server.crt"
    srv_key = CERTS_DIR / "server.key"
    if not srv_cert.exists() or not srv_key.exists():
        generate_lab_certificates(CERTS_DIR)

    uvicorn.run(
        "server.app.main:app",
        host="0.0.0.0",
        port=8443,
        ssl_keyfile=str(srv_key),
        ssl_certfile=str(srv_cert),
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
    )


if __name__ == "__main__":
    main()
