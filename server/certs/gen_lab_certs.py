"""Sinh cặp Self-Signed Root CA + Server Certificate (TLS 1.2+) cho phòng lab OGK.

Hỗ trợ SAN cho `localhost`, `127.0.0.1`, `::1` và địa chỉ IP LAN của máy chủ.
Chạy:
    python server/certs/gen_lab_certs.py [--lan-ip 192.168.1.10]
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def detect_lan_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def generate_lab_certificates(output_dir: Path, lan_ip: str | None = None) -> dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)

    # 1. Tạo Self-Signed Root CA
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OGK Lab Root CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "OGK Local Root CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 2. Tạo Server Certificate ký bởi Root CA
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OGK-Server"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )

    san_entries: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        x509.IPAddress(ipaddress.ip_address("::1")),
        x509.IPAddress(ipaddress.ip_address("192.168.137.1")),
    ]
    resolved_lan = lan_ip or detect_lan_ip()
    if resolved_lan and resolved_lan not in ("127.0.0.1", "0.0.0.0", "192.168.137.1"):
        try:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(resolved_lan)))
        except ValueError:
            pass

    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_subject)
        .issuer_name(ca_cert.subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_cert_path = output_dir / "ca.crt"
    ca_key_path = output_dir / "ca.key"
    srv_cert_path = output_dir / "server.crt"
    srv_key_path = output_dir / "server.key"

    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    ca_key_path.write_bytes(
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    srv_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    pin_path = output_dir / "server.pin"
    cert_sha256 = hashlib.sha256(srv_cert.public_bytes(serialization.Encoding.DER)).hexdigest().lower()
    pin_path.write_text(cert_sha256 + "\n", encoding="utf-8")

    return {
        "ca_cert": ca_cert_path,
        "ca_key": ca_key_path,
        "server_cert": srv_cert_path,
        "server_key": srv_key_path,
    }


def get_server_cert_sha256(cert_path: Path) -> str | None:
    """Tính dấu vân tay SHA-256 (DER hex viết thường) từ file server.crt để nhúng vào gói máy con."""
    if not cert_path.exists():
        return None
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().lower()
    except Exception:
        return None


def _cert_covers_ips(cert_path: Path, required_ips: set[str]) -> bool:
    if not cert_path.exists():
        return False
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        now = datetime.now(timezone.utc)
        not_after = (
            cert.not_valid_after_utc
            if hasattr(cert, "not_valid_after_utc")
            else cert.not_valid_after.replace(tzinfo=timezone.utc)
        )
        if not_after <= now + timedelta(days=7):
            return False
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        existing_ips = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
        return required_ips.issubset(existing_ips)
    except Exception:
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Sinh chứng chỉ TLS 1.2+ phòng lab cho OGK-Server")
    parser.add_argument("--lan-ip", default=None, help="Địa chỉ IP LAN bổ sung vào SAN")
    parser.add_argument("--force", action="store_true", help="Tạo mới chứng chỉ kể cả khi bản cũ vẫn hợp lệ")
    parser.add_argument(
        "--out-dir",
        default=str(Path(__file__).resolve().parent),
        help="Thư mục lưu chứng chỉ",
    )
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    resolved_lan = args.lan_ip or detect_lan_ip()
    req_ips = {"127.0.0.1", "192.168.137.1"}
    if resolved_lan and resolved_lan not in ("127.0.0.1", "0.0.0.0"):
        req_ips.add(resolved_lan)

    srv_cert_path = out_dir / "server.crt"
    srv_key_path = out_dir / "server.key"
    ca_cert_path = out_dir / "ca.crt"
    if (
        not args.force
        and srv_key_path.exists()
        and ca_cert_path.exists()
        and _cert_covers_ips(srv_cert_path, req_ips)
    ):
        pin = get_server_cert_sha256(srv_cert_path)
        if pin:
            (out_dir / "server.pin").write_text(pin + "\n", encoding="utf-8")
        print(f"Giữ nguyên chứng chỉ TLS hiện có (đã phủ IP {sorted(req_ips)}, SHA-256: {(pin or '')[:16]}...).")
        return

    paths = generate_lab_certificates(out_dir, lan_ip=args.lan_ip)
    print("Đã sinh chứng chỉ TLS 1.2+ phòng lab:")
    for name, path in paths.items():
        print(f"  - {name}: {path}")
    print("\nChạy OGK-Server với TLS 1.2+:")
    print(
        f'  python -m uvicorn server.app.main:app --host 0.0.0.0 --port 8443 '
        f'--ssl-keyfile "{paths["server_key"]}" --ssl-certfile "{paths["server_cert"]}"'
    )


if __name__ == "__main__":
    main()
