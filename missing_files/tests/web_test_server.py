"""웹 진단 단위 테스트용 로컬 HTTP/HTTPS 서버 (가상 데이터 전용 보조 모듈).
실제 서버가 아니라 이 PC에서만 뜨는 테스트 목적 서버이며, 응답 헤더/인증서를 테스트별로 자유롭게 구성한다.
실제 VM/nginx 검증(STEP 5의 2단계, VM 설치 완료 후)과는 명확히 구분한다.
"""
import datetime
import ssl
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def make_self_signed_cert(tmp_dir: Path, cn: str = "localhost") -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_dir / "cert.pem"
    key_path = tmp_dir / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def make_handler(status=200, headers=None, location=None, body=b"ok"):
    headers = headers or {}
    custom_server_header = "Server" in headers

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            # send_response()는 기본적으로 Server/Date 헤더를 자동으로 붙인다.
            # WEB-08(버전 노출) 테스트에서 "헤더 없음"/"이름만"을 재현하려면 이 자동 헤더를 건너뛰어야 한다.
            self.send_response_only(status)
            if not custom_server_header:
                pass  # Server 헤더를 아예 보내지 않음(기본 BaseHTTPRequestHandler 헤더 생략)
            for k, v in headers.items():
                self.send_header(k, v)
            if location:
                self.send_header("Location", location)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):  # 테스트 출력 조용히
            pass

    return Handler


class LocalWebFixture:
    """with 블록으로 쓰는 임시 HTTP(평문) 또는 HTTPS 서버. 포트는 OS가 자동 할당."""

    def __init__(self, status=200, headers=None, location=None, use_tls=False, tls_protocol=None,
                 cert_cn="localhost"):
        self.status = status
        self.headers = headers
        self.location = location
        self.use_tls = use_tls
        self.tls_protocol = tls_protocol
        self.cert_cn = cert_cn
        self._server = None
        self._thread = None
        self._tmp = None

    def __enter__(self):
        handler_cls = make_handler(self.status, self.headers, self.location)
        self._server = HTTPServer(("127.0.0.1", 0), handler_cls)
        if self.use_tls:
            self._tmp = tempfile.TemporaryDirectory()
            cert_path, key_path = make_self_signed_cert(Path(self._tmp.name), self.cert_cn)
            protocol = self.tls_protocol or ssl.PROTOCOL_TLS_SERVER
            ctx = ssl.SSLContext(protocol)
            ctx.load_cert_chain(cert_path, key_path)
            self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        if self._tmp:
            self._tmp.cleanup()
