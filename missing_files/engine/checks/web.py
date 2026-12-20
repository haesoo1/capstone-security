"""웹 보안 진단 8개 항목. data/definitions/web_items.json과 1:1 대응.

- 모든 점검은 조회성 HTTP(S) 요청 1회 또는 TLS 핸드셰이크 시도만 수행한다 (공격 페이로드 없음).
- 서버 진단(engine/checks/*.py)과 달리 SSH 실행기를 쓰지 않고 네트워크 너머로 직접 접속한다.
- 함수 시그니처: fn(host: str, port: int = ..., timeout: int = ...) -> list[SubCheckResult]
  (서버 진단과 동일하게 SubCheckResult 리스트를 반환해 combine_sub_results로 묶을 수 있게 한다.
   웹 항목은 대부분 서브체크가 1개뿐이지만 형태를 통일해 ItemResult 재사용을 단순화한다.)
"""
import socket
import ssl

import requests

from engine.models import ReviewReason, SubCheckResult, Verdict

DEFAULT_TIMEOUT = 8


def _get(url: str, timeout: int = DEFAULT_TIMEOUT, allow_redirects: bool = False):
    return requests.get(url, timeout=timeout, allow_redirects=allow_redirects, verify=False)


def chk_http_to_https_redirect(host: str, port: int = 80, timeout: int = DEFAULT_TIMEOUT) -> list[SubCheckResult]:
    cis_num = "WEB-01"
    url = f"http://{host}:{port}/"
    try:
        resp = _get(url, timeout=timeout)
    except requests.exceptions.ConnectionError:
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.NOT_APPLICABLE,
                                "", "301/302 -> https://", "80번 포트가 열려 있지 않음(HTTP 서비스 미사용 가능)")]
    except requests.exceptions.Timeout:
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR,
                                "", "301/302 -> https://", f"요청 타임아웃({timeout}s)")]
    except Exception as e:  # noqa: BLE001
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR,
                                "", "301/302 -> https://", f"요청 오류: {e}")]

    status = resp.status_code
    location = resp.headers.get("Location", "")
    current = f"{status} Location={location}"
    if status in (301, 302, 307, 308) and location.startswith("https://"):
        return [SubCheckResult(cis_num, Verdict.PASS, None, current, "301/302 -> https://", "HTTPS로 정상 리다이렉트")]
    if status in (301, 302, 307, 308):
        # 등록된 호스트가 아닌 다른 곳으로 리다이렉트 -> 자동 추적하지 않고 REVIEW로 남김
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.MANUAL, current,
                                "301/302 -> https://", "리다이렉트 대상이 https가 아니거나 예상 밖 — 수동 확인 필요")]
    return [SubCheckResult(cis_num, Verdict.FAIL, None, current, "301/302 -> https://",
                            "HTTP 평문 접속이 리다이렉트 없이 그대로 허용됨")]


def _try_tls_handshake(host: str, port: int, protocol, timeout: int) -> tuple[bool, str]:
    """지정한 TLS 버전으로 핸드셰이크 시도. (성공 여부, 설명) 반환."""
    try:
        ctx = ssl.SSLContext(protocol)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                tls_sock.version()
        return True, "핸드셰이크 성공"
    except ssl.SSLError as e:
        return False, f"거부됨: {e}"
    except (socket.timeout, TimeoutError):
        return False, "타임아웃"
    except ConnectionRefusedError:
        return False, "연결 거부(포트 닫힘)"
    except Exception as e:  # noqa: BLE001
        return False, f"오류: {e}"


def chk_tls_old_versions(host: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> list[SubCheckResult]:
    cis_num = "WEB-02"
    old_protocols = []
    for name in ("TLSv1", "TLSv1_1"):
        proto = getattr(ssl, f"PROTOCOL_{name}", None)
        if proto is not None:
            old_protocols.append((name, proto))

    if not old_protocols:
        # 이 점검 PC의 OpenSSL/Python 빌드가 TLS1.0/1.1 클라이언트 자체를 지원하지 않음
        # -> "서버가 차단했다"고 단정할 수 없으므로 UNSUPPORTED로 REVIEW 처리 (scope_note 그대로 반영)
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.UNSUPPORTED,
                                "", "TLS 1.0/1.1 모두 거부, TLS 1.2+ 허용",
                                "점검 PC의 Python/OpenSSL 빌드가 TLS 1.0/1.1 클라이언트 핸드셰이크를 지원하지 않음")]

    results_detail = []
    any_old_accepted = False
    for name, proto in old_protocols:
        ok, detail = _try_tls_handshake(host, port, proto, timeout)
        results_detail.append(f"{name}: {detail}")
        if ok:
            any_old_accepted = True

    ok_12, detail_12 = _try_tls_handshake(host, port, ssl.PROTOCOL_TLS_CLIENT, timeout)
    results_detail.append(f"TLS1.2+: {detail_12}")
    current = "; ".join(results_detail)

    if any_old_accepted:
        return [SubCheckResult(cis_num, Verdict.FAIL, None, current,
                                "TLS 1.0/1.1 모두 거부, TLS 1.2+ 허용", "서버가 TLS 1.0 또는 1.1 핸드셰이크를 허용함")]
    if not ok_12:
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR, current,
                                "TLS 1.0/1.1 모두 거부, TLS 1.2+ 허용", "TLS 1.2+ 연결 자체가 실패해 판정 불가(HTTPS 미사용 가능)")]
    return [SubCheckResult(cis_num, Verdict.PASS, None, current,
                            "TLS 1.0/1.1 모두 거부, TLS 1.2+ 허용", "구버전 TLS는 거부, TLS 1.2+만 허용")]


def chk_cert_validity(host: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> list[SubCheckResult]:
    import datetime

    from cryptography import x509

    cis_num = "WEB-03"
    expected = "유효기간 14일 이상 남고 신뢰된 CA 체인으로 검증됨"

    # 1) 만료일만 확인 (신뢰 체인 검증 끄고 접속 — 자체 서명이라도 만료일은 읽을 수 있어야 함).
    #    ssl.getpeercert()는 verify_mode=CERT_NONE이면 빈 dict를 반환하므로,
    #    DER 바이트를 cryptography로 직접 파싱해 신뢰 체인과 무관하게 notAfter를 읽는다.
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
    except Exception as e:  # noqa: BLE001
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR, "", expected,
                                f"TLS 연결 실패로 인증서 확인 불가: {e}")]

    if not der:
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.UNSUPPORTED, "", expected,
                                "인증서 바이트를 가져오지 못함")]

    not_after_str = None
    days_left = None
    try:
        parsed = x509.load_der_x509_certificate(der)
        not_after = parsed.not_valid_after_utc
        not_after_str = not_after.isoformat()
        days_left = (not_after - datetime.datetime.now(datetime.timezone.utc)).days
    except Exception:
        pass

    # 2) 신뢰 체인 검증은 별도로(시스템 CA 사용), 자체 서명이면 실패하는 게 정상
    trusted = False
    try:
        trust_ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with trust_ctx.wrap_socket(sock, server_hostname=host):
                trusted = True
    except ssl.SSLCertVerificationError:
        trusted = False
    except Exception:
        trusted = False

    current = f"notAfter={not_after_str} (남은 일수={days_left}), trusted_chain={trusted}"

    if days_left is None:
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR, current, expected,
                                "만료일 파싱 실패")]
    if days_left < 0:
        return [SubCheckResult(cis_num, Verdict.FAIL, None, current, expected, "인증서가 이미 만료됨")]
    if days_left < 14:
        return [SubCheckResult(cis_num, Verdict.FAIL, None, current, expected, f"만료까지 {days_left}일 — 임박")]
    if not trusted:
        # 자체 서명 실습 환경: 만료일은 정상이나 신뢰 체인은 아님 -> FAIL(신뢰 체인 조건 미충족)로 명확히 구분
        return [SubCheckResult(cis_num, Verdict.FAIL, None, current, expected,
                                "만료일은 정상이나 신뢰된 CA 체인으로 검증되지 않음(자체 서명 등)")]
    return [SubCheckResult(cis_num, Verdict.PASS, None, current, expected, "유효기간 충분, 신뢰 체인 검증 통과")]


def chk_hsts_header(host: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> list[SubCheckResult]:
    cis_num = "WEB-04"
    expected = "Strict-Transport-Security 존재, max-age>=15768000"
    try:
        resp = _get(f"https://{host}:{port}/", timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR, "", expected, f"HTTPS 요청 실패: {e}")]

    value = resp.headers.get("Strict-Transport-Security")
    if not value:
        return [SubCheckResult(cis_num, Verdict.FAIL, None, "없음", expected, "HSTS 헤더가 없음")]

    max_age = None
    for part in value.split(";"):
        part = part.strip()
        if part.lower().startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1])
            except ValueError:
                pass
    current = value
    if max_age is not None and max_age >= 15768000:
        return [SubCheckResult(cis_num, Verdict.PASS, None, current, expected, "HSTS max-age 충분")]
    return [SubCheckResult(cis_num, Verdict.FAIL, None, current, expected,
                            f"HSTS가 있으나 max-age가 부족하거나 파싱 불가(max_age={max_age})")]


def chk_x_content_type_options(host: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> list[SubCheckResult]:
    cis_num = "WEB-05"
    expected = "X-Content-Type-Options: nosniff"
    try:
        resp = _get(f"https://{host}:{port}/", timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR, "", expected, f"HTTPS 요청 실패: {e}")]

    value = resp.headers.get("X-Content-Type-Options", "")
    current = value or "없음"
    if value.strip().lower() == "nosniff":
        return [SubCheckResult(cis_num, Verdict.PASS, None, current, expected, "nosniff 설정됨")]
    return [SubCheckResult(cis_num, Verdict.FAIL, None, current, expected, "헤더 없음 또는 값이 nosniff가 아님")]


def chk_frame_protection(host: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> list[SubCheckResult]:
    cis_num = "WEB-06"
    expected = "X-Frame-Options: DENY/SAMEORIGIN 또는 CSP frame-ancestors"
    try:
        resp = _get(f"https://{host}:{port}/", timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR, "", expected, f"HTTPS 요청 실패: {e}")]

    xfo = resp.headers.get("X-Frame-Options", "")
    csp = resp.headers.get("Content-Security-Policy", "")
    current = f"X-Frame-Options={xfo or '없음'}; CSP={csp or '없음'}"

    if xfo.strip().upper() in ("DENY", "SAMEORIGIN"):
        return [SubCheckResult(cis_num, Verdict.PASS, None, current, expected, "X-Frame-Options로 보호됨")]
    if "frame-ancestors" in csp.lower():
        return [SubCheckResult(cis_num, Verdict.PASS, None, current, expected, "CSP frame-ancestors로 보호됨")]
    return [SubCheckResult(cis_num, Verdict.FAIL, None, current, expected, "클릭재킹 방어 헤더가 없음")]


def chk_cookie_attributes(host: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> list[SubCheckResult]:
    cis_num = "WEB-07"
    expected = "모든 Set-Cookie에 Secure, HttpOnly 포함"
    try:
        resp = _get(f"https://{host}:{port}/", timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR, "", expected, f"HTTPS 요청 실패: {e}")]

    cookies = resp.raw.headers.get_all("Set-Cookie") if resp.raw is not None else None
    if not cookies:
        single = resp.headers.get("Set-Cookie")
        cookies = [single] if single else []

    if not cookies:
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.NOT_APPLICABLE, "없음", expected,
                                "응답에 Set-Cookie가 없음 — 쿠키 미사용(안전이 증명된 것은 아님)")]

    missing = []
    for c in cookies:
        lower = c.lower()
        flags = []
        if "secure" not in lower:
            flags.append("Secure 없음")
        if "httponly" not in lower:
            flags.append("HttpOnly 없음")
        if flags:
            missing.append(f"{c.split(';')[0]}: {', '.join(flags)}")

    current = f"{len(cookies)}개 쿠키 중 {len(missing)}개 속성 미흡"
    if missing:
        return [SubCheckResult(cis_num, Verdict.FAIL, None, current, expected, "; ".join(missing))]
    return [SubCheckResult(cis_num, Verdict.PASS, None, current, expected, "모든 쿠키에 Secure/HttpOnly 설정됨")]


def chk_server_header_version(host: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> list[SubCheckResult]:
    cis_num = "WEB-08"
    expected = "Server 헤더 없음 또는 버전 미노출"
    try:
        resp = _get(f"https://{host}:{port}/", timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.ERROR, "", expected, f"HTTPS 요청 실패: {e}")]

    value = resp.headers.get("Server", "")
    current = value or "없음"
    if not value:
        return [SubCheckResult(cis_num, Verdict.PASS, None, current, expected, "Server 헤더 없음")]
    has_digit = any(ch.isdigit() for ch in value)
    has_slash = "/" in value
    if has_digit or has_slash:
        return [SubCheckResult(cis_num, Verdict.FAIL, None, current, expected, "버전 정보가 노출됨")]
    return [SubCheckResult(cis_num, Verdict.PASS, None, current, expected, "소프트웨어명만 노출(버전 없음)")]
