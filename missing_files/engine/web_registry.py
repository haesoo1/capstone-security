"""웹 진단 check_id -> 함수 허용 목록 (engine/registry.py의 웹 버전)."""
from engine.checks import web

WEB_CHECK_REGISTRY = {
    "chk_http_to_https_redirect": web.chk_http_to_https_redirect,
    "chk_tls_old_versions": web.chk_tls_old_versions,
    "chk_cert_validity": web.chk_cert_validity,
    "chk_hsts_header": web.chk_hsts_header,
    "chk_x_content_type_options": web.chk_x_content_type_options,
    "chk_frame_protection": web.chk_frame_protection,
    "chk_cookie_attributes": web.chk_cookie_attributes,
    "chk_server_header_version": web.chk_server_header_version,
}


def get_web_check_function(check_id: str):
    fn = WEB_CHECK_REGISTRY.get(check_id)
    if fn is None:
        raise KeyError(f"허용 목록에 없는 check_id: {check_id}")
    return fn
