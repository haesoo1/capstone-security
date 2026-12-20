# 공통 데이터 모델 및 판정 구조

## 1. 판정 상태 (Verdict)

사용자 노출용 3단계:
- `PASS` (안전)
- `FAIL` (취약)
- `REVIEW` (확인 필요)

`REVIEW`의 내부 원인 코드 (`review_reason`, DB에만 저장, 대시보드에서 사유 텍스트로 표시):
- `MANUAL` — CIS가 Manual로 분류했거나, 조직 정책에 따라 값이 달라 자동 판단이 불가능
- `ERROR` — 명령 실행 중 예외/타임아웃 등 처리되지 않은 오류
- `NOT_APPLICABLE` — 이 서버 역할/환경에 적용되지 않음 (예: IPv6 비활성 시 IPv6 관련 커널 파라미터)
- `PERMISSION_DENIED` — 권한 부족으로 조회 자체가 불가능 (root/sudo 필요한데 없음)
- `UNSUPPORTED` — 대상 OS/버전이 이 항목을 지원하지 않음 (예: nftables 전용 설정인데 대상이 ufw 사용)

## 2. 항목 정의 스키마 (server_items.json / web_items.json 공통)

```json
{
  "id": "SRV-ACC-01",
  "category": "계정·패스워드",
  "category_code": "account",
  "title_ko": "패스워드 최대 사용 기간",
  "risk": "상",
  "weight": 3,
  "cis_refs": [
    {"num": "5.4.1.1", "title": "Ensure password expiration is configured",
     "profile": "Level 1 - Server", "assessment": "Automated", "page": 643}
  ],
  "benchmark_version": "CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0",
  "extended_scope": false,
  "check_method": "local_command",
  "required_privilege": "root 또는 sudo (shadow 파일 읽기)",
  "applicability": "모든 로컬 계정 보유 Ubuntu 20.04 서버",
  "vulnerability_ko": "...",
  "remediation_ko": "...",
  "related_files": ["/etc/login.defs", "/etc/shadow"],
  "references": ["CIS PDF p.643-645"],
  "check_id": "chk_pass_max_days"
}
```

- `cis_refs`는 배열(N:M). 여러 CIS 번호를 하나의 자체 항목에 연결할 수 있다.
- `extended_scope`: 참조하는 CIS 항목 중 하나라도 Level 1 - Server가 아니면 `true`로 표시하고, `cis_refs[].profile`에 실제 프로파일을 명시한다.
- `check_id`: 허용 목록(allow-list)에 정의된 진단 함수 이름. 엔진은 이 ID로만 함수를 조회해서 실행하며, JSON 문자열을 직접 실행하지 않는다.
- `weight`, `risk`는 JSON에만 존재. 코드에는 가중치 합계를 하드코딩하지 않고 항상 런타임에 `sum(item.weight for item in items)`로 계산한다.

## 3. 묶음 항목 판정 규칙

하나의 자체 항목이 여러 CIS 하위 점검(sub-check)으로 구성된 경우:
1. 하위 점검 중 하나라도 `FAIL`이 명확히 확인되면 → 항목 전체 `FAIL`
2. `FAIL`은 없지만 하나라도 `REVIEW`(=판정 불가) 상태면 → 항목 전체 `REVIEW` (가장 우선순위 높은 reason 코드를 채택)
3. 모든 하위 점검이 `PASS`면 → 항목 전체 `PASS`

## 4. 점수 계산

```
안전가중치합 = sum(weight for item in items if verdict == PASS)
취약가중치합 = sum(weight for item in items if verdict == FAIL)
분모 = 안전가중치합 + 취약가중치합

점수 = (분모 == 0) ? None("N/A") : round(안전가중치합 / 분모 * 100, 1)
커버리지 = (안전개수 + 취약개수) / 적용대상개수 * 100
```

서버 점수와 웹 점수는 별도 계산, 절대 합산하지 않음.
대시보드/보고서 고정 문구: "이 점수는 CIS 공식 인증 점수가 아니라 본 프로젝트가 정의한 가중 준수 지표입니다."

## 5. 진단 결과 레코드 (DB 저장 단위)

```
scan_id, server_id, item_id, verdict, review_reason,
current_value, expected_value, reason_text,
checked_at, duration_ms, raw_output_truncated
```

- `raw_output_truncated`: 원문 전체가 아니라 판정에 필요한 최소 발췌만 저장 (민감정보·과도한 분량 방지).

## 6. 허용 명령 목록 원칙

- 진단 엔진은 `engine/checks/*.py`에 정의된 Python 함수만 호출한다.
- 각 함수 내부에서 실행하는 쉘 명령은 고정 문자열 + 안전하게 escape된 인자만 사용(`subprocess.run([...], shell=False)`).
- JSON의 `check_id`는 함수 레지스트리 조회 키일 뿐, 실행될 코드 자체가 아니다.
