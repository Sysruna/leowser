# Sysruna / leowser

Playwright, 선택형 Tor 라우팅, PII 마스킹 및 안전한 A2UI 출력을 제공하는 프라이버시 우선 브라우저 에이전트(`:8000`)입니다.

[English README](./README.md) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt) · [서비스 매니페스트](./manifest/sysruna-service.json) · [쇼케이스](https://www.sysruna.com/oss/leowser?lang=ko)

## 핵심 기능
- 프라이버시 중심 Playwright 브라우저 자동화 어댑터
- 비전 예산 제어 및 3-스트라이크 `WAITING_HITL` 화면 해시 가드
- 격리 컨테이너 런타임 및 무토큰 플레이북 실행

## 빠른 시작
```bash
git clone https://github.com/Sysruna/leowser.git
```

## 생태계 호환성 및 라이선스
- **독립 실행 우선**: 다른 모듈 없이 단독으로 설치·실행·검증할 수 있습니다.
- **공통 계약**: Draft 2020-12 JSON Schema(`v0.2.2` 바이트 잠금) 및 RFC 9457 Problem Details 준수.
- **MSA 오케스트레이션**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon) 뒤에 표준 HTTP/MCP 인터페이스로 연결됩니다.
- **라이선스 및 기여**: `Apache-2.0` (`git commit -s` DCO 1.1 서명 필수). 보안 제보: [`SECURITY.md`](./SECURITY.md) / `space@sysruna.com`.
