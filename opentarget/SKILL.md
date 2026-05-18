---
name: opentarget
description: Parallel target discovery — crackability scoring with native code priority + web framework & LLM agent hunting, Centralized MAS for collection
argument-hint: "[recent | ecosystem | keyword | patch-diff | dependency | native | web-framework | llm-agent | resume]"
level: 3
---

# opentarget v6 -- Target Discovery Pipeline

Goal: **깨지기 쉬운** 오픈소스 타겟을 **병렬 수집**으로 빠르게 찾아 shortlist 생성

v6 핵심 변경: 제보 창구 필수 + CVE 이력 1+ 필수. 미충족 시 Hard Drop.

v5 변경: 웹 프레임워크 + LLM 에이전트 프레임워크를 타겟 범위에 추가. 로직 버그 잠재력(LBP) 점수 도입.

<CoreInsight>
## 아키텍처 선택 근거

| Phase | 아키텍처 | 근거 |
|-------|---------|------|
| 후보 수집 (Phase 1) | **Centralized MAS (3 agents)** | 독립적 검색 경로, 병렬 분해 가능 (+80.8%) |
| 필터링/점수화 (Phase 2-3) | **SAS (직접)** | 판단 작업, MAS 시 오류 증폭 |
| Patch-diff (Phase 4) | **SAS 또는 2-agent** | 순차 의존 + 약간의 병렬 |
| 최종 선택 (Phase 5-6) | **SAS (직접)** | 판단 작업 |

수집은 넓게 빠르게 (MAS), 판단은 깊게 정확하게 (SAS).

## 두 가지 버그 클래스

| 클래스 | 타겟 유형 | 버그 종류 | 연구 방법 |
|--------|----------|----------|----------|
| **Crash-class** | C/C++, Rust unsafe, WASM | heap overflow, UAF, OOB | 퍼징 |
| **Logic-class** | 웹 프레임워크, LLM 에이전트 | RCE, SSRF, auth bypass, prompt injection → code exec, sandbox escape | 코드 리뷰 + PoC |

네이티브 코드가 ROI 최고지만, 로직 버그도 RCE급 임팩트 가능.
</CoreInsight>

<Rules>

## 규칙
1. **이 단계에서는 취약점 찾지 않는다.**
2. **타겟은 공격 가능해야 한다.** (외부 입력 존재 필수)
3. **기본 설정에서 reachable해야 한다.**
4. **최근 변화가 있어야 한다.** (patch/minor release)
5. **너무 크거나 너무 작은 프로젝트는 제외한다.**
6. **의심스러운 patch가 가장 강한 신호다.**
7. **시간 낭비 금지 -- 후보 20개 보고 안 나오면 방향 바꾼다.**
8. **1개 primary + 2개 backup.** backup은 점수만 기록.
9. **Time budget 초과 시 scope 변경.** 한 방향에 과투자 금지.
10. **Crackability > Interestingness.** 방어가 약해야 한다.
11. **네이티브 코드가 crash-class ROI 최고.** C/C++, Rust unsafe, WASM은 crash-class 버그를 허용.
12. **제보 창구가 명확해야 한다.** SECURITY.md, security email, GitHub Security Advisories 중 하나 이상 필수. 없으면 DROP.
13. **이전 CVE가 1개 이상 있어야 한다.** CVE 이력 없는 프로젝트는 취약점을 찾아도 CVE 발급이 안 될 수 있다. 기존 CVE = CVE 발급 경로가 검증된 타겟.
14. **수집은 병렬로, 판단은 직접.** 에이전트가 후보를 모으되 점수화/선택은 본체가 한다.
15. **로직 버그도 RCE급이면 유효.** 웹 프레임워크/LLM 에이전트의 SSRF, auth bypass, code exec, sandbox escape는 crash-class와 동등한 임팩트.
</Rules>

<AntiPatterns>

## 실패 패턴

### AP-1: 유명 프레임워크 본체를 타겟으로 잡지 않는다
Django, Express, Next.js, Rails -> 전담 보안팀 + 외부 리서처 집중 검토.
**수정**: 의존성 라이브러리를 타겟으로.
**예외**: 중소형 웹 프레임워크(Hono, Elysia, Litestar, Starlette 등)와 LLM 에이전트 프레임워크는 보안 리뷰가 부족하므로 유효한 타겟.

### AP-2: "인기 + 잘 관리됨"을 좋은 타겟으로 착각
"인기 + 잘 관리됨" = "이미 잘 방어됨".
**수정**: "인기 + 관리자 적음 + 보안 리뷰 없음"을 찾는다.

### AP-3: 순수 JS/Python 타겟에 과투자
메모리 안전 언어는 crash-class 버그 불가.

**수정**: C/C++, Rust unsafe, native addon 우선.

**예외**: 순수 JS/Python이라도 다음 경우 유효:
  - LLM 에이전트: tool execution, eval/exec 패턴, sandbox 구현 → RCE
  - 웹 프레임워크: SSTI, deserialization, SSRF, path traversal → RCE/데이터 유출
  - 핵심: **코드 실행 경로가 존재**하는가?

### AP-4: 최근 보안 강화를 긍정 신호로 착각
"최근 보안 강화" = "더 어려운 타겟".
**수정**: 최근 보안 강화는 감점.

### AP-5: 순차 수집으로 시간 낭비 (v3 문제)
에코시스템 하나씩 순서대로 검색 -> 2시간에 후보 15개.
**수정**: 3개 Worker가 동시에 다른 에코시스템/방향 검색 -> 2시간에 후보 40~60개.

### AP-6: 에이전트에게 타겟 선택을 위임
Independent 패턴으로 에이전트가 추천 -> 오류 증폭 17.2x -> 흥미롭지만 깨지지 않는 타겟.
**수정**: 에이전트는 수집만. 점수화와 선택은 본체가 직접.

### AP-7: LLM 에이전트 프레임워크를 "아직 미성숙"이라고 건너뜀
급성장 에코시스템 = 새 코드 폭증 + 보안 리뷰 부재 + 복잡한 trust boundary.
**수정**: LLM 에이전트 프레임워크는 지금이 최적 타이밍. 빠르게 변하므로 오래된 코드보다 최근 코드가 더 취약.

### AP-8: CVE 0개 프로젝트에 시간 투자
CVE 이력이 없는 프로젝트는 취약점을 찾아도 CVE 발급이 안 될 수 있다. CNA 등록이 안 되어 있거나, maintainer가 보안 보고서 처리 프로세스를 모르거나, 프로젝트 규모가 CVE 발급 기준에 미달할 수 있다.
**수정**: 이전 CVE 1개 이상 있는 프로젝트만 타겟. CVE 이력 = CVE 발급 경로가 검증된 타겟.

### AP-9: 제보 창구 없는 프로젝트에 시간 투자
SECURITY.md도 없고, security email도 없고, GitHub Advisories도 비활성인 프로젝트에 취약점을 찾아도 제보할 곳이 없다.
**수정**: Phase 2에서 제보 창구 확인. 없으면 Hard Drop. 취약점을 찾는 것보다 제보하는 것이 더 어려우면 안 된다.
</AntiPatterns>

<TargetPriority>
검색 우선순위 (ROI 높은 순):

### Tier 0 -- 최고 우선순위 (네이티브 코드 + 낮은 보안 리뷰)
1. **C/C++ 파서 라이브러리** -- 네트워크 입력을 C로 파싱
2. **Node.js native addons** -- C++ binding
3. **Rust unsafe blocks** -- unsafe 키워드가 있는 파서
4. **WASM modules** -- C/C++에서 컴파일된 WebAssembly

### Tier 0.5 -- 최고 우선순위 (로직 버그 + 코드 실행 경로)
5. **LLM 에이전트 프레임워크** -- tool execution, code interpreter, sandbox escape
6. **LLM 에이전트 도구/플러그인** -- MCP 서버, function calling 핸들러, RAG 파이프라인

### Tier 1 -- 고우선순위
7. **의존성 파서 라이브러리** -- 프레임워크 내부 파서
8. **단독 유지보수 라이브러리** -- 1-2명, downloads 높음
9. **중소형 웹 프레임워크** -- 전담 보안팀 없음, 빠르게 성장 중
10. **새 기능/최근 추가 모듈** -- 3개월 내, beta/experimental
11. **프로토콜 파서** -- MQTT, WebSocket, gRPC, Redis

### Tier 2 -- 표준
12. **archive/file handlers** -- zip, tar, image, pdf
13. **proxy/router middleware** -- standalone
14. **auth/session libraries** -- JWT, OAuth 독립
15. **upload handlers** -- multipart, streaming
16. **template engines** -- SSTI 가능성

### Tier 3 -- 후순위
17. **순수 JS/Python 파서** -- 로직 버그만 가능 (코드 실행 경로 없음)
18. **대형 프레임워크 본체** -- 충분한 깊이 보장 시만
</TargetPriority>

<Architecture>
## 병렬 수집 아키텍처

### Phase 1 -- Centralized MAS (Orchestrator + 3 Workers)

```
Orchestrator (본체, Opus):
  - Worker들에게 검색 방향 배정
  - 결과 중복 제거 + 통합 후보 목록 작성
  - 후보 품질 검증 (Worker가 보고한 것을 맹신하지 않음)

Worker 1 (Agent, Sonnet): 에코시스템 A 검색
  - 예: npm 의존성 트리 + native addon 탐색
  - GitHub search + npm registry

Worker 2 (Agent, Sonnet): 에코시스템 B 검색
  - 예: PyPI 의존성 + C extension 탐색
  - GitHub search + PyPI stats

Worker 3 (Agent, Sonnet): 최근 변경/패치 기반 검색
  - 최근 보안 커밋이 있는 프로젝트의 의존성
  - CVE DB에서 관련 라이브러리 추적
```

### Worker 프롬프트 템플릿
```
당신의 임무: [에코시스템/방향] 에서 취약점 연구 대상 후보를 수집하라.

검색 기준:
- 네트워크/파일 입력을 파싱하는 라이브러리
- 특히 C/C++ binding, Rust unsafe, native addon
- LLM 에이전트 프레임워크: tool execution, code interpreter, sandbox
- 웹 프레임워크: 중소형, 보안팀 없음, SSTI/SSRF/deserialization 가능
- maintainer 1-2명, 보안 리뷰 흔적 없음, downloads 높음
- 최근 3개월 내 변경이 있는 것

각 후보에 대해 기록:
  Project / Stars / 언어 / 네이티브 코드 여부 /
  타겟 카테고리 / 코드 실행 경로 /
  Maintainer 수 / Downloads / SECURITY.md / CI fuzzing /
  이전 CVE 수 / 최근 보안 강화

규칙:
- "이것이 좋은 타겟이다"라고 판단하지 마라. 정보만 수집하라.
- 최소 [N]개 후보를 수집하라.
- [시간] 내에 완료하라.
```
</Architecture>

<DependencyHunting>
## dependency 모드

### 방법
1. 대상 프레임워크의 의존성 트리 확인
2. **네이티브 코드 의존성 우선 추출**
3. 그 다음 파싱/처리 관련 순수 언어 라이브러리
4. 각 의존성: stars, maintainer 수, 보안 커밋, SECURITY.md, CI ASAN/fuzzing 여부

### 최적 타겟 프로필
```
+ 네이티브 코드 (C/C++ binding 또는 Rust unsafe)
+ 관리자 1-2명
+ Weekly downloads 높음 (10K+)
+ 제보 창구 있음 (SECURITY.md / security email / GitHub Advisories 중 1+)
+ CI에 fuzzing/ASAN 없음
+ 이전 CVE 1개 이상 (CVE 발급 경로 검증됨)
+ 퍼징 harness 30분 내 작성 가능

제외:
- 제보 창구 없음
- 이전 CVE 0개
```

### 예시
```
프레임워크     -> 네이티브 의존성 (최우선 타겟)
Next.js       -> sharp (libvips C), @next/swc (Rust)
Express       -> raw-body, content-type, qs
Fastify       -> find-my-way, fast-json-stringify
Django        -> Pillow (C), psycopg2 (C)
Rails         -> nokogiri (libxml2 C), puma (C)

LLM 프레임워크  -> 의존성/서브모듈
LangChain     -> langchain-community tools, output parsers
CrewAI        -> tool execution layer, memory store
LlamaIndex    -> node parsers, vector store connectors
```
</DependencyHunting>

<WebFrameworkHunting>
## web-framework 모드

### 왜 유효한가
- 중소형 웹 프레임워크: 전담 보안팀 없음, 빠르게 성장, 보안 리뷰 부재
- 대형 프레임워크도 새 기능/실험적 모듈은 취약
- 버그 클래스: SSTI, SSRF, path traversal, deserialization, auth bypass, prototype pollution

### 타겟 선별 기준
```
유효한 웹 프레임워크 타겟:
+ 전담 보안팀 없음 (maintainer 1~5명)
+ 빠르게 성장 중 (stars 1K~20K, 최근 6개월 급증)
+ 자체 라우터/파서/템플릿 엔진 구현
+ 보안 감사 이력 없음
+ 복잡한 미들웨어 체인 또는 플러그인 시스템

제외:
- Django, Express, Rails, Spring 등 대형 프레임워크 본체
- 단순 wrapper (Express 위에 얹은 것)
```

### 검색 방향
1. **Bun/Deno 에코시스템 프레임워크** -- Hono, Elysia, Fresh → 새 런타임 + 새 코드
2. **Python ASGI 프레임워크** -- Litestar, Starlette, Sanic → async 복잡성
3. **Rust 웹 프레임워크** -- Actix-web, Axum 플러그인/미들웨어 → unsafe 가능성
4. **Go 웹 프레임워크** -- Fiber, Echo, Chi → 자체 라우터 구현

### 주요 공격 표면
```
[] 라우터: path parameter 파싱, wildcard 처리, URL 정규화
[] 요청 파서: multipart, JSON, XML, form-urlencoded
[] 템플릿 엔진: SSTI (Server-Side Template Injection)
[] 미들웨어: CORS, CSRF, auth 체인 우회
[] 정적 파일 서빙: path traversal, symlink following
[] WebSocket: 핸들셰이크, 프레임 파싱, origin 검증
[] Proxy/redirect: SSRF, open redirect, header injection
```
</WebFrameworkHunting>

<LLMAgentHunting>
## llm-agent 모드

### 왜 최적 타이밍인가
- **폭발적 성장**: 2023~현재, 새 코드가 매주 추가
- **복잡한 trust boundary**: 사용자 입력 → LLM → 도구 실행 → 결과 반환
- **보안 리뷰 극히 부족**: 대부분 기능 우선 개발, 보안은 후순위
- **코드 실행 경로 내장**: code interpreter, shell 실행, 파일 I/O
- **Sandbox 미성숙**: 많은 프레임워크가 sandbox 없이 코드 실행

### 타겟 카테고리
```
1. LLM 에이전트 프레임워크 본체
   LangChain, CrewAI, AutoGen, LlamaIndex, Haystack,
   Semantic Kernel, Phidata, Agno, Mastra, Vercel AI SDK

2. 에이전트 도구/플러그인 생태계
   MCP 서버, LangChain tools, function calling 핸들러
   → 개별 도구는 maintainer 1명, 보안 리뷰 0

3. Code interpreter / Sandbox
   E2B, Open Interpreter, code-sandbox-mcp
   → sandbox escape = 즉시 RCE

4. RAG 파이프라인
   문서 파서, 벡터 DB 커넥터, retrieval chain
   → 악의적 문서 → prompt injection → tool 실행

5. 에이전트 오케스트레이션
   multi-agent 프레임워크, workflow 엔진
   → agent-to-agent 통신에서 trust boundary 혼란
```

### 핵심 공격 표면
```
[] Tool execution: 사용자 제어 입력이 shell/subprocess로 전달되는가?
[] Code interpreter: eval/exec 패턴, sandbox 구현 방식
[] File I/O: 에이전트가 파일 읽기/쓰기 시 path traversal
[] Prompt injection → action: LLM 출력이 검증 없이 도구 호출로 이어지는가?
[] Credential handling: API 키, 토큰이 에이전트 컨텍스트에 노출되는가?
[] Deserialization: 에이전트 상태 저장/복원 시 pickle, yaml.load 등
[] SSRF: 에이전트가 URL을 fetch하는 기능이 있는가?
[] Memory/RAG injection: 외부 문서가 에이전트 동작을 변경할 수 있는가?
```

### 최적 타겟 프로필
```
+ Tool execution 또는 code interpreter 기능 있음
+ Sandbox 없거나 자체 구현 (검증 안 된)
+ maintainer 1~3명
+ 빠르게 성장 중 (stars 1K+, 최근 3개월 활발)
+ 제보 창구 있음 (SECURITY.md / security email / GitHub Advisories 중 1+)
+ 이전 CVE 1개 이상
+ Python/TypeScript (코드 리뷰로 로직 버그 발견 가능)
```

### 검색 방법
1. GitHub `topic:llm-agent`, `topic:ai-agent`, `topic:mcp` 검색
2. awesome-llm-agents 류 목록에서 star 1K~10K 필터
3. PyPI/npm에서 `langchain-`, `llama-index-`, `crewai-` 접두사 패키지
4. MCP 서버 레지스트리에서 tool execution 기능 있는 서버
5. 최근 3개월 내 code interpreter/sandbox 관련 커밋이 있는 프로젝트
</LLMAgentHunting>

<NewCodeHunting>
## new-code 모드

### 방법
1. `git log --since="3 months ago" --stat` 로 최근 변경 확인
2. 새로 추가된 파일 우선
3. 새 feature/API (CHANGELOG "Added"/"New")
4. 실험적 기능 (experimental, beta, unstable)
</NewCodeHunting>

<SignalClassification>

### Strong Signals (+2)
- bounds check 신규 추가
- auth 조건 강화/변경
- parser state transition 변경
- length/size validation 추가
- path normalization 변경
- integer overflow 관련 수정
- memory allocation 패턴 변경
- dependency에서 보안 관련 bump
- **sandbox/isolation 로직 변경**
- **tool execution 권한 체크 추가**
- **eval/exec 호출 패턴 변경**

### Medium Signals (+1)
- 에러 핸들링 경로 변경
- 새 프로토콜/인코딩 지원 추가
- 비동기/동시성 로직 변경
- C/C++ malloc/free 패턴 변경
- **새 tool/plugin 인터페이스 추가**
- **LLM output 파싱 로직 변경**
- **URL fetch/redirect 로직 변경**

### Weak Signals (무시)
- refactor only
- logging/metrics
- style/formatting
- test-only
- docs

### Negative Signals (-1)
- 보안 관련 입력 검증 추가
- fuzzing infrastructure 추가
- SECURITY.md 신규 추가
- **sandbox 강화 / 격리 계층 추가**
- **tool execution allowlist 도입**
</SignalClassification>

<TimeBudget>
전체 파이프라인: **최대 2시간**

| Phase | 아키텍처 | 시간 | 초과 시 |
|-------|---------|------|---------|
| Phase 0 -- Scope | SAS | 5 min | 기본값 사용 |
| Phase 1 -- 병렬 수집 | **Centralized MAS (3)** | 30~45 min | 수집 중단 |
| Phase 2 -- 필터링 | SAS | 15 min | 남은 것 전부 점수화 |
| Phase 3 -- 점수화 | SAS | 20 min | Top 5만 |
| Phase 4 -- Patch-diff | SAS | 20 min | 신호 없으면 다음 |
| Phase 5 -- 구조 + 퍼징/PoC 가능성 | SAS | 15 min | 있는 정보로 확정 |
| Phase 6 -- 최종 선택 | SAS | 10 min | |

**v5 vs v6 변경:**
- v5: 제보 창구/CVE 이력 미고려, "보고 경로 없어도 타겟 유지"
- v6: 제보 창구 필수 + CVE 이력 1+ 필수 (CVE 발급 경로 검증), AP-8/AP-9 추가
</TimeBudget>

<Phases>

## Phase 0 -- Scope 결정 [SAS]

모드 선택:

| 모드 | 설명 |
|------|------|
| `recent` | 최근 업데이트 중심 |
| `ecosystem` | npm / PyPI / crates 특정 |
| `keyword` | parser, auth, upload 키워드 |
| `patch-diff` | patch 기반 hunting |
| `dependency` | 프레임워크 의존성 사냥 |
| `new-code` | 최근 3개월 내 추가 |
| `native` | C/C++/Rust 네이티브 코드 |
| `web-framework` | 중소형 웹 프레임워크 |
| `llm-agent` | LLM 에이전트/도구/sandbox |

기본값: `native + dependency + new-code`

**순수 JS/Python보다 네이티브 코드를 항상 우선. 단, LLM 에이전트와 웹 프레임워크는 코드 실행 경로가 있으면 동등 취급.**

### Worker 배정 전략
Scope에 따라 3개 Worker에게 검색 방향 배정:

```
dependency 모드 예시:
  Worker 1: npm 에코시스템 (Node.js 프레임워크 의존성)
  Worker 2: PyPI 에코시스템 (Python 프레임워크 의존성)
  Worker 3: crates.io + Go modules (Rust/Go 의존성)

native 모드 예시:
  Worker 1: Node.js native addon 검색 (C++ binding)
  Worker 2: Python C extension 검색 (cffi, ctypes, Cython)
  Worker 3: Rust unsafe + WASM module 검색

llm-agent 모드 예시:
  Worker 1: LLM 에이전트 프레임워크 (LangChain, CrewAI, AutoGen, Haystack 등)
  Worker 2: MCP 서버 + 에이전트 도구/플러그인 생태계
  Worker 3: Code interpreter + sandbox (E2B, Open Interpreter 등)

web-framework 모드 예시:
  Worker 1: Bun/Deno 에코시스템 (Hono, Elysia, Fresh 등)
  Worker 2: Python ASGI (Litestar, Starlette, Sanic 등)
  Worker 3: Go/Rust 웹 프레임워크 (Fiber, Echo, Actix 플러그인 등)

혼합 모드 (기본 추천):
  Worker 1: 네이티브 코드 (C/C++ 파서, native addon)
  Worker 2: LLM 에이전트 프레임워크 + 도구
  Worker 3: 중소형 웹 프레임워크 + 최근 변경 프로젝트
```

## Phase 1 -- 병렬 후보 수집 (40~60개) [Centralized MAS] 30~45min

### 3개 Worker 동시 실행
```
Agent(subagent_type="general-purpose", model="sonnet", run_in_background=true) x 3
```

각 Worker에게 전달:
1. 검색 방향 (에코시스템/모드)
2. 수집 기준 (TargetPriority 참조)
3. 후보당 기록 형식
4. **"판단하지 마라. 정보만 수집하라."**

Worker가 수집하는 정보:
```
Project:
Stars:
최근 업데이트:
패키지 여부:
외부 입력 존재:
구현 언어: [C|C++|Rust|Go|JS|Python|mixed]
네이티브 코드 비율: [0-100%]
타겟 카테고리: [native-parser|web-framework|llm-agent|llm-tool|code-interpreter|dependency|other]
코드 실행 경로: [있음(방식)|없음]
Maintainer 수:
Weekly downloads:
SECURITY.md: [있음|없음]
제보 창구: [SECURITY.md|security email|GitHub Advisories|bug bounty|없음]
CI fuzzing/ASAN: [있음|없음]
이전 CVE 수: (0이면 반드시 기록)
최근 보안 강화: [있음|없음]
```

### Orchestrator 역할 (본체)
- 3개 Worker 결과를 수집
- 중복 제거
- Worker가 보고한 정보를 **샘플 검증** (3~5개 spot check)
- 통합 후보 목록 작성

## Phase 2 -- 빠른 필터링 [SAS] 15min

**본체가 직접 판단한다.** 에이전트에게 위임하지 않는다.

### Hard Drop
- 외부 입력 없음
- CLI tool with local-only input
- test/demo only repo
- weekly downloads <100
- default에서 사용 안 되는 기능
- maintainer 없음 (abandoned)
- 패키지 배포 없음
- **제보 창구 없음** (SECURITY.md 없음 + security email 없음 + GitHub Advisories 비활성)
- **이전 CVE 0개** (CVE 발급 경로 미검증)

### Deprioritize
- 전담 보안팀 3명 이상
- 최근 6개월 보안 강화 커밋 3개 이상
- CI에 fuzzing/ASAN 이미 구성
- 이전 CVE 3개 이상
- 순수 JS/Python **이면서** 코드 실행 경로도 없는 타겟

-> 최소 50% 제거

## Phase 3 -- 점수화 [SAS] 20min

각 항목 0~5점:

| 항목 | 가중치 | 설명 |
|------|--------|------|
| Attack Surface | x2 | 외부 입력 다양성 |
| **Native Code Ratio** | **x3** | C/C++/unsafe Rust 비율 |
| **Security Review Gap** | **x3** | 보안 리뷰 부재 |
| **Crackability** | **x3** | 퍼징/PoC 가능 + 관리자 부재 + 방어 부재 |
| **Logic Bug Potential** | **x2** | 코드 실행 경로, trust boundary 복잡도 |
| Recent Change | x1 | 최근 변경 (보안 강화 제외) |
| Reachability | x2 | default config 도달 가능성 |
| Research Cost | x1 | 환경 구성 난이도 |
| **Recent Security Hardening** | **x(-2)** | 최근 보안 강화 = 감점 |

**Total = AS*2 + NCR*3 + SRG*3 + Crack*3 + LBP*2 + RC*1 + Reach*2 + Cost*1 + RSH*(-2)**

### Native Code Ratio
- 0: 순수 JS/Python/Ruby
- 1: 순수 Go (메모리 안전, bounds checking)
- 2: mixed -- Python/JS with C extensions (일부)
- 3: WASM module 또는 Node.js native addon
- 4: Rust with unsafe blocks
- 5: 순수 C/C++

### Logic Bug Potential (v5 신규)
- 0: 단순 유틸리티, 코드 실행 경로 없음
- 1: 기본 요청/응답 처리, 단순 CRUD
- 2: 복잡한 라우팅/미들웨어 체인, auth 로직
- 3: 템플릿 엔진, deserialization, URL fetch 기능
- 4: subprocess/shell 실행, 파일 I/O, plugin 동적 로드
- 5: LLM tool execution, code interpreter, eval/exec 패턴, sandbox 구현

**참고**: NCR이 높으면 LBP는 보통 낮고, 그 반대도 성립. 두 점수가 상호 보완하여 네이티브 타겟과 로직 타겟을 공정하게 비교.

### Security Review Gap
- 0: 전담 보안팀, 정기 감사, bug bounty
- 1: SECURITY.md + 보안 대응 이력
- 2: 보안 정책 있으나 전담 인원 없음
- 3: 보안 문서/이력 희박
- 4: maintainer 1-2명, 보안 리뷰 없음
- 5: 사실상 무관리, downstream 영향 큼

### Crackability
- 0: bug bounty + fuzzing CI + 전담팀 + 다수 CVE
- 1: SECURITY.md + 활발한 보안 대응
- 2: 보안 정책 있으나 fuzzing 없음
- 3: 보안 리뷰 없음 + 단순 입력 포맷 + 제보 창구 있음
- 4: 관리자 1명 + 보안 리뷰 없음 + 퍼징/PoC 30분 + 제보 창구 있음 + CVE 이력 있음
- 5: 관리자 1명 + 네이티브 코드/코드 실행 경로 + 단순 입력 + 제보 창구 있음 + CVE 이력 있음

**주의**: 제보 창구 없음 OR CVE 0개이면 Crackability 최대 2 (깨도 CVE 발급 안 됨 = 무의미)

### Recent Security Hardening (감점)
- 0: 최근 보안 변경 없음
- 1: 보안 dependency bump
- 2: 입력 검증 1~2건
- 3: 보안 기능 추가
- 4: SECURITY.md + fuzzing CI 추가
- 5: 대규모 보안 개편

기준:
- **55+** -> 강력 추천
- **38~54** -> 후보
- **<38** -> DROP

### 점수 예시

```
C/C++ 파서 (네이티브):
  AS=4*2 + NCR=5*3 + SRG=4*3 + Crack=4*3 + LBP=1*2 + RC=3*1 + Reach=4*2 + Cost=4*1 + RSH=0*(-2)
  = 8 + 15 + 12 + 12 + 2 + 3 + 8 + 4 + 0 = 64 ✓ 강력 추천

LLM 에이전트 (로직):
  AS=5*2 + NCR=0*3 + SRG=5*3 + Crack=4*3 + LBP=5*2 + RC=4*1 + Reach=4*2 + Cost=4*1 + RSH=0*(-2)
  = 10 + 0 + 15 + 12 + 10 + 4 + 8 + 4 + 0 = 63 ✓ 강력 추천

중소형 웹 프레임워크:
  AS=4*2 + NCR=0*3 + SRG=4*3 + Crack=3*3 + LBP=3*2 + RC=3*1 + Reach=4*2 + Cost=4*1 + RSH=0*(-2)
  = 8 + 0 + 12 + 9 + 6 + 3 + 8 + 4 + 0 = 50 ✓ 후보
```

## Phase 4 -- Patch-Diff 분석 [SAS] 20min

키워드: `fix`, `security`, `validate`, `bounds`, `escape`, `auth`, `parser`, `overflow`, `traversal`, `symlink`, `sandbox`, `eval`, `exec`, `injection`, `ssrf`

SignalClassification 기준 분류. Negative signal 많으면 감점.

## Phase 5 -- 구조 + 퍼징/PoC 가능성 [SAS] 15min

Top 후보만 확인:

### 기본 구조
- 입력 지점, default 동작, parser 위치, auth 전/후

### 네이티브 타겟: 퍼징 가능성 (필수)
```
[] 퍼징 harness 30분 내 작성 가능?
  - 순수 함수? 네트워크/DB 의존 없이?
  - seed corpus 추출 가능?

[] Differential oracle 존재?
  - 참조 구현? 비교 기준?

[] 기존 퍼징 없음?
  - CI fuzzing 없음? oss-fuzz 미등록?
```

### 웹/LLM 타겟: PoC 가능성 (필수)
```
[] PoC 30분 내 작성 가능?
  - 로컬 환경에서 재현 가능?
  - Docker 한 줄로 실행 가능?

[] 코드 실행 경로 확인?
  - eval/exec/subprocess 직접 도달?
  - sandbox 우회 가능성?

[] Trust boundary 명확?
  - 사용자 입력 → LLM → tool 실행 경로?
  - 입력 검증 부재 지점?
```

출력:
```
Target:
왜 이 타겟인가:
타겟 카테고리: [native|web-framework|llm-agent]
구현 언어:
네이티브 코드:
코드 실행 경로:
퍼징 harness / PoC 가능:
Differential oracle / 공격 벡터:
기존 퍼징 / 기존 보안 리뷰 여부:
```

## Phase 6 -- 최종 선택 [SAS] 10min

### 단일 타겟 집중
- openresearch에는 **1개 타겟만** 보낸다
- 2개는 backup 점수만 유지

### Shortlist

| Rank | Project | 카테고리 | 언어 | 퍼징/PoC 가능 | Crackability | LBP | 총점 |
|------|---------|---------|------|-------------|-------------|-----|------|
| 1 | | | | | | | |
| 2 (백업) | | | | | | | |
| 3 (백업) | | | | | | | |

### Recommended Target

```
Project:
Repo:
Package:
Version:
타겟 카테고리: [native|web-framework|llm-agent]
구현 언어:
네이티브 코드 경로:
코드 실행 경로:
Entry Point:
First Target File:
Why (crackability):
연구 방법: [fuzzing|code-review|PoC]
퍼징 harness / PoC 전략:
Differential oracle / 공격 벡터:
```

### openresearch 넘기기

```
Target:
Entry surface:
Parser location / Attack vector:
Implementation language:
Native code: [yes/no, 위치]
Code execution path: [yes/no, 방식]
Target category: [native|web-framework|llm-agent]

Research strategy (Phase 1 Worker 배정):
  -- 네이티브 타겟:
  Worker 1 (Spec boundary): [전략]
  Worker 2 (Encoding/State): [전략]
  Worker 3 (Differential): [참조 구현]
  -- 웹/LLM 타겟:
  Worker 1 (Input validation): [입력 검증 우회 전략]
  Worker 2 (Trust boundary): [trust boundary 분석]
  Worker 3 (Code execution): [코드 실행 경로 탐색]

Seed corpus / PoC template: [위치]
Expected bug class:
Why crackable NOW:
  - security review gap:
  - no prior fuzzing/review:
  - lone maintainer:
```

</Phases>

<StopConditions>
- 후보 20개 봤는데 점수 38 이상 없음 -> 방향 변경
- patch-diff에서 strong signal 없음 -> 다른 프로젝트
- reachable input 없음 -> 즉시 DROP
- Phase별 time budget 초과 -> 있는 것으로 진행
- 전체 2시간 초과 -> scope 변경
- 네이티브 코드 타겟 없음 -> llm-agent 또는 web-framework 모드로 전환
- 모든 후보가 최근 보안 강화 -> 다른 에코시스템으로
- shortlist 1개 이상 -> openresearch로 전달
- **모든 top 후보의 제보 창구 없음 OR CVE 0개 -> 검색 방향 변경**
</StopConditions>

<Summary>
**v5 핵심: 네이티브 + 웹 프레임워크 + LLM 에이전트 3축 탐색.**

v4 -> v5 변경:
- 타겟 범위 확장: 중소형 웹 프레임워크, LLM 에이전트 프레임워크/도구 추가
- Logic Bug Potential (LBP) 점수 도입: 코드 실행 경로 기반 평가
- 두 가지 버그 클래스 인정: crash-class (퍼징) + logic-class (코드 리뷰/PoC)
- AP-1/AP-3 예외 추가: 보안 리뷰 부재한 중소형 프레임워크와 LLM 에코시스템은 유효
- Worker 배정: llm-agent, web-framework 모드 추가
- Phase 5: PoC 가능성 평가 추가 (네이티브의 퍼징과 병렬)

Crackability = (네이티브 코드 OR 코드 실행 경로) + 관리자 부재 + 보안 리뷰 없음 + 퍼징/PoC 가능.
최근 보안 강화 = 감점.
**제보 창구 필수** + **CVE 이력 1+ 필수** (CVE 발급 경로 검증).
1개 타겟 깊게, 나머지는 백업 점수만.
2시간 내 완료.
</Summary>
