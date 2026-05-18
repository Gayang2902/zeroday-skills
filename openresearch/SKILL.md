---
name: openresearch
description: Zero-day hunting pipeline — hybrid phase architecture, parallel fuzzing, SAS deep analysis, bypass-before-drop
argument-hint: "[target-query | resume]"
level: 4
---

# openresearch v4 — Zero-Day Hunting Pipeline

Hybrid Phase Architecture: 과제 특성에 따라 병렬 MAS와 단독 SAS를 전환한다.
**Parallel Fuzz → Anomaly Triage → SAS Deep Read → Parallel Bypass → Cross-Verify → Report**

<CoreInsight>

## 아키텍처 선택 근거 (Multi-Agent Scaling 연구 기반)

| 과제 특성 | 최적 아키텍처 | 근거 |
|----------|-------------|------|
| 퍼징 (병렬 분해 가능) | **Centralized MAS (3 agents)** | Finance Agent 패턴: +80.8% |
| 코드 분석 (순차 의존) | **SAS (Opus 단독)** | PlanCraft 패턴: MAS 시 -70% |
| Bypass 시도 (병렬 분해 가능) | **Centralized MAS (3 agents)** | 독립 경로 동시 탐색 |
| Cross-verification | **Decentralized (CCG)** | BrowseComp 패턴: +9.2% |

핵심 수치:
- 에이전트 3~4명 최적, 5명+ 오버헤드 급증 ("4명의 법칙")
- Independent 패턴의 오류 증폭 17.2× → **반드시 Centralized로** (Orchestrator가 검증)
- 저능력 Orchestrator + 고능력 Worker = 31% 우수 → **Sonnet 조율 + Opus 분석**
- SAS baseline 45%+ 시 MAS 무의미 → **코드 분석은 이미 단일 Opus가 잘 함 = SAS 유지**
</CoreInsight>

<Rules>

## 규칙

1. **Code defect != vulnerability.** Only defects crossing allocation or security boundary matter.
2. **Production-only truth.** 패키지 매니저 설치 바이너리에서 재현 필수. ASAN은 보조.
3. **Observable impact required.** Crash / leak / corruption / auth bypass 중 하나 필수.
4. **Anomaly-first.** 예상 밖 동작을 먼저 찾는다. "무엇이 잘못될 수 있나"가 아니라 "무엇이 실제로 이상한가".
5. **Bypass-before-drop.** 방어에 막히면 즉시 DROP하지 않는다. 병렬 3-agent bypass 후 판단.
6. **Conservative severity.** 이론 최대치가 아니라 실제 동작 기준으로 평가.
7. **Default-config realism.** 기본 설정에서 도달 불가하면 우선순위 낮음.
8. **Duplicates early, often.** CVE/patch/issue 중복을 지속적으로 확인.
9. **Know when to stop.** No impact -> "code quality issue". Don't inflate.
10. **의도된 동작은 취약점이 아니다.** 문서화된 동작이면 misconfiguration.
11. **Phase에 맞는 아키텍처를 쓴다.** 병렬 가능 = Centralized MAS. 순차 의존 = SAS. 섞지 않는다.
12. **Understand before judging.** 버그를 완전히 이해하기 전에 임팩트를 평가하지 않는다.
13. **Drop rate는 목표가 아니다.** Finding을 죽이는 것이 아니라 살리는 것이 목표.
14. **에이전트에게 finding 판단을 위임하지 않는다.** 에이전트는 퍼징 실행, bypass 시도 등 기계적 작업만. 판단은 Orchestrator(본체)가.
15. **호스트를 죽이지 않는다.** 퍼징의 목표는 타겟의 결함 발견이지 자기 컴퓨터의 OOM이 아니다. ResourceSafety를 반드시 준수한다.
</Rules>

<AntiPatterns>

## 실패 패턴

### AP-1: Independent 패턴으로 에이전트 위임 (v2 실패)
에이전트 3개가 독립적으로 finding 탐색 -> 오류 증폭 17.2x -> 95%+ FP.
**수정**: 에이전트에게 finding 탐색을 맡기지 않는다. 에이전트는 **Centralized 패턴으로 퍼징/bypass 실행만**. Orchestrator가 결과를 검증.

### AP-2: 전면 SAS로 도피 (v3 과잉반응)
v2 실패 후 "에이전트 위임 금지" -> 퍼징도 순차 수동 -> 처리량 1/3.
**수정**: **병렬 가능한 Phase에서는 Centralized MAS를 적극 사용.** SAS는 코드 분석에만.

### AP-3: 넓게 보고 깊게 안 봄
3개 타겟 x 다수 finding = 어느 것도 깊게 못 팜.
**수정**: 1개 타겟, 1개 파서에 집중.

### AP-4: 알려진 버그 클래스 체크리스트 의존
maintainer가 이미 확인한 것을 반복.
**수정**: 퍼징과 differential testing으로 예상 밖 동작을 먼저 발견.

### AP-5: 1회 방어 확인 -> 순차 bypass -> 시간 낭비
방어 확인 후 순차적으로 우회 시도 = 시간 낭비.
**수정**: 방어 확인 시 **3개 에이전트가 동시에 다른 bypass 경로 시도** (Centralized 병렬).

### AP-6: "So What?" 조기 적용
버그를 이해하기 전에 임팩트 평가 -> exploration 조기 사망.
**수정**: "So What?"는 Phase 5에서만.

### AP-7: 동질적 모델 배치
모든 작업에 Opus -> 비용 높고 처리량 낮음.
**수정**: Orchestrator/Worker = Sonnet. Deep analysis = Opus. 31% 효율 개선.

### AP-8: 퍼징 프로세스 무제한 동시 실행 (v4 OOM 사고)
Worker 3개가 각각 run_in_background로 퍼저를 여러 개 동시 실행 + 메인도 별도 퍼징 → ~10 프로세스 동시 → 호스트 OOM.
**수정**: Worker당 동시 퍼징 1개. 메인은 퍼징 미실행. mem_guard.py 래퍼 필수. ResourceSafety 섹션 참조.

### AP-9: macOS에서 RLIMIT 기반 메모리 가드 의존 (v4 OOM 재발)
RLIMIT_RSS/RLIMIT_AS가 macOS에서 강제되지 않아, 메모리 가드가 NO-OP → 퍼징 프로세스가 무제한 메모리 사용 → 4세션 연속 OOM.
**수정**: rlimit 대신 subprocess + RSS 폴링 감시(mem_guard.py). hypothesis database=None으로 상태 누적 차단.
</AntiPatterns>

<Architecture>

## Phase별 아키텍처 맵

```
Phase 0 (Setup)        → SAS (직접)         ← 단순 작업, MAS 불필요
Phase 1 (Fuzzing)      → Centralized MAS    ← 병렬 분해 가능, +80.8% 기대
Phase 2 (Triage)       → SAS (직접)         ← 판단 작업, MAS 시 오류 증폭
Phase 3 (Code Read)    → SAS (Opus)         ← 순차 의존, MAS 시 -70%
Phase 4 (Bypass)       → Centralized MAS    ← 독립 경로, 병렬 분해 가능
Phase 5 (Verify)       → Decentralized CCG  ← 다중 관점, +9.2% 기대
Phase 6 (Report)       → SAS (직접)         ← 단순 작업
```

### 에이전트 구성 (4명의 법칙 준수)

**Phase 1 — Fuzzing Centralized (Orchestrator + 3 Workers)**
```
Orchestrator (본체, Opus):
  - anomaly 수집 + 중복 제거 + triage
  - Worker 결과를 검증 (Independent 패턴 방지)
  - **퍼징은 Worker에게만 위임. Orchestrator가 직접 퍼징 스크립트를 실행하지 않는다.**

Worker 1 (Agent, Sonnet): Spec boundary + off-by-one 퍼징
  - 경계값, 최대/최소 길이, empty/null, oversized
  - hypothesis @given(st.binary()) 기반

Worker 2 (Agent, Sonnet): Encoding + state confusion 퍼징
  - UTF-8/Latin-1 혼합, double encoding, invalid encoding
  - 순서 변경, 중복, 누락, 상태 전이

Worker 3 (Agent, Sonnet): Differential testing
  - target vs reference 구현 비교
  - 동일 입력 -> 다른 결과 수집
```

**Phase 4 — Bypass Centralized (Orchestrator + 3 Workers)**
```
Orchestrator (본체, Opus):
  - bypass 결과 종합 + 판단
  - 하나라도 성공 시 즉시 Phase 5로

Worker 1 (Agent, Sonnet): 인코딩/디코딩 우회
  - double encoding, mixed encoding, parser quirk

Worker 2 (Agent, Sonnet): 다른 공격면 우회
  - header -> body, log, filename, DB

Worker 3 (Agent, Sonnet): 다른 런타임/환경
  - uvicorn -> gunicorn/hypercorn/daphne
  - Node.js -> Bun -> Deno
```

**Phase 5 — CCG Decentralized (high-confidence finding에만)**
```
Claude (본체):  finding + context 전달
Codex (codex:codex-rescue): 독립적 코드 리딩 + 데이터 흐름 추적
Gemini 또는 추가 검증: 독립적 검증
→ 다수결이 아닌 "반대 의견이 있으면 조사" 방식
```
</Architecture>

<TimeAllocation>

## 시간 배분

```
Phase 0 (타겟 설정):              5%   ← SAS, 직접
Phase 1 (병렬 퍼징):             35%   ← Centralized MAS, 3 workers 동시
Phase 2 (anomaly triage):        10%   ← SAS, 직접 판단
Phase 3 (코드 읽기):             20%   ← SAS, Opus 단독
Phase 4 (병렬 bypass):           15%   ← Centralized MAS, 3 workers 동시
Phase 5 (CCG cross-verify):       5%   ← Decentralized, high-confidence만
Phase 6 (보고서):                 10%
```

**처리량 비교:**
- v3 (전면 SAS): 퍼징 1개씩 순차, bypass 1개씩 순차
- v4 (Hybrid): 퍼징 3개 동시, bypass 3개 동시 → **퍼징/bypass 처리량 ~3배**
- v4에서 SAS 유지: 코드 분석, triage, 판단 → **품질 유지**
</TimeAllocation>

<Phases>

## Phase 0 -- Target Setup (5%) [SAS]
opentarget에서 받은 타겟을 clone하고 환경 구성.

- `git clone` + 의존성 설치
- 테스트 실행하여 빌드 확인
- 핵심 파서/핸들러 파일 1~2개 식별
- 퍼징 harness 작성 가능 여부 확인
- **참조 구현 식별** (differential testing용)

**1개 타겟에만 집중한다.** 이 Phase에서 5분 이상 걸리면 타겟 변경 고려.

## Phase 1 -- Parallel Fuzzing (35%) [Centralized MAS]

**3개 Worker를 동시에 실행한다.** Orchestrator(본체)가 결과를 수집.

### Worker 배치

**Worker 1: Spec Boundary Fuzzing** (Agent, Sonnet)
```
임무: 타겟 파서에 경계값 입력을 대량 투입
도구: hypothesis @given(st.binary()) + 커스텀 전략
초점:
  - 최대/최소 길이
  - empty/null/whitespace-only
  - off-by-one (경계값 +/-1)
  - oversized (>64KB, >1MB, >16MB)
  - 반복/중첩 (깊이 100+)
출력: crash, hang, exception, unexpected output 목록
```

**Worker 2: Encoding & State Confusion** (Agent, Sonnet)
```
임무: 인코딩 혼합과 상태 전이 edge case
도구: 커스텀 스크립트 + jsfuzz/atheris
초점:
  - UTF-8/Latin-1/ASCII 혼합
  - double encoding, invalid encoding
  - 순서 변경, 중복 파라미터, 누락 필드
  - 청크 경계에서의 상태 지속성
  - null byte injection
출력: anomaly 목록 + 재현 입력
```

**Worker 3: Differential Testing** (Agent, Sonnet)
```
임무: target vs reference 구현 비교
도구: 커스텀 비교 스크립트
초점:
  - 동일 입력 -> 다른 파싱 결과
  - target만 수락 / reference만 수락
  - target만 crash/hang
  - 해당 프로토콜의 RFC SHOULD vs MUST vs MAY 경계
출력: 차이 목록 + 입력 + 양쪽 결과
```

### Orchestrator 역할 (본체)
- 3개 Worker를 **Agent tool로 동시 실행** (parallel tool calls)
- 결과 수집 후 **중복 제거** + **분류** (Critical/Interesting/Low)
- Worker가 보고한 anomaly를 **직접 재현** (Independent 패턴 방지)
- Worker 결과를 맹신하지 않는다 — 재현 안 되면 DROP

### Worker 실행 방법
```
Agent(subagent_type="general-purpose", model="sonnet", run_in_background=true) x 3
```
각 Worker에게 전달:
1. 타겟 파서 위치 + API
2. 퍼징 전략 (위 임무 설명)
3. seed corpus 위치
4. 출력 형식 (anomaly 목록)
5. **"finding 판단은 하지 마라. anomaly만 보고하라."** ← 핵심
6. **리소스 제약 (ResourceSafety 섹션 전문 포함)** ← OOM 방지 필수

## Phase 2 -- Anomaly Triage (10%) [SAS]

**Orchestrator(본체)가 직접 판단한다.** 에이전트에게 위임하지 않는다.

### 2A. Anomaly 분류

```
Critical (즉시 Phase 3):
  - Crash / segfault / unhandled exception
  - Hang (무한 루프 가능성)
  - 메모리 사용량 급증
  - Differential: target만 다른 결과 + 보안 관련

Interesting (Phase 3 후순위):
  - 예상 밖 출력 (파싱 결과가 직관과 다름)
  - 경고/에러 로그 발생
  - 특이한 성능 특성

Low (기록만):
  - 정상적 에러 처리
  - 알려진 제한사항
```

**Critical과 Interesting만 Phase 3로.**

### 2B. 조기 거절 필터 (명백한 FP만 — 3개)

Phase 3 진입 전, 코드 읽기 없이도 판단 가능한 **명백한 FP만** 제거한다.
bypass-before-drop 원칙을 위반하지 않도록 의심스러우면 통과시킨다.

| # | 필터 | 거절 조건 |
|---|------|----------|
| EF-1 | **중복** | 동일 파일/함수가 기존 CVE DB, 이전 finding, 또는 이번 세션 내 보고에 이미 존재 |
| EF-2 | **자기 영향만** | 공격자가 자신의 리소스에만 영향. 피해자 없음. (CI 자기 작업 내 명령 실행 포함) |
| EF-3 | **공개는 공개** | 대상 데이터가 이미 합법적 경로로 공개 접근 가능 |

**나머지 필터(인프라 차단, DoS 증폭, feature flag 등)는 Phase 5로 연기.**
이유: 코드를 읽기 전에 "인프라가 차단한다"고 판단하면 bypass 기회를 놓친다.

## Phase 3 -- Code Reading (20%) [SAS, Opus]

**순차 의존성이 높은 작업 -- 반드시 SAS.** MAS 적용 시 -70% 성능 저하 (PlanCraft 패턴).

Phase 1~2에서 발견한 anomaly를 이해하기 위해 코드를 읽는다.
목적 없이 코드를 읽지 않는다.

### 3A. Anomaly 기반 코드 읽기 (주 경로)
1. Anomaly를 재현하는 최소 입력을 만든다
2. 해당 입력이 파서를 통과하는 경로를 **한 줄씩** 추적
3. "왜 이 동작이 발생하는가?"를 이해할 때까지 추적
4. 버그인지 의도된 동작인지 판단 (git blame + 커밋 메시지 확인)

### 3B. 패턴 기반 코드 읽기 (보조 경로)

anomaly가 부족하거나 Phase 1 퍼징이 dead-end일 때, **defect class 패턴 라이브러리**로
타겟의 공격 면을 체계적으로 스캔한다.

**참조**: `~/.claude/skills/mds/hunting-patterns.md` (DC-01 ~ DC-22)

**적용 순서** (타겟 특성에 따라):
1. 모든 웹 앱: DC-05 (unscoped lookup), DC-07 (missing auth), DC-08 (multi-surface gap)
2. 권한 모델 존재: DC-18 (read-for-write), DC-19 (scope mismatch)
3. 파서 존재: DC-15 (unbounded recursion), DC-17 (missing body limit)
4. Import/export: DC-04 (builder injection)
5. 캐시/렌더링: DC-02 (context leak), DC-14 (cross-context)
6. AI/LLM 통합: DC-11 (token scope), DC-12 (trusted claims), DC-13 (SSTI/prompt injection)

**주의**: 패턴 매칭은 anomaly 탐색의 보조 수단이다.
grep seed 적중 → 반드시 source→sink 전체 체인을 추적 → guard gap 확인.
grep 결과만으로 finding을 보고하지 않는다 (AP-4 교훈 유지).

**변종 헌팅**: 하나의 DC에서 finding이 나오면, 같은 코드베이스의 형제 컴포넌트에서
동일 패턴을 반복 검색한다. git blame으로 동일 개발자의 다른 코드도 검사한다.

### 주의사항
- **에이전트에게 위임하지 않는다.** 직접 Read/Grep로 추적.
- 3A가 항상 우선. 3B는 3A가 부족할 때 보조.
- "여기서 뭐가 잘못될 수 있나?"가 아니라 "여기서 실제로 뭐가 잘못됐나?"를 묻는다.

## Phase 4 -- Parallel Bypass (15%) [Centralized MAS]

방어에 막혔을 때 **3개 Worker가 동시에 다른 bypass 경로를 시도한다.**
v3에서는 순차 3-strike였으나 v4에서는 **병렬 3-strike**.

### Worker 배치

**Worker 1: 방어 자체 우회** (Agent, Sonnet)
```
임무: 방어 메커니즘의 구현 결함 탐색
초점:
  - 인코딩/디코딩 차이 이용
  - 파서 quirk으로 방어 조건 회피
  - 시간차/race condition
출력: bypass 성공/실패 + 시도 내역
```

**Worker 2: 다른 공격면** (Agent, Sonnet)
```
임무: 동일 버그의 다른 exploitation 경로 탐색
초점:
  - header -> body, log, filename, DB
  - 다른 컴포넌트 경유
  - 다른 API endpoint
출력: bypass 성공/실패 + 시도 내역
```

**Worker 3: 다른 런타임/환경** (Agent, Sonnet)
```
임무: 다른 런타임에서 동일 exploit 시도
초점:
  - Python: uvicorn(httptools) -> uvicorn(h11) -> gunicorn -> hypercorn -> daphne
  - Node.js: node -> bun -> deno
  - OS: Linux -> macOS -> Windows
출력: 런타임별 결과 + 방어 차이
```

### Orchestrator 역할
- 3개 Worker를 **동시 실행** (Agent tool parallel)
- **하나라도 bypass 성공** -> 즉시 Phase 5로
- **전부 실패** -> DOWNGRADE (DROP이 아님)
  - finding을 "Blocked" 상태로 기록
  - 시도한 bypass를 모두 기록

## Phase 5 -- Impact + Cross-Verification (5%) [Decentralized CCG]

**여기서 처음으로 "So What?"을 묻는다.** Phase 1~4에서는 묻지 않는다.

### 5A. 심층 거절 필터 (9개 — bypass 후 적용)

Phase 2의 조기 필터를 통과하고, Phase 3~4를 거친 finding에 대해서만 적용.
이 시점에서는 코드를 읽었고 bypass를 시도했으므로 정보에 기반한 판단이 가능하다.

| # | 필터 | 거절 조건 |
|---|------|----------|
| LF-1 | **구성 vs 보안** | 우회된 검사가 인증/인가가 아니라 설정/활성화를 게이팅. 보안 경계와 구성 경계 구분. |
| LF-2 | **Feature flag 환상** | SaaS에서 활성화 확인 안 된 flag에 의존. default:off인 flag는 단계적 롤아웃이지 보안 미적용이 아님. |
| LF-3 | **인프라가 차단** | JWT, ingress, WAF, LB, mTLS 등이 코드 실행 전에 처리. **단, Phase 4에서 bypass를 시도한 후에만 적용.** |
| LF-4 | **증폭 없는 DoS** | <100x 증폭, rate limiter/concurrency limiter로 제한. 1:1 또는 1:6 증폭은 Informative. |
| LF-5 | **일시적 DoS** | 공격 멈추면 자체 회복. 영구적 = crash loop, disk full, DB corruption, OOM kill. 일시적 = worker 고갈. |
| LF-6 | **배포 전용** | SaaS 인프라가 공격 면을 차단하는 self-managed/on-prem 전용 기능. |
| LF-7 | **숫자만 노출** | 누설 필드가 모두 ID/카운트/불리언/날짜. 존재 여부 oracle도 여기 해당. |
| LF-8 | **사람 검토 게이트** | 공격 체인에 피해자의 수동 검토+승인이 필수 (MR 머지, 링크 클릭 등). |
| LF-9 | **다른 authz 레이어** | 코드 상에 다른 authorization 레이어가 경로를 게이팅. 게이트를 코드에서 인용하거나 NONE 명시. |

**적용 원칙:**
- 필터 매칭 = 즉시 DROP이 아니다. bypass를 시도했는지 확인한다 (Phase 4 완료 여부).
- 의심스러우면 통과시킨다 — Rule 13 "Drop rate는 목표가 아니다" 유지.
- 거절 시 필터 번호와 구체적 코드 근거를 기록한다.

### 5B. Impact 평가 (직접)
- **A**: listener crash -> CRITICAL / worker exhaustion -> HIGH / child crash -> LOW~MED
- **C**: arbitrary read -> HIGH / cross-user leak -> HIGH / same-session leak -> LOW
- **I**: config overwrite -> HIGH / state corruption -> MED~HIGH
- **Scope**: self-session -> LOW / cross-user -> HIGH / system-wide -> CRITICAL

### 5C. Severity Calibration (과대 평가 방지)

실전 보고 결과 기반 보정 기준. finding의 severity를 최종 결정할 때 참조.

| 패턴 | 최대 심각도 | 이유 |
|------|-----------|------|
| Cross-boundary private 텍스트 누출 (IDOR) | MEDIUM | private 리소스 본문 노출 |
| 비인증 cross-project 부수 정보 | MEDIUM | 디버그 심볼, 메타데이터 |
| 보안 검사 우회 파라미터 불일치 | MEDIUM | private 데이터가 경계를 넘는 경우만 |
| 이메일 내 post-sanitization HTML 인젝션 | MEDIUM | 신뢰된 메일 피싱 |
| GET을 통한 OAuth 상태 변경 | LOW-MEDIUM | 스코프 민감도에 따름 |
| 비인증 상태 변경 (데이터 누출 없음) | LOW | 제한적 설정 변경 |
| 증폭 없는 DoS (1:1 ~ 1:6) | LOW 이하 | MEDIUM은 100x 이상 필요 |
| 존재 여부 oracle / 숫자만 노출 | Informative | 민감 텍스트 없음 |
| 일시적 DoS (자체 회복) | Informative | 영구 장애 아님 |
| 구성 검사 우회 (보안 경계 아님) | Informative | 공개 리소스, 피해자 없음 |

**Severity killers** (하나라도 해당 시 Low/Informative로 캡):
- 내부 전용 API (internal token/JWT 필요)
- 단독 open redirect (토큰 탈취 체인 없음)
- 피해자가 공격자 서버에 연결 필요 (사회 공학)
- source→sink 체인에 추론된 hop 존재 (미확인)

### 5D. CCG Cross-Verification (PoC가 동작하는 finding에만)

**Decentralized 패턴: 독립 검증 후 합의**

exploit이 완성된 high-confidence finding에 대해서만 실행:
1. **Claude** (본체): finding + PoC + context를 양측에 전달
2. **Codex** (`codex:codex-rescue`): 독립적 코드 리딩 + 데이터 흐름 추적 + "이것이 취약점이 아닌 이유를 찾아라"
3. **다른 관점** (추가 agent 또는 수동): 독립적 검증

**다수결이 아닌 "반대 의견이 있으면 조사" 방식.**
- 3/3 동의 -> 진행
- 반대 의견 존재 -> 반대 근거를 조사 -> 근거가 타당하면 DROP

### 5E. Realistic Scenario Test
PoC가 동작하더라도:
- GitHub code search로 실제 사용 패턴 검색
- 프레임워크 공식 docs/examples 확인
- 아무도 이렇게 사용하지 않으면 severity 하향

### 5F. Disproof (마지막에, 한 번만)
1. attacker-controlled input인가?
2. default config에서 reachable한가?
3. 모든 주요 런타임에서 테스트했는가? (Phase 4 완료 후)
4. 의도된 동작인가? (git blame + 문서)
5. 이미 패치/공개인가?

## Phase 6 -- Report (10%) [SAS]

각 finding: Summary, Root Cause, Impact(confirmed), **Non-Impact(필수)**, PoC, Fix.

### 정직한 보고
- Finding이 0개여도 유효한 결과
- "Code quality issue"와 "vulnerability"를 명확히 구분
- Severity를 부풀리지 않는다
- 전제조건(non-default config, specific runtime)을 반드시 명시
- **Blocked findings**: bypass를 시도했지만 막힌 finding도 기록

Non-Impact 섹션(필수). `critic` agent 리뷰 후 제출.

</Phases>

<AgentPromptTemplates>

## Worker 프롬프트 템플릿

### Phase 1 Worker 공통 프롬프트 구조
```
Target: [파서 이름 + 위치]
API: [파서 함수 시그니처]
Seed corpus: [테스트 파일 위치]
Reference implementation: [참조 구현] (Worker 3만)

당신의 임무: [구체적 퍼징 전략]

규칙:
- anomaly만 보고하라. "이것은 취약점이다"라고 판단하지 마라.
- crash, hang, exception, unexpected output을 수집하라.
- 각 anomaly에 대해: 재현 입력, 에러 메시지, 출력 결과를 기록하라.
- 최소 [N]개 입력을 테스트하라.
- [시간] 내에 완료하라.

출력 형식:
## Anomalies Found
1. [설명] | Input: [bytes] | Error: [message] | Output: [result]
2. ...

## Statistics
- Total inputs tested: N
- Crashes: N
- Hangs: N
- Unexpected outputs: N
```

### Phase 4 Worker 공통 프롬프트 구조
```
Finding: [anomaly 설명]
Defense: [막힌 방어 메커니즘]
PoC (blocked): [현재 PoC 코드]

당신의 임무: [구체적 bypass 전략]

규칙:
- bypass 성공/실패만 보고하라. severity를 판단하지 마라.
- 시도한 모든 경로와 결과를 기록하라.
- bypass가 되면 재현 가능한 PoC를 포함하라.
- [시간] 내에 완료하라.

출력 형식:
## Bypass Attempts
1. Strategy: [설명] | Result: [성공/실패] | Details: [...]
2. ...
```
</AgentPromptTemplates>

<ResourceSafety>

## 호스트 보호 — OOM/크래시 방지

2026-05-03 사고: 퍼징 Worker 3개 + 메인이 각각 Python 퍼저를 다수 실행 → ~10 프로세스 동시 → 호스트 OOM.

### 원칙
1. **Worker당 동시 퍼징 프로세스 1개.** `run_in_background=true`로 여러 개 띄우지 않는다. 순차 실행.
2. **Orchestrator(메인)는 퍼징을 직접 실행하지 않는다.** 퍼징은 Worker에게만 위임. 메인은 결과 수집과 재현만.
3. **시스템 전체 동시 퍼징 프로세스 ≤ 3개.** Worker 3개 × 프로세스 1개 = 최대 3개.
4. **메모리 제한 필수.** 모든 퍼징 스크립트는 mem_guard.py 래퍼로 실행한다. rlimit은 macOS에서 무효.
5. **subprocess 격리 테스트도 동시 1개.** 서브프로세스를 반복문에서 순차 실행.

### Worker 프롬프트에 반드시 포함할 제약

```
리소스 제약 (반드시 준수):
- 퍼징 스크립트를 동시에 여러 개 실행하지 마라. 한 번에 1개만 실행하고 끝나면 다음을 실행하라.
- run_in_background로 Bash를 여러 개 동시에 띄우지 마라.
- 모든 퍼징 스크립트는 subprocess 래퍼로 실행하라 (아래 메모리 가드 참조).
  퍼징 스크립트를 직접 python3 fuzz.py로 실행하지 마라.
  반드시 python3 mem_guard.py fuzz.py 로 실행하라.
- hypothesis max_examples는 5000 이하, database=None 필수.
- 단일 입력 크기 100KB 이하. 1MB 문자열 등을 생성하지 마라.
- subprocess.run()으로 crash 격리 테스트 시 동시에 1개만.
- timeout은 반드시 설정 (Bash timeout ≤ 300s, subprocess timeout ≤ 10s).
```

### 메모리 가드 (mem_guard.py)

macOS에서 RLIMIT_RSS/RLIMIT_AS는 커널이 강제하지 않는다 (advisory only).
setrlimit 자체도 `ValueError: current limit exceeds maximum limit`으로 실패한다.
따라서 **subprocess + 폴링 감시** 방식을 사용한다.

```python
#!/usr/bin/env python3
"""mem_guard.py — 자식 프로세스 그룹의 총 RSS를 폴링하여 제한을 강제한다.
사용법: python3 mem_guard.py <script.py> [args...]
"""
import subprocess, sys, time, os, signal

MEM_LIMIT_MB = 256
POLL_INTERVAL = 0.5

def get_group_rss_mb(pgid):
    """프로세스 그룹 전체의 RSS 합계를 MB로 반환한다."""
    try:
        out = subprocess.check_output(
            ["ps", "-o", "rss=", "-g", str(pgid)],
            stderr=subprocess.DEVNULL, timeout=2
        )
        lines = out.decode().strip().split('\n')
        total_kb = sum(int(line.strip()) for line in lines if line.strip())
        return total_kb / 1024
    except Exception:
        return 0

if len(sys.argv) < 2:
    print("Usage: python3 mem_guard.py <script.py> [args...]", file=sys.stderr)
    sys.exit(1)

proc = subprocess.Popen(
    [sys.executable] + sys.argv[1:],
    stdout=sys.stdout, stderr=sys.stderr,
    start_new_session=True
)

child_pgid = os.getpgid(proc.pid)

try:
    while proc.poll() is None:
        rss = get_group_rss_mb(child_pgid)
        if rss > MEM_LIMIT_MB:
            print(f"\n[mem_guard] Group RSS {rss:.0f}MB > {MEM_LIMIT_MB}MB limit. Killing pgid {child_pgid}.", file=sys.stderr)
            try:
                os.killpg(child_pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            sys.exit(137)
        time.sleep(POLL_INTERVAL)
except KeyboardInterrupt:
    try:
        os.killpg(child_pgid, signal.SIGKILL)
    except Exception:
        proc.kill()

sys.exit(proc.returncode or 0)
```

Linux에서는 추가로 cgroup 또는 `ulimit -v` 래퍼를 사용할 수 있다:
```bash
bash -c 'ulimit -v 524288 && python3 fuzz.py'  # 512MB virtual memory limit
```

### 위반 시
Worker가 리소스 제약을 무시하고 작성한 스크립트는 실행 전 Orchestrator가 검토하여 수정한다.
**퍼징 스크립트를 mem_guard.py 없이 직접 실행하는 것은 위반이다.**
</ResourceSafety>

<FuzzingPlaybook>

## 퍼징 실전 가이드

### Python 타겟 (hypothesis)
```python
# 이 스크립트는 반드시 python3 mem_guard.py fuzz.py 로 실행할 것
from hypothesis import given, settings, strategies as st

@settings(max_examples=5000, deadline=None, database=None)  # max_examples ≤ 5000, database=None으로 상태 누적 방지
@given(data=st.binary(min_size=1, max_size=10000))
def test_parser_fuzz(data):
    try:
        result = target_parser.parse(data)
        # Property checks:
        # 1. 같은 입력 -> 같은 출력 (idempotency)
        # 2. 출력 크기 <= 입력 크기 x 상수 (amplification)
        # 3. 참조 구현과 동일 결과 (differential)
    except ExpectedError:
        pass
```

### JS 타겟 (jsfuzz)
```javascript
// fuzz.js
const { target } = require('./parser');
module.exports = function(buf) {
    try { target(buf); } catch(e) { /* expected */ }
};
// Run: npx jsfuzz fuzz.js corpus/
```

### C/C++ 타겟 (AFL++)
```bash
CC=afl-cc CXX=afl-c++ ./configure && make
cp tests/fixtures/* corpus/
afl-fuzz -i corpus -o findings -- ./target_binary @@
```

### Differential testing template
```python
def differential_test(input_bytes):
    result_target = target_parser.parse(input_bytes)
    result_reference = reference_parser.parse(input_bytes)
    if result_target != result_reference:
        print(f"DIFF: input={input_bytes!r}")
        print(f"  target:    {result_target}")
        print(f"  reference: {result_reference}")
        return True
    return False
```
</FuzzingPlaybook>

<Tools>

### Tools
- **Parallel Fuzzing Workers**: Agent(subagent_type="general-purpose", model="sonnet") x 3
- **Parallel Bypass Workers**: Agent(subagent_type="general-purpose", model="sonnet") x 3
- **Code Reading**: 직접 Read/Grep (SAS, Opus)
- **Triage/Judgment**: 직접 (SAS, Opus) -- 에이전트에게 판단을 위임하지 않음
- **CCG Verification**: codex:codex-rescue + 추가 검증 (Decentralized)
- **Runtime Testing**: raw socket + 모든 주요 런타임
- **Scan (보조)**: snyk_code_scan, semgrep
- **Report Review**: `critic` agent (opus)
</Tools>

<Stop_Conditions>

### Stop Conditions
- Phase 1: 3 Workers 전부 30분 퍼징 후 anomaly 0개 -> 퍼징 전략 변경 또는 타겟 변경
- Phase 2: 모든 anomaly가 정상 에러 처리 -> 다른 입력 표면 시도
- Phase 3: 코드 읽기로 anomaly가 의도된 동작 확인 -> 다음 anomaly
- Phase 4: 3 Workers 전부 bypass 실패 -> DOWNGRADE, 다음 finding
- Phase 5: CCG에서 반대 의견 + 타당한 근거 -> DROP
- Phase 5: 임팩트 없음 -> code quality issue, 정직하게 보고
- 의도된 동작 (git blame + 문서) -> DROP
- 이미 패치/공개 -> DROP
- **타겟 전체 dead-end: Phase 1에서 48시간 이상 anomaly 0이면 타겟 변경**
</Stop_Conditions>

<Lessons>

## 실전 교훈

### 2026-04-27 세션 (v2 실패 -> v3 -> v4)
1. **Independent 패턴으로 에이전트에게 finding 탐색 위임 -> 오류 증폭 17.2x.** Centralized로 전환.
2. **v3에서 전면 SAS -> 처리량 1/3.** 병렬 가능 Phase에서는 MAS를 써야 한다.
3. **3개 타겟 동시 -> 0개 취약점.** 1개를 며칠 파는 게 낫다.
4. **알려진 패턴 체크리스트는 maintainer가 이미 확인한 것.**
5. **python-multipart 수동 edge case 테스트 전부 통과.** coverage-guided fuzzer + differential testing이 필요.
6. **Disproof를 Phase 1에서 하면 finding이 전부 죽는다.**
7. **"런타임이 차단 -> DROP"은 틀렸다.** 다른 런타임을 병렬로 테스트해야 한다.

### 2026-05-03 세션 (v4 OOM 사고)
12. **Worker 3개가 각각 백그라운드 퍼징 여러 개 동시 실행 + 메인도 별도 퍼징 → ~10 프로세스 → 호스트 OOM.**
13. **fuzz_test4_memory.py가 100K-way alternation NFA 컴파일 → 단일 프로세스 수백MB.** 메모리 가드 필수.
14. **fuzz_matching.py가 'a' * 1_000_000 생성 → 30 패턴 × findall/sub → 결과 리스트 폭발.** 입력 크기 100KB 이하로 제한.
15. **hypothesis max_examples=30000 → 상태 누적으로 RAM 지속 증가.** 5000 이하로.
16. **메인이 Worker와 동일 퍼징을 중복 실행.** 메인은 결과 수집과 재현만, 퍼징은 Worker에게만.

### 2026-05-18 진단 (v4 OOM 재발 — 메모리 가드 무효)
17. **macOS에서 RLIMIT_RSS는 커널이 강제하지 않는다 (advisory only).** setrlimit 자체도 `ValueError: current limit exceeds maximum limit`으로 실패. RLIMIT_AS도 동일. 05-03 이후 추가한 메모리 가드 템플릿이 실제로는 NO-OP이었다.
18. **subprocess + RSS 폴링 감시(mem_guard.py)로 교체.** ps -o rss= 로 0.5초마다 체크, 초과 시 SIGKILL.
19. **hypothesis database=None 필수.** 기본값(DirectoryBasedExampleDatabase)이 이전 실행 예제를 누적하여 RAM 지속 증가.

### 아키텍처 교훈 (Multi-Agent Scaling 연구)
8. **에이전트 수 3~4명 최적.** 5명+ 오버헤드 급증.
9. **Sonnet Orchestrator + Opus Worker = 31% 우수.** 전부 Opus보다 효율적.
10. **코드 분석에 MAS 적용 -> -70%.** 순차 의존 작업은 반드시 SAS.
11. **Independent 패턴 오류 증폭 17.2x, Centralized 4.4x.** 반드시 Orchestrator가 검증.
</Lessons>
