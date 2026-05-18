# opentarget-local

로컬 LLM(gpt-oss-20b)을 이용한 취약점 연구 타겟 발굴 파이프라인.
Phase 1-4는 로컬에서 빠르게 실행, Phase 5-6은 Claude가 깊은 분석.

## 사용법

```
/opentarget-local [pipeline] [options]
```

### Pipelines
- `native` — crash-class (C/C++ 파서, native addon, Rust unsafe)
- `logic` — logic-class (웹 프레임워크, LLM 에이전트, sandbox)
- `both` — 두 파이프라인 모두 실행 (기본값)

### Options
- `--skip-collect` — 캐시된 수집 데이터 재사용
- `--seed N` — 재현 가능한 수집 (고정 시드)

## 하이브리드 아키텍처

```
┌─────────────────────────────────────────────┐
│  Phase 1-4: 로컬 LLM (gpt-oss-20b, 무료)    │
│  ├─ Phase 1: gh CLI 실제 데이터 수집         │
│  ├─ Phase 2: Python hard-filter (결정론적)   │
│  ├─ Phase 3: LLM 점수화 (few-shot, temp=0)  │
│  └─ Phase 4: 패치 시그널 / Deep analysis     │
│        ↓ Top 5 shortlist                     │
├─────────────────────────────────────────────┤
│  Phase 5-6: Claude (깊은 분석 + 최종 선택)    │
│  ├─ 전체 소스 코드 읽기 (API 한계 없음)      │
│  ├─ 동적 웹 리서치 + 의존성 체인 추적        │
│  └─ 퍼징/PoC 가능성 최종 판단               │
│        ↓ 1 primary + 2 backup                │
├─────────────────────────────────────────────┤
│  → /openresearch: 실제 취약점 연구           │
└─────────────────────────────────────────────┘
```

## 실행

```bash
# 통합 실행 (두 파이프라인)
python3 ~/claude/opentarget-local/run.py

# 네이티브만
python3 ~/claude/opentarget-local/run.py --pipeline native --seed 42

# 로직만
python3 ~/claude/opentarget-local/run.py --pipeline logic

# 캐시 재사용
python3 ~/claude/opentarget-local/run.py --skip-collect
```

## Phase 5-6 (Claude가 수행)

`/tmp/opentarget-unified/summary.json` 을 읽고:

1. **Phase 5 — 구조 + 퍼징/PoC 가능성**
   - Top 3 각각의 실제 소스 코드 확인 (gh API / clone)
   - 네이티브: harness 30분 내 작성 가능 여부
   - 로직: PoC 30분 내 작성 가능 여부
   - Differential oracle / 공격 벡터 식별

2. **Phase 6 — 최종 선택**
   - 1 primary + 2 backup
   - openresearch handoff 형식으로 출력

## 핵심 원칙

- **수집은 실제 데이터**: gh CLI/API, LLM에 사실 회상 요구 안 함
- **필터는 결정론적**: Python 규칙 DROP (hallucination 불가)
- **점수화만 LLM**: 구조화된 판단만 위임 (temp=0)
- **oss-fuzz 교차 검증**: 이미 퍼징 중인 타겟 자동 감점
- **post-LLM hard-caps**: 대규모 팀, CI fuzzing → Python이 강제 감점

## 의존성
- `gh` CLI (인증 필요)
- 로컬 LLM 서버 (http://127.0.0.1:32145, OpenAI-compatible)
- Python 3.10+
