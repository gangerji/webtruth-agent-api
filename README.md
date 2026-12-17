# WebTruth Agent API

> Domain intel, agent-readiness (GEO) audit, citation verification (with hidden prompt-injection scan), and academic DOI/arXiv verification (with retraction check) as deterministic JSON for agents — pay $0.01-$0.02 USDC per call via x402 (Base) instead of burning LLM tokens on raw HTML.

- **Live API:** https://webtruth.carisdevil.workers.dev
- **Catalog (free):** https://webtruth.carisdevil.workers.dev/v1/catalog
- **x402 discovery:** https://webtruth.carisdevil.workers.dev/.well-known/x402
- **Agent card:** https://webtruth.carisdevil.workers.dev/.well-known/agent-card.json

## MCP connection

```json
{
  "mcpServers": {
    "webtruth": {
      "url": "https://webtruth.carisdevil.workers.dev/mcp",
      "transport": "streamable-http"
    }
  }
}
```

## x402 pricing (USDC on Base)

| Tool | Endpoint | Price |
|---|---|---:|
| get_service_catalog | `GET /v1/catalog` | Free |
| inspect_domain_intel | `POST /v1/domain-intel` | $0.01 |
| audit_agent_readiness | `POST /v1/agent-readiness` | $0.015 |
| verify_citations | `POST /v1/verify-citations` | $0.02 |
| verify_academic | `POST /v1/verify-academic` | $0.02 |

Unpaid calls return HTTP 402 with x402 `accepts` metadata including input/output schemas.

`verify_citations` matches quotes against **visible** page text only and scans
each page for hidden prompt injection (CSS-hidden/white text, HTML comments,
zero-width/tag Unicode), returning `injection.risk` + findings per item.

`verify_academic` takes `{"doi": ...}`, `{"arxiv_id": ...}`,
`{"citation": "free-form reference"}`, or `{"title", "authors", "year"}`
(batch via `{"items": [...]}` max 5) and checks existence plus
title/author/year match and retraction status via Crossref, OpenAlex, and
arXiv. Decision: `verified` / `mismatch` / `fabricated-likely` / `unreachable`
(registry outage never yields fabricated-likely).

---

# WebTruth Agent API

Cloudflare Worker 단일 파일(`worker.js`, 의존성 없음). 도메인 인텔 / 에이전트 준비도(GEO) 진단 / 인용 검증(숨은 prompt injection 탐지 포함) / 학술 DOI·arXiv 검증(철회 확인 포함)을 x402 건당 과금으로 제공한다.

## 엔드포인트
- `GET /v1/catalog` 무료 — 툴 목록·단가·스키마·예시
- `POST /v1/domain-intel` $0.01 — `{"domain":"stripe.com"}`
- `POST /v1/agent-readiness` $0.015 — `{"url":"https://example.com"}`
- `POST /v1/verify-citations` $0.02 — `{"items":[{"url":"...","claim_or_quote":"..."}]}` (최대 10, 보이는 텍스트만 대조 + 숨은 지시문 탐지)
- `POST /v1/verify-academic` $0.02 — `{"doi":"10.1038/nature12373"}` / `{"arxiv_id":"1706.03762"}` / `{"citation":"..."}` / `{"title","authors","year"}` (배치 `items` 최대 5, Crossref·OpenAlex·arXiv 철회 확인)
- `POST /mcp` — MCP JSON-RPC (tools/list 무료, tools/call 유료)
- 디스커버리: `/.well-known/x402`, `/.well-known/agent-card.json`, `/llms.txt`, `/health`, `/`

## 배포
Cloudflare 대시보드 → Workers & Pages → Create Worker → Edit code에 `worker.js` 붙여넣기 → Deploy.
환경변수: `PAY_TO_ADDRESS`(Base 지갑), `X402_SANDBOX=true`(테스트 시), 실결제 전환 시 샌드박스 삭제 + `FACILITATOR_URL` 설정.

## 로컬 테스트
`node test_local.mjs` (실제 도메인 조회 포함)

