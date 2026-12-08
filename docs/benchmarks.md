# Auth Coverage & BOLA Benchmarks

Measured against the three deliberately vulnerable fixture suites (`express-vuln`, `nest-vuln`, `fastify-vuln`).

| Fixture | Total Endpoints | Protected Precision | Unprotected Admin Recall | BOLA Indicator Recall | Notes |
|---|---|---|---|---|---|
| `express-vuln` | 11 | 100% (5/5) | 100% (2/2 flagged `unknown` + `needsReview`) | 100% (1/1 `GET /api/users/:id`; 0 false positives on `PATCH /api/users/:id/profile`) | Correctly orders `app.use(requireAuth)` after `/health` and before `/api/me` |
| `nest-vuln` | 6 | 100% (2/2) | 100% (1/1 `DELETE /api/v1/admin/users/:id`) | 100% (1/1 `GET /api/v1/users/:id`; 0 false positives on `PATCH`) | Respects `@Public()` override inside `@UseGuards(JwtAuthGuard)` controller |
| `fastify-vuln` | 7 | 100% (3/3) | 100% (1/1 `DELETE /api/admin/purge`) | 100% (1/1 `GET /api/orders/:id`) | Respects Fastify plugin encapsulation for `addHook('onRequest', authenticate)` |

*Note: Ownership/BOLA indicators are intentionally emitted at `confidence: "medium"` because static AST heuristics cannot prove business authorization logic without LLM/human review.*
