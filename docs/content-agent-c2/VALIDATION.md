# C2 v2.1 validation — 6 December 2026

Status: document/vector checks PASS; implementation, deployment, actual retrieval and batch2 are NOT RUN.

Base3a485d743bbcfe3ebc8438f906d5664129cf2c78. Only docs/content-agent-c2 and schemas/content-agent-c2. Thirteen draft2020-12 schemas checked with asserted formats and an offline registry:23 valid examples accepted,56 invalid rejected. Existing20/45 decisions retained. Two full cycles each8/8, six total JCS hashes verified;13 prose fields and all source/binding locations validated.

Independent c2-facts/5 reference:290/290, including245 unchanged original vector objects/decisions and45 new cases. Unchanged c2-caps/2 and130 caps/marker checks. Six static frozen-guidance strings pass. Additional52 synthetic scope/retrieval/gate/attribution vectors match exact expectations; they exercise documented decision rules using reviewed units/outcomes, not actual network/parser/enrichment execution. FACTS5-REVIEW.md includes all new cases, hashes and both executed reference scripts.

Gate, target/source role, reference-link lineage, retrieval/detector provenance, byte budgets, source spans and semantic entailment are not all implemented by JSON Schema. Future PC/VPS integration must enforce the normative documents and pass live/isolated acceptance after separate authorization. Batch-1 immutable snapshots and installed runtime are untouched.

Domain2 supplement:54 evidence decision cases and15 MSRC JSON cases PASS; all290 facts unchanged. DOMAINS2-REVIEW.md contains exact references and expectation changes. Schema23/56 and both8-message cycles pass with recomputed hashes. No network/client implementation tested here.
