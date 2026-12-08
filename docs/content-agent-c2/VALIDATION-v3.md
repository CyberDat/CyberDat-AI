# Review entry point: article v3 / protocol2.2

Normative entry points: ARTICLE-v3.md, PROTOCOL-v2.2.md, FACT-CHECK-v6.md, CONTEXT-v1.md. Future implementation split: WORK-SPLIT-v3.md. Actual reference results: FACTS6-REVIEW.md.

Run `python tests/content-c2-contract-v3/validate.py` with Python3.13 (Unicode15.1) and the pinned review-only requirements. No plugin/worker code, database or live endpoint is needed. The GitHub workflow runs only on feat/content-agent-c2-contract and has read-only contents permission; no deployment step.

Versioned v2.2 JSON schemas live alongside immutable old2.1 schemas. Context text/registry/annotations are in schemas/content-agent-c2/contexts/. New schema vectors use a local base_ref plus explicit add/remove/replace patches: resolve the JSON Pointer in the packaged fixture, deep-copy it, apply patches in order, validate with formats asserted. Reject any path outside that package; never fetch a $ref/base_ref URL. Policy vectors use a positive explained/brief bundle plus explicit pointer replacements, or a declared source-role decision. Do not edit expected decisions to pass implementations.

Two example.*-cycle files contain eight actual protocol messages plus explicit review-only hashes metadata. Validate every message and all hashes/prose/roles, not just outer JSON shape. The existing290 lexical vectors and79 schema vectors remain under their original contract.

No new source rule relaxes PID/robots/SSRF/HTTPS/domain/fragment limits, human approval or worker-no-publish. A subsequent implementation needs a separate owner task; installing, reopening the queue or real model runs need their own authorization.

CI portability: RFC3339/RFC3986 format-checking modules and their six dependency are explicitly version-pinned. jsonschema otherwise treats an unavailable optional date-time checker as successful; the existing impossible-date negative vector must fail validation on every machine. The first CI run exposed this missing review dependency; vector expectations and policy are unchanged.
