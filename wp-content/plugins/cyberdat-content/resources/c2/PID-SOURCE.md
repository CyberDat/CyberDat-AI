# Pinned offline detector source

CyberDat Indirect Prompt Injection Sanitizer & Detector engine1.0.5, embedded rules2026-11-14.1.

- Source repository: CyberDat/CyberDat-AI.
- Approved source commit:1c4b6caecc9da2cb2b2858091be586672ae41928.
- Source path:wp-content/themes/cyberdat/assets/js/prompt-injection-detector/engine.js.
- Source Git blob:82626cc (full byte identity is pinned by SHA256 below).
- SHA256:05794e544b7a1185858afbae4d9d3945968c983f8dbaaafce16039f9fa226c8a.
- pid-engine.cjs is an unmodified byte copy of the first-party CyberDat engine; existing repository/source notices apply. This is not a new third-party dependency or a change to Tools.
- pid-runner.cjs is the minimal offline stdin adapter; it executes no input/source code, makes no HTTP requests and emits only safe detector revision/count metadata. All normal rule groups/default normalization options remain enabled.
- A zero-finding scan is heuristic; untrusted evidence is never promoted into instructions or permission to execute/browse/publish.
