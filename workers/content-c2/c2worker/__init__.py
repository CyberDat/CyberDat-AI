"""CyberDat Content Agent C2 worker (PC side): protocol 2.3, document 4, facts c2-facts/7, context c2-context/2
(release c2-context/2@2026-12-12.1), style c2-style/2, caps c2-caps/2, illustrations c2-illustrations/2 (2 MiB,
negotiated per request) with c2-illustrations/1 (1.5 MiB) while the VPS offers only that profile.
Contract feat/content-agent-c2-contract @ 7d68caa, release c2-v3.1@2026-12-12.2 (contract-pin.json). Protocol 2.2 / document 3 are historical:
their validators stay for the immutable contract vectors only and are never negotiated on the wire."""
WORKER_VERSION = 'cyberdat-c2-worker/3.1.0'
PROTOCOL = '2.3'
FACTS_POLICY = 'c2-facts/7'
CAPS_REVISION = 'c2-caps/2'
CONTEXT_REVISION = 'c2-context/2'
CONTEXT_RELEASE_ID = 'c2-context/2@2026-12-12.1'
CONTEXT_RELEASE_SHA256 = '6498eb749ce4dd203831350c215984b52506cc99a00301c34fbe8d7046d5cd82'
DOCUMENT_REVISION = '4'
STYLE_POLICY = 'c2-style/2'
SUPPORT_POLICY = 'c2-article-support/2'
ADMISSION_POLICY = 'c2-admission/1'
SOURCE_POLICY = 'c2-source-domains/1'
ILLUSTRATIONS_POLICY = 'c2-illustrations/1'          # the contract default (no header) and the fallback profile
ILLUSTRATIONS_POLICY_V2 = 'c2-illustrations/2'       # negotiated with X-CyberDat-Illustrations-Policy on every request
ILLUSTRATIONS_LIMITS = {ILLUSTRATIONS_POLICY: 1572864, ILLUSTRATIONS_POLICY_V2: 2097152}
CONTRACT_RELEASE_ID = 'c2-v3.1@2026-12-12.2'
ALT_POLICY = 'c2-alt/1'
PROMPT_TEMPLATE_REVISION = 'c2-prompts/2'
CONTRACT_COMMIT = '7d68caa6a9306868de32c5e90a9bbee8c0e0a097'

# historical protocol 2.2 / document 3 (immutable contract vectors only)
LEGACY = {'protocol': '2.2', 'facts': 'c2-facts/6', 'context': 'c2-context/1', 'document': '3', 'style': 'c2-style/1',
          'support': 'c2-article-support/1', 'prompts': 'c2-prompts/1'}
