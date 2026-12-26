"""CyberDat Content Agent C2 worker (PC side): protocol 2.3, document 4, facts c2-facts/7, context c2-context/2
(release c2-context/2@2026-12-12.1), style c2-style/2, caps c2-caps/2, illustrations c2-illustrations/2 (2 MiB,
negotiated per request) with c2-illustrations/1 (1.5 MiB) while the VPS offers only that profile.
Contract feat/content-agent-c2-contract @ 3363b7a, release c2-v3.1@2026-12-12.4 (contract-pin.json): validate route,
attribution roles c2-attribution-roles/2 and limits c2-runtime/1 read from the contract files. Protocol 2.2 / document 3 are historical:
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
CONTRACT_RELEASE_ID = 'c2-v3.1@2026-12-12.4'
ATTRIBUTION_ROLES_POLICY = 'c2-attribution-roles/2'
RUNTIME_POLICY = 'c2-runtime/1'
ALT_POLICY = 'c2-alt/1'
PROMPT_TEMPLATE_REVISION = 'c2-prompts/2'
CONTRACT_COMMIT = '3363b7a5d34d79a0183a57846478bafe4429897f'

# Wire profiles. 2.3 / document 4 is the default; 2.4 / document 5 (contract release c2-story-20261215.6, contract
# commit f1b5743d, validator c2-story-validation-20261219.9, news_story) is selected with the config key protocol = "2.4". One profile per worker process.
WIRE = {'2.3': {'protocol': '2.3', 'facts_policy': 'c2-facts/7', 'document_revision': '4'},
        '2.4': {'protocol': '2.4', 'facts_policy': 'c2-facts/12', 'document_revision': '5'},
        '2.5': {'protocol': '2.5', 'facts_policy': 'c2-facts/14', 'document_revision': '6'}}
STORY_RELEASE_ID = 'c2-story-20261215.6'
# protocol 2.5 / document 6 / c2-facts/14 (contract 77341b6, release c2-bulletin-identity-20261226.12): the 2.4 story
# profile plus one bulletin group (covered_cves 1-8, bulletin_group c2-bulletin-group/1); config protocol = "2.5"
GROUP_RELEASE_ID = 'c2-bulletin-identity-20261226.12'
STORY_PROTOCOLS = ('2.4', '2.5')

# historical protocol 2.2 / document 3 (immutable contract vectors only)
LEGACY = {'protocol': '2.2', 'facts': 'c2-facts/6', 'context': 'c2-context/1', 'document': '3', 'style': 'c2-style/1',
          'support': 'c2-article-support/1', 'prompts': 'c2-prompts/1'}
