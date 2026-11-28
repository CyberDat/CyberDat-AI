# c2-facts/1 — deterministic protected-fact membership

Normative for both PC and VPS. Owner rule: reject a draft containing a number, date, version, CVE or person/company/product name absent from the job's immutable evidence snapshot. Worker runs this before complete; VPS independently repeats it. A worker PASS flag is never proof. This is a **conservative lexical/entity-membership contract**, not proof of entailment, absence of every hallucination or correctness of relations between supported facts. Human approval remains mandatory.

There is no free-form NER model in this contract. Two implementations must not use different LLMs, locale parsers, fuzzy matches or probabilistic name detection to decide acceptance. Unrecognized or ambiguous forms fail closed. The closed generic vocabulary below intentionally causes false rejections rather than permitting arbitrary new names. It can change only with a versioned policy and common vectors.

## 1. Authority and immutable ledger

Only snapshot.sources' publisher, title, authors, published_at, updated_at and fragments.text supply facts; transport timestamps, job subject/guidance, model/provenance, filenames, arbitrary URL components and result text do not. A date appearing only in URL or snapshot.created_at is not authorized. Source links retain exact membership validation but their digits do not authorize article quantities.

VPS builds and freezes fact_ledger before claim from those source strings. Each fact has id, kind, canonical value, aliases and exact locations. Locations are JSON pointers into snapshot plus Unicode code-point [start,end) offsets into the referenced string, with source_id matching the source. Every alias must occur at a location or be a formatting-only equivalent under the rules below; canonical must be recomputable. Ledger entries may not invent a number or alias. Unknown entities require human identification in supplied evidence before queueing, not worker self-approval. A source may be wrong: its presence in the snapshot authorizes attribution, not an assertion of truth.

For names, name_type is person/company/product and canonical is the normalized name; for all other kinds name_type=null. Multiple identical canonical values/kinds are one logical authorization even if multiple fact IDs cite separate sources. Each output binding picks one supporting ID; each cited source/fragment must belong to that job and be listed in document.sources.

## 2. Text and offsets

Check title, summary and all four sections' body strings. Illustration text is disabled; if a future revision enables it, the same checks apply. Fixed section IDs/labels rendered by the site, source reference IDs/URLs and provenance are not article prose, but cannot be used to smuggle extra prose. Unknown fields fail schema. Raw HTML/Markdown links/quotes, code blocks, bidi/zero-width/control characters are rejected before facts.

Bindings refer to exact submitted strings using code points, not UTF-16 units or byte offsets; end is exclusive. Require 0<=start<end<=length, bounded sorted nonoverlapping spans per field. Positions are resolved **before** comparison normalization. Decode JSON once; no HTML, URL-percent, base64 or double decoding of prose. Reject attempted encoded fact obfuscation rather than interpreting it. NFC-normalize a comparison copy, normalize ASCII spaces/tabs/newlines to single spaces and trim; preserve a mapping back to original offsets. Do not alter stored/output strings or JCS input bytes.

Use NFC and character properties from Unicode15.1; characters unassigned in that revision are unsupported, not accepted according to whatever newer library happens to be installed. No NFKC transliteration, confusable folding, removing diacritics or invisible characters. Fold ASCII A–Z to a–z for ordinary word/name matching only; non-ASCII letters must match case and accents exactly unless another literal evidence alias exists. This avoids platform-dependent full Unicode casefold. Word boundary means Unicode letter/mark/digit or underscore membership, not ASCII regex \b. Source aliases and output must pass the same scanner; both implementations must demonstrate the pinned property/normalization behavior before the pilot.

## 3. Protected atom scanner and precedence

Left to right, select the longest recognized atom starting at an offset, tie order CVE → full date → version → numeric quantity → name. Its interior digits/words are not separately counted. Numeric-looking or entity-context text which cannot be parsed is an error, not skipped text. Produce a candidate with span, admissible kind(s) and canonical value. Require a matching binding and ledger entry. Extra, duplicate, overlapping, out-of-range or falsely typed bindings are UNBOUND_FACT. If two different kind interpretations remain possible, require an unambiguous lexical cue described below or return FACT_AMBIGUOUS; worker cannot choose a convenient kind in its binding.

### Numbers

* Decimal digits must be ASCII0–9. Other Unicode numeric characters, fractions/superscripts and mixed digit scripts yield UNSUPPORTED_FACT_FORMAT. Negative sign is ASCII `-`; positive `+` allowed. No exponent notation, infinity, hexadecimal, implicit ranges, approximate/inequality shortcuts or locale-dependent separators.
* Decimal form: optional sign, integer digits, optional dot and fractional digits. Comma grouping allowed **only** as1–3 digits followed by complete groups of exactly3 before any decimal dot:1,000.50→1000.5. Reject comma decimal1,5; leading-zero integers other than0; more than30 total digits. Strip redundant sign/leading decimal fraction zeros only in canonical math representation:12.00→12; -0→0. Never use floating-point equality.
* Optional exact units: percent sign/word percent → `percent`; USD/EUR/GBP or leading $/€/£ → that currency; millisecond(s)/ms →ms; second(s)/s →s; minute(s)→min; hour(s)→h; byte(s)→B; KB/MB/GB retain that unit exactly (case-sensitive); no scaling or implicit conversions. Bare quantity unit=`scalar`. Canonical format `<decimal>|<unit>`.12|scalar is not12|percent,1000|B is not1|KB. Unsupported units cannot be discarded; use text supported by a later policy or reject. A following ordinary noun, e.g. deployments, is not a numeric unit conversion.
* English integers: zero; one…nineteen; twenty/thirty/forty/fifty/sixty/seventy/eighty/ninety optionally followed by one…nine; `<one…nine> hundred` optionally followed by a value1–99, with optional and. Combine groups1–999 in strictly descending billion/million/thousand, each at most once; maximum999999999999. Hyphen between tens/units equals a space. Case-insensitive ASCII. Single one/first etc. are quantities even in prose; no free count exemption. Reject malformed number-word sequences rather than extracting a smaller permitted number.
* Ordinals first…nineteenth and twentieth/thirtieth/fortieth/fiftieth/sixtieth/seventieth/eightieth/ninetieth map to their integer; numeric suffix st/nd/rd/th must match the value. Decimal words, half/quarter, “a dozen”, Roman numerals, “several”, “millions” and relative/approximate counts are unsupported in1. They may not bypass the scanner as generic vocabulary.
* No newly calculated totals, percentages, conversions, counts of sources or durations are exempt. A derived value must already be explicitly present in snapshot; otherwise reject. Section enumeration is rendered by UI, never inserted into prose as a way around this rule.

### Dates

* Accept valid Gregorian YYYY-MM-DD; English Month D, YYYY / Month D YYYY; D Month YYYY. Full month names January…December or Jan/Feb/Mar/Apr/Jun/Jul/Aug/Sep/Oct/Nov/Dec, optional terminal abbreviation dot. May is May. Day suffixes are permitted only if valid. English formats normalize toYYYY-MM-DD: November25,2026 and25November2026 mean2026-11-25.
* Validate leap days and day/month ranges. Reject slash dates, missing year, two-digit year, locale month names, seasons and relative dates today/yesterday/tomorrow/last week/next month. Do not fill missing pieces from job time or current clock.
* UTC timestamp YYYY-MM-DDTHH:MM:SSZ is a timestamp date atom whose canonical retains time; a source timestamp may additionally authorize its exact calendar day as a date entry. Do not derive a different time zone/day or date range. A calendar day does not authorize an invented timestamp.
* A standalone four-digit year1500–2999 is a year-date atom `year:YYYY`, authorized only by an explicit same-year ledger entry derived from an evidence date/year. In a full CVE/version atom it is not a separate year. Other integers remain numbers.

### Versions

* v/V prefix optional;2–6 dot-separated nonnegative integer components, no component>999999 or leading zero except0. A literal `version`/`release` cue immediately before the atom forces version parsing. Optional suffix `-` or `+` followed by ASCII alphanumeric components separated by dots/hyphens is significant and must match literally apart from v/V.
* Normalize numeric components, remove trailing zero components while retaining **at least two**:1.2.0=1.2,1.0.0=1.0, but1.2.1 differs. Do not discard prerelease/build text or equate1 with1.0. Unknown versions/aliases are rejected.
* A two-component dot token is ambiguous with decimal. Explicit `version`/`release` cue chooses version; a numeric unit or immediately preceding CVSS cue chooses number. Without a cue, accept only when the same token has exactly one admissible kind in the frozen ledger; both kinds→FACT_AMBIGUOUS. A binding cannot override this. Source normalization follows the same rule; operator must resolve an ambiguous source before snapshot freeze.

### CVE identifiers

ASCII case-insensitive `CVE-[0-9]{4}-[0-9]{4,}` with no adjacency to Unicode letter/mark/digit/underscore, canonical uppercase. Preserve every ID digit, including leading zeros in the final component. No guessed CVE from a URL, “same as”, wildcard, shortened suffix or zero-width/hyphen substitute. Malformed strings beginning with CVE and number-like content fail UNSUPPORTED_FACT_FORMAT. Members must exist explicitly in evidence ledger; a plausible year/sequence does not establish membership.

### Names and closed vocabulary

* Person/company/product names are exact ledger aliases with normalized whitespace, NFC and ASCII case folding. No surname-only, initials, acronym, transliteration, translation, stemming, accent removal or inferred corporate suffix unless that literal alias is independently evidenced. Northstar Labs does not authorize Northstar or another company containing Labs.
* Independently of worker bindings, scanner consumes the longest evidence-name alias at each boundary (tie by fact ID). Before folding case, a capitalized word means a Unicode15.1 letter/mark word whose first letter is Uppercase or Titlecase; internal uppercase also makes a word name-like. A capitalized multiword expression is a maximal run of at least two such words separated by whitespace, optionally containing lowercase connectors of/the/and. It requires one complete name alias. At-sign handles and every lexical word outside the exact generic vocabulary also require an alias; no generic noun is inferred from its context.
* Exact entity cues are person/company/vendor/product/model/named/called/by, case-insensitive ASCII, as complete words. After a cue, skip whitespace and require a complete evidence-name alias at that next position; otherwise UNKNOWN_NAME, even when the next word is generic. Cues used generically, e.g. “by default” or “a product requires”, therefore must be rephrased in this narrow revision. This conservative syntactic rule avoids implementers guessing what is an entity; it is not general English understanding. Normal sentence-initial pronoun/article alone is not a name. Known names take precedence even when their spelling is also a common word.
* Unknown words fail UNKNOWN_NAME, including an apparently ordinary technical noun not in this revision's vocabulary. Do not silently expand the vocabulary from model output. A run of source-specific name words may not be covered by several fragments to invent a new compound name; require a single complete name alias. In named-entity context even a generic glossary expression requires an entity match. A single generic word outside those explicit contexts remains generic, including at sentence start; implementers must not add ad-hoc NER judgments. Numeric/date/version ambiguities still fail FACT_AMBIGUOUS. This lexical definition has the semantic limitation stated next.
* This is intentionally narrow English output. It cannot prove a real-world identity or catch every semantic use of a common word as a brand. In this contract a name means the above lexical/ledger class; content reusing allowed words to make false relationships can still pass membership and must be rejected by human review. If an owner requires an absolute semantic guarantee for all natural-language names, arbitrary prose must remain blocked; these tests must not be advertised as that guarantee.

## 4. Complete generic vocabulary allowed without evidence

`schemas/content-agent-c2/glossary.json` is the complete case-normalized vocabulary and atomic technical terms, revision c2-glossary/1. It is data, not an extensible dictionary. No implied plural/stem/synonym expansion: only listed entries. Function words permit grammar; generic technical terms do not authorize a new fact, model name, vendor or product. Month/number words are scanner grammar, not an exemption. No new numeric/date/version/entity value is ever allowed merely because it resembles a generic word.

The list includes English function words and explicitly enumerated security/analysis vocabulary such as advisory, affected, authentication, configuration, deployment(s), evidence, mitigation, risk, review, source(s), uncertainty, vulnerability, plus API/HTTP/HTTPS/JSON/TLS/SQL/CVE/CWE/CVSS as generic technical concepts. Product/company/model names (including the configured models) are **not** automatically part of article vocabulary. Saying a protocol is used by a particular product still requires supported facts. Pure punctuation has no factual authorization role; quote marks are not an escape hatch.

## 5. Shared algorithm and failure behavior

1. Validate the complete wire schema, byte/depth/text policies, immutable input and evidence hashes. Rebuild/verify ledger from its exact locations and normalization, not a worker-supplied inventory. A corrupt snapshot is INPUT_CHANGED and the job is not generated.
2. Enumerate every article field. Scan original strings and retain code-point spans. Detect all protected atoms, malformed obfuscation and unknown words under rules above, including negative/uncertainty sections. No section is exempt.
3. For each atom select its unique kind/canonical interpretation. Require one exact matching fact_binding and corresponding valid evidence fact. A missing/extra/misplaced binding rejects the document. Do not accept local_checks as authoritative.
4. Validate names, closed vocabulary and source/fragment membership. New quantities/dates/versions/CVE→FACT_NOT_IN_EVIDENCE; unknown names/words→UNKNOWN_NAME; unsupported formats→UNSUPPORTED_FACT_FORMAT; unresolved ambiguity→FACT_AMBIGUOUS; missing/overlapping bindings→UNBOUND_FACT.
5. Record only policy/version, PASS/FAIL and bounded machine codes/field+offset in private local check diagnostics. Failure API sends code/category without draft excerpts. VPS stores accepted checks and safe rejection code, not rejected body. Do not upload prompts, raw responses or lexical inventories containing private source text.
6. Worker on failure never sends complete: sends fail with LOCAL_FACT_CHECK_FAILED. VPS on a rejected complete returns422 and saves no draft. Its lease/status transaction must not pretend success; worker can then fail or expiry recovers it.

Exact error selection within facts: fields are visited title, summary, sections0…3, then future illustration_prompt; offsets ascend within a field. At an atom first check supported format, then ambiguity, name membership, other fact membership, and only then binding validity. Thus a genuinely new quantity produces FACT_NOT_IN_EVIDENCE even if its binding is also missing; a known value with no binding produces UNBOUND_FACT. After atom traversal, leftover/duplicate bindings and reference consistency are checked. This order overrides the general protocol tie-breaker and is shared by both implementations.

JSON Schema does not implement this scanner, semantic name classification, ledger extraction, hashing, span membership or truth evaluation. The JSON vectors here specify future implementation acceptance; this documentation-only change validates vector shapes, not an as-yet unwritten checker. Both implementations must pass identical semantic vectors before any real pilot.

## 6. Required pass/reject examples

Full data vectors: examples.fact-cases.json. Evidence for examples includes12 deployments, version1.2.0, November25,2026, fictional Northstar Labs/VectorGate and synthetic CVE-2026-12345.

| Output value/context | Decision | Reason |
|---|---|---|
|12 / twelve deployments|PASS|same scalar quantity, with binding|
|13 deployments|REJECT|new number|
|version1.2|PASS|1.2.0→1.2 normalization|
|version1.2.1|REJECT|new version|
|2026-11-25|PASS|same calendar day|
|November26,2026|REJECT|new date|
|11/25/2026|REJECT|unsupported date syntax, not locale-guessing|
|Northstar Labs / case-only ASCII variant|PASS|exact full name alias|
|Northstar / other suffix / new company|REJECT|alias absent|
|CVE-2026-12345|PASS|full exact canonical ID|
|CVE-2026-12346|REJECT|new ID despite same year|
|12% when only12 scalar exists|REJECT|unit not authorized|
|a calculated24 from12+12|REJECT|derived quantity absent|
|number-like Cyrillic/fullwidth digits|REJECT|unsupported numeric alphabet|
|Review the advisory.|PASS|generic vocabulary, no factual atom|
|an assertion reversing victim/vendor roles using existing names|HUMAN REVIEW STILL REQUIRED|membership alone does not verify relation/meaning|

All article fields share the rule, including title/uncertainties and any future illustration text. A schema-valid example with a deliberately new number/name/CVE is labeled semantic-invalid, never incorrectly described as a JSON Schema failure.
