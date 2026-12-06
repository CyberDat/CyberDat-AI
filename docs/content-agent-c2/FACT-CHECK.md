# c2-facts/4 — deterministic protected-fact membership

Normative for both PC and VPS. Owner rule: reject a draft containing a number, date, version, CVE, CWE or person/company/product name absent from the job's immutable evidence snapshot. Worker runs this before complete; VPS independently repeats it. A worker PASS flag is never proof. This is a **conservative lexical/entity-membership contract**, not proof of entailment, absence of every hallucination or correctness of relations between supported facts. Human approval remains mandatory.

There is no free-form NER model in this contract. Two implementations must not use different LLMs, locale parsers, fuzzy matches or probabilistic name detection to decide acceptance. Unrecognized or ambiguous forms fail closed. Ordinary lowercase vocabulary is open under the owner decision of 28 November 2026. Candidate names and protected facts still require evidence; capitalization exceptions are versioned separately. No unknown-word dictionary is used.

## 1. Authority and immutable ledger

Only snapshot.sources' publisher, title, authors, published_at, updated_at and fragments.text supply facts; transport timestamps, job subject/guidance, model/provenance, filenames, arbitrary URL components and result text do not. A date appearing only in URL or snapshot.created_at is not authorized. Source links retain exact membership validation but their digits do not authorize article quantities.

VPS builds and freezes fact_ledger before claim from those source strings. Each fact has id, kind, canonical value, aliases and exact locations. Locations are JSON pointers into snapshot plus Unicode code-point [start,end) offsets into the referenced string, with source_id matching the source. Every alias must occur at a location or be a formatting-only equivalent under the rules below; canonical must be recomputable. Ledger entries may not invent a number or alias. Full person/company/product names identified in a source title or fragment must be recorded as full source-bound aliases, not just component names. Overlapping aliases are allowed and retained. The builder coalesces genuinely overlapping reviewed company/product spans in the SAME source string into their exact contiguous union (product if either is product, otherwise company); this union must itself be a valid whole-word source span. It never concatenates disjoint spans, different fields/sources, or a person with a company/product. Other names still require source-bound human identification before freeze; this is not probabilistic automatic NER. A complete name may also be supplied directly as a reviewed annotation. Existing frozen jobs are immutable: this revision never edits their ledger in place. Unknown entities require human identification in supplied evidence before queueing, not worker self-approval. A source may be wrong: its presence in the snapshot authorizes attribution, not an assertion of truth.

For names, name_type is person/company/product and canonical is the normalized name; for all other kinds name_type=null. Multiple identical canonical values/kinds are one logical authorization even if multiple fact IDs cite separate sources. Each output binding picks one supporting ID; each cited source/fragment must belong to that job and be listed in document.sources.

## 2. Text and offsets

Check title, summary and all four sections' body strings. Illustration text is disabled; if a future revision enables it, the same checks apply. Fixed section IDs/labels rendered by the site, source reference IDs/URLs and provenance are not article prose, but cannot be used to smuggle extra prose. Unknown fields fail schema. Raw HTML/Markdown links/quotes, code blocks, bidi/zero-width/control characters are rejected before facts.

Bindings refer to exact submitted strings using code points, not UTF-16 units or byte offsets; end is exclusive. Require 0<=start<end<=length, bounded sorted nonoverlapping spans per field. Positions are resolved **before** comparison normalization. Decode JSON once; no HTML, URL-percent, base64 or double decoding of prose. Reject attempted encoded fact obfuscation rather than interpreting it. NFC-normalize a comparison copy, normalize ASCII spaces/tabs/newlines to single spaces and trim; preserve a mapping back to original offsets. Do not alter stored/output strings or JCS input bytes.

Use NFC and character properties from Unicode15.1; characters unassigned in that revision are unsupported, not accepted according to whatever newer library happens to be installed. No NFKC transliteration, confusable folding, removing diacritics or invisible characters. Fold ASCII A–Z to a–z for ordinary word/name matching only; non-ASCII letters must match case and accents exactly unless another literal evidence alias exists. This avoids platform-dependent full Unicode casefold. Word boundary means Unicode letter/mark/digit or underscore membership, not ASCII regex \b. Source aliases and output must pass the same scanner; both implementations must demonstrate the pinned property/normalization behavior before the pilot.

## 3. Protected atom scanner and precedence

Left to right, select the longest recognized atom starting at an offset, tie order CVE → CWE → full date → version → numeric quantity → name. Its interior digits/words are not separately counted. Numeric-looking or entity-context text which cannot be parsed is an error, not skipped text. Produce a candidate with span, admissible kind(s) and canonical value. Require a matching binding and ledger entry. Extra, duplicate, overlapping, out-of-range or falsely typed bindings are UNBOUND_FACT. If two different kind interpretations remain possible, require an unambiguous lexical cue described below or return FACT_AMBIGUOUS; worker cannot choose a convenient kind in its binding.

### Numbers

* Decimal digits must be ASCII0–9. Other Unicode numeric characters, fractions/superscripts and mixed digit scripts yield UNSUPPORTED_FACT_FORMAT. Negative sign is ASCII `-`; positive `+` allowed. No exponent notation, infinity, hexadecimal, implicit ranges, approximate/inequality shortcuts or locale-dependent separators.
* Decimal form: optional sign, integer digits, optional dot and fractional digits. Comma grouping allowed **only** as1–3 digits followed by complete groups of exactly3 before any decimal dot:1,000.50→1000.5. Reject comma decimal1,5; leading-zero integers other than0; more than30 total digits. Strip redundant sign/leading decimal fraction zeros only in canonical math representation:12.00→12; -0→0. Never use floating-point equality.
* Optional exact units: percent sign/word percent → `percent`; USD/EUR/GBP or leading $/€/£ → that currency; millisecond(s)/ms →ms; second(s)/s →s; minute(s)→min; hour(s)→h; byte(s)→B; KB/MB/GB retain that unit exactly (case-sensitive); no scaling or implicit conversions. Bare quantity unit=`scalar`. Canonical format `<decimal>|<unit>`.12|scalar is not12|percent,1000|B is not1|KB. A word unit is consumed only as a whole Unicode word from this exact list immediately after a numeric quantity; never consume a prefix of the following word. An ordinary following noun or phrase (for example servers, deployments, systems or percentage points) leaves the preceding number scalar; that following text is scanned normally. Thus 12 servers and 30 percentage points can pass only with 12|scalar and 30|scalar respectively, not with 12|s or 30|percent. Word units are separated from their quantity by ASCII whitespace after the existing normalization; % may be attached. No new unit or conversion is inferred.
* English integers: zero; one…nineteen; twenty/thirty/forty/fifty/sixty/seventy/eighty/ninety optionally followed by one…nine; `<one…nine> hundred` optionally followed by a value1–99, with optional and. Combine groups1–999 in strictly descending billion/million/thousand, each at most once; maximum999999999999. Hyphen between tens/units equals a space. Case-insensitive ASCII. Single one/first etc. are quantities even in prose; no free count exemption. Reject malformed number-word sequences rather than extracting a smaller permitted number.
* The word `second` is a time unit (`s`) only immediately after a number, including a recognized English number phrase: `5 second`, `5 seconds`, `5 s`, `five seconds`. Without that preceding number it is the ordinal 2|scalar (`a second issue`), requiring evidence/binding as any other ordinal. The plural `seconds` alone is ordinary vocabulary, not a numerical atom.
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

### CWE identifiers

ASCII case-insensitive `CWE-[0-9]+` is a protected atom of kind `cwe`, with canonical uppercase and the same strict Unicode letter/mark/digit/underscore boundaries as CVE. Preserve every ID digit. Do not infer an ID from a URL or from a bare matching quantity. It must occur in allowed evidence fields, exist in the immutable ledger and have a matching full-span binding. An unknown well-formed ID yields FACT_NOT_IN_EVIDENCE; missing/wrong binding yields UNBOUND_FACT. Malformed number-like CWE identifiers fail UNSUPPORTED_FACT_FORMAT. A letter/mark/digit/underscore-adjacent substring is not a valid CWE atom; never extract a shorter CWE identifier from it.

### Names, ordinary vocabulary and c2-caps/2

The following rules replace only the old closed-vocabulary/name rules. Numbers, dates, versions, CVE/CWE, normalization, offsets and binding checks above are unchanged. Their recognition has precedence: an all-lowercase number/date expression is not exempt from factual checking.

1. **Longest complete alias before name construction.** At each name-scanner position, first select the longest complete matching name alias from the frozen ledger, before constructing capitalized chains, applying caps exceptions or single-word candidates. Length is in normalized Unicode code points; ties with equal canonical/kind are one authorization and may bind any supporting ID. Internal caps-listed words (API, SSL, VPN, IOS when evidenced, and so on) do not break a matching alias. Consume the entire matched span as ONE fact with ONE full-span binding; do not check or bind its internal words again. Protected non-name atoms retain section 3 precedence. Unknown name detection remains the fallback only when no complete alias matches.
   This priority must not accept a fabricated name by stitching separate aliases. After choosing an alias, an immediately adjoining name continuation separated only by whitespace or the existing connectors of/the/and cannot be discharged as another independent name: require a full alias covering that combined name, otherwise UNKNOWN_NAME. A continuation is a complete known alias, or an ordinary non-caps capital-initial name word. Punctuation or an ordinary non-name word ends that contiguous name context. Thus Quillstack Labs VectorGate fails with only the two component aliases; Quillstack Labs, VectorGate can be two separately bound facts. Caps exemptions outside an alias are unchanged.
   **Marker context.** A complete matching name alias in the frozen ledger is always a protected fact, including at sentence start, in lowercase, or when also in c2-caps/2; it needs a ledger match and a binding. The exact marker set is `named`, `called`, `vendor`, `company`, `product`, `researcher`, ASCII case-insensitive, as whole words. It replaces the old set; `by`, `model` and `person` are not markers. A word/name chain immediately following a marker must match a full evidence alias and be bound, even if entirely lowercase or listed in caps. A marker with no following word before punctuation/end creates no empty candidate. The owner explicitly confirmed marker/alias precedence over caps exemptions.
2. **Ordinary lowercase vocabulary is open.** A word of lowercase Unicode15.1 letters (plus their combining marks after NFC) is allowed without evidence unless recognized as a protected numeric/date/version/CVE/CWE atom, a known name alias, or a marker's following name. No closed lexicon, implicit vocabulary blacklist, stemming or dictionary lookup. Unknown ordinary verbs such as `lists`, `updating`, `mitigates` are allowed. Lowercase unsupported date/count forms remain subject to the unchanged protected-fact rules.
3. **Sentence start.** Detect on the NFC/ASCII-whitespace-normalized comparison copy while mapping offsets back to the original string: first word after field start (leading whitespace ignored), or after `.`, `!`, `?` followed by a space. Old ASCII tab/LF normalization can produce that space; no boundary is inferred after a plain line break without preceding punctuation, after a punctuation mark with no whitespace, or at commas/colons. Punctuation inside a recognized protected atom is not a sentence delimiter.
4. **Caps exception before ordinary candidate formation.** Exact case-sensitive entries in caps.json are permitted without evidence outside marker context and absent a matching ledger name alias. Outside an already matched complete alias, exempt entries do not themselves trigger internal-capital or capitalized-chain detection; they break fallback chains. This allows technical combinations such as `HTTP API`. It does not let a known entity or `vendor API` bypass a binding.
5. **Candidate (a):** a word whose first letter is Unicode Uppercase/Titlecase away from sentence start.
6. **Candidate (b):** a word with an Uppercase/Titlecase letter after its first letter, in any position, including sentence start (`FortiGate`, `iOS`, unlisted all-caps acronyms). Caps-listed words have the exception in rule4.
7. **Candidate (c):** a maximal chain of at least two non-exempt capital-initial words, optionally with lowercase connectors `of`, `the`, `and`, in any position, including sentence start. The whole chain must be one complete alias; do not validate it by concatenating separate names. ASCII whitespace separates words; non-ASCII separators are not silently normalized into an alias. A name-looking chain separated by non-ASCII whitespace is still a candidate and fails if no complete alias matches.
   **Leading The:** Exact `The` at sentence start, followed through ASCII-normalized whitespace by a non-exempt capital-initial word/chain, is an article outside that candidate, so `The Quillstack Foundation` scans the candidate `Quillstack Foundation` at original code-point offset 4. The following word is not granted a sentence-start exemption: `The Quillstack` is a candidate even when it is only one word. This rule applies also after `. ! ?` plus whitespace. It does not strip `The` mid-sentence, lowercase `the`, `THE`, or arbitrary other determiners. Known-alias and marker priority still wins: a full ledger alias containing `The` is protected as a whole; a marker cannot use this article rule to bypass its required full alias. Caps exceptions remain unchanged and break ordinary name chains.
8. **Candidate (d):** an @-handle, from @ through adjacent Unicode word characters (letters/marks/digits/underscore); never treat it as an ordinary word.
9. **Candidate (e):** the first word or capitalized/name-alias chain immediately after a marker in rule1, with no intervening punctuation. Prefer the longest complete evidenced alias there. If none exists, reject UNKNOWN_NAME; do not assume a generic grammatical use of that marker is safe. Unlike c2-facts/1, `by default`, `fixed by updating` and generic uses of `model` are permitted.
10. A single capital-initial word at sentence start is ordinary if it has no internal capital, is not in a capitalized chain, is not a handle/marked name, and does not match a ledger alias. For example unknown `Northstar` at field start now passes; the same word mid-sentence is a candidate and fails without evidence. This is an explicit owner-approved lexical limitation, not universal name detection.

Candidate validation: person/company/product name aliases use the existing NFC, ASCII case folding, exact non-ASCII case/accents and ASCII-whitespace normalization. Require a full alias; no short surname, initials, corporate suffix, transliteration or inferred abbreviation. A single candidate is not made ordinary by its failure to match the ledger. Unknown candidates yield UNKNOWN_NAME. Capitalized context is not inferred from worker-provided bindings.

Words with uncased letters, digit/underscore mixtures or other unsupported word forms cannot use the all-lowercase exemption merely because no capital is present; if not an allowed protected atom/name/caps entry, fail UNSUPPORTED_FACT_FORMAT. This is the existing supported-form boundary, not a new lexicon. The article language remains English; non-ASCII names still work through evidenced aliases and the unchanged NFC rules.

The checker is deterministic lexical/entity membership. It cannot prove real-world identity, semantic truth, or detect every use of an ordinary lowercase/sentence-initial word as an entity. Existing values can be recombined falsely. Human review remains mandatory; do not claim all names or hallucinations are caught.

## 4. Complete capitalization exception list

`schemas/content-agent-c2/caps.json` is normative data, revision `c2-caps/2`:

* Acronyms: API, HTTP, HTTPS, TLS, SQL, CVE, CWE, CVSS, RCE, XSS, CSRF, SSRF, DoS, DDoS, MFA, SSO, VPN, DNS, URL, JSON, XML, PoC, IoC, TTP, KEV, NVD, CISA, SSH, SAML, REST, OAuth, LDAP, RDP, SMB, FTP, SFTP, SSL, IP, TCP, UDP, OS, VM, LLM, AI, CPU.
* Weekdays: Monday, Tuesday, Wednesday, Thursday, Friday, Saturday, Sunday.
* Months: January, February, March, April, May, June, July, August, September, October, November, December.
* Pronoun: I.

Entries are exact, without implied variants, inflections, punctuation, weekday/month abbreviations or case folding. Existing abbreviated-month grammar still works inside a complete protected date. `I` is a pronoun exception in ordinary text, not authorization for an invented Roman-number quantity. Month/day words do not authorize a new full date/year. The list expands only with an owner decision and a negotiated facts-policy revision. It never overrides marker/alias priority or the number/date/version/CVE/CWE checks.

## 5. Shared algorithm and failure behavior

1. Validate the complete wire schema, byte/depth/text policies, immutable input and evidence hashes. Rebuild/verify ledger from its exact locations and normalization, not a worker-supplied inventory. A corrupt snapshot is INPUT_CHANGED and the job is not generated.
2. Enumerate every article field. Scan original strings and retain code-point spans. Detect all protected atoms, malformed obfuscation and candidate names under rules above, including negative/uncertainty sections. No section is exempt.
3. For each atom select its unique kind/canonical interpretation. Require one exact matching fact_binding and corresponding valid evidence fact. A missing/extra/misplaced binding rejects the document. Do not accept local_checks as authoritative.
4. Validate candidate names, caps exceptions and source/fragment membership. New quantities/dates/versions/CVE/CWE→FACT_NOT_IN_EVIDENCE; unknown name candidates→UNKNOWN_NAME; unsupported formats→UNSUPPORTED_FACT_FORMAT; unresolved ambiguity→FACT_AMBIGUOUS; missing/overlapping bindings→UNBOUND_FACT.
5. Record only policy/version, PASS/FAIL and bounded machine codes/field+offset in private local check diagnostics. Failure API sends code/category without draft excerpts. VPS stores accepted checks and safe rejection code, not rejected body. Do not upload prompts, raw responses or lexical inventories containing private source text.
6. Worker on failure never sends complete: sends fail with LOCAL_FACT_CHECK_FAILED. VPS on a rejected complete returns422 and saves no draft. Its lease/status transaction must not pretend success; worker can then fail or expiry recovers it.

Exact error selection within facts: fields are visited title, summary, sections0…3, then future illustration_prompt; offsets ascend within a field. At an atom first check supported format, then ambiguity, name membership, other fact membership, and only then binding validity. Thus a genuinely new quantity produces FACT_NOT_IN_EVIDENCE even if its binding is also missing; a known value with no binding produces UNBOUND_FACT. After atom traversal, leftover/duplicate bindings and reference consistency are checked. This order overrides the general protocol tie-breaker and is shared by both implementations.

JSON Schema does not implement this scanner, semantic name classification, ledger extraction, hashing, span membership or truth evaluation. The JSON vectors specify implementation acceptance. FACTS4-REVIEW.md records execution of an independent semantic reference against every vector and full-cycle prose field; schema-shape validation alone is insufficient. Both implementations must pass identical semantic vectors before any real pilot.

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
|Review the advisory.|PASS|ordinary vocabulary, no factual atom|
|an assertion reversing victim/vendor roles using existing names|HUMAN REVIEW STILL REQUIRED|membership alone does not verify relation/meaning|

All article fields share the rule, including title/uncertainties and any future illustration text. A schema-valid example with a deliberately new number/name/CVE is labeled semantic-invalid, never incorrectly described as a JSON Schema failure.
