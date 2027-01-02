# Automatic CVE identity and bulletin grouping — release c2-bulletin-identity-20261220.1

Owner decisions: 19–20 December 2026. Runtime identity policy is `c2-product-identity/2`, alias audit `c2-product-aliases/1`. Normative files: `schemas/content-agent-c2/identity/` and `v2.5/`. Existing 2.4/document5/c2-facts12 snapshots and editorial decisions remain immutable and supported.

## Identity

For the exact target CVE, inspect active official CISA KEV (`cisa_original.cveID`, `vendorProject`, `product`) and stored official NVD CPE applicability. A feed's title, discovery stream, popular-products list or a different CVE cannot establish identity. Popular-products is used only for the existing CVSS9+ Blueprint admission criterion. Two records of the same CVE are one subject, not two independent reports.

Only exact NFC/casefold/whitespace normalization is automatic; CPE underscores decode to spaces. No fuzzy matching, arbitrary acronym expansion, word similarity or substring identity. A literal parenthesized acronym may be removed from a display product only when it exactly equals the initials of that product’s words; preserve the full original authoritative alias and proof. This does not authorize an arbitrary standalone acronym as a different product. Existing owner-approved product/context equivalences retain their contract file hash, locator and revision. Missing CPE does not invalidate a valid KEV anchor. When exact KEV and vulnerable-CPE product sets have exactly one common product, select it only provisionally: retain excluded candidates and proofs, and require explicit product+CVE confirmation in the vendor bulletin before admission. More than one common product, disjoint authoritative sets, a rejected CVE or a component conflicting with the product fail closed to a card. Invalid optional version bounds are omitted with an audit code, while the complete original applicability tree remains in private audit; an invalid/negated applicability structure cannot establish identity. Negated/unsupported applicability is preserved in Research but not interpreted as positive identity.

Research's additive `cyberdat-nvd-applicability/1` field preserves the NVD configurations tree, AND/OR conditions, vulnerable flags and version bounds, official API URL, record/configuration JSON SHA256 and NVD modification time. Absence of configurations preserves the old projection byte-for-byte; no CPE is manufactured or historical Research row rewritten by installation. Resource limits yield an explicit unusable annotation rather than breaking unrelated ingestion.

## Automatic alias registry

Unambiguous authoritative identities are recorded automatically. Aliases from KEV, decoded CPE and exact literal names in the retrieved vendor bulletin carry authority, source/record, locator, SHA256, extractor/policy revision and timestamp. A bulletin may add a literal alias only for an already anchored product; it cannot invent a new product identity. Full vendor+product strings are bound only where they actually occur in the selected evidence.

The private registry keeps current aliases plus a versioned append-only audit. Re-observing identical proof is idempotent. Current proof lists are bounded; older versions remain in the audit. Owner review is required only for disputed identities. Admin+nonce, current evidence hash/revision, a proven candidate and a reason are mandatory; workers cannot write aliases or resolve disputes. A later source change invalidates the old dispute resolution. No per-news manual approval of ordinary aliases is required.

## One bulletin, one product, one assignment

Group only the same exact approved HTTPS vendor advisory URL and one confirmed canonical product. Never group a vendor home page, monthly index or unrelated reports by vendor name alone. All members must have an unambiguous product identity. A member whose identity remains genuinely ambiguous after exact KEV/CPE selection stays a card until its dispute is explicitly resolved; a common name in other group members does not override this rule.

Every included CVE requires an explicit product+CVE passage in the fetched, PID-checked vendor bulletin and a frozen source/fragment binding. Missing pairs cannot be guessed from KEV membership. Exclude other products/CVEs from the selected snapshot. Duplicate Research records for one CVE collapse. The group is limited to 8 distinct CVEs; one group consumes one daily slot. Its representative Research item and all member hashes are frozen. Any member rejection/source change invalidates freshness. Deduplication covers both bulletin/product and each member CVE/product for 14 days. The global maximum remains 6 new assignments per Berlin day.

A different authoritative product on the same bulletin forms a separate subject only after its own identity and scope are certain. Uncertain fragments remain excluded with an audit reason. All ordinary Blueprint, independent-organization, sufficiency, PID, citation, role, fact and manual-approval gates still apply.

## Wire profile 2.5 / document6 / c2-facts14

The existing routes, authentication, heartbeat, lease, retry, validate, illustration profiles and rate limits are inherited from 2.4. No new worker privileges. `X-CyberDat-Protocol: 2.5` and request/capability protocol `2.5`, facts `c2-facts/14`, document revision `6`, context `c2-context/2` are required. Old 2.4 workers never claim a 2.5 job.

2.5 can describe one CVE or a bulletin group. Brief and document carry sorted unique `covered_cves` (1–8), identical to `snapshot.bulletin_group.cves`. The primary CVE is the first element. The existing typed target remains a single product/vendor; all article/scenario/fact predicates are inherited. New `bulletin_group` binds group key, exact bulletin URL/body hash, product key, member Research/source hashes and per-CVE vendor source/fragment pairs. Document cover/title still refer to the product. The server renders the complete covered CVE list as code-derived facts; prose cannot invent CVE/number/version facts.

`bulletin_group_sha256` is SHA256(exact advisory URL + NUL + normalized product key). `product_sha256` is SHA256(normalized vendor + NUL + normalized product). Fragment bindings must cover every member and may contain no undeclared CVE. Source policy is `c2-source-domains/4`; legacy 2.4 schemas, sources and snapshots keep their old revision. `group_reference.py` checks the new group predicates and delegates inherited document rules to the 2.4 story reference with the explicitly selected group-only atom grammar. Old 2.4 documents retain c2-facts/12. Native full-freeze tests additionally rederive the inherited snapshot support.

Worker implementation is a separate task: import this contract, negotiate 2.5, preserve group provenance, emit document6/covered_cves and use the same reference decisions. The VPS installation does not update or restart the PC/n8n.

## Narrow retrieval and audit

The reviewed source catalog adds only the official PSIRT endpoints needed by this batch: `www.mitel.com/support/security-advisories/`, `trust.barracuda.com/security/`, `support.pingidentity.com/s/article/`, `security-advisory.acronis.com/advisories/`. Existing approved sources retain their roles. Enabling source IDs is a separate audited operator setting. A URL found in evidence never adds itself to the allowlist.

Staging egress permits only the installed C2 transport through native `c2 enrich`, `c2 auto tick`, `c2 auto assess`, tagged HTTPS GETs, exact approved hosts/paths and robots.txt. Other code/commands/HTTP/private IP/foreign-host redirects remain blocked, except the observed exact Drupal security hop specified in c2-retrieval/1. RFC9309 robots, request/byte/time limits, DNS pinning and PID remain mandatory.

A private 0700 cache holds successful responses for at most 1 hour (100 files, 64 MiB total). A cache hit rechecks current URL admission and reruns extraction, PID, scope and sufficiency; it preserves the original retrieval timestamp/hash. No failed/denied response is a successful cached bulletin. The cache prevents repeated network collection of a shared bulletin and does not reset cumulative HTTP admission. Audited `auto assess --research=<id>` performs full compilation/schema checks without creating a job/version, changing an editor decision or publishing; actual network requests remain in the HTTP audit. Full source bodies stay private and are never committed to the public repository.

Infrastructure errors remain system_error with fixed safe diagnostic codes and deployment metadata, not content rejection. A mid-cycle PID/cache infrastructure failure exempts that enrichment attempt through a new audit entry; old history and HTTP counts remain intact. Notification dedup/recovery and quiet hours are defined by AUTO-IMPORT-OPS.md.

## Typed metadata and firmware builds (2026-12-20)

`identity/policy.json.metadata` and Python `project_metadata` / PHP `Metadata_Policy::project` are normative for the automatic projection. Registry JSON is not prose. Only CVEs in the selected subject, valid CWE atoms and a single unambiguous scalar NVD score become facts, each with its exact JSON locator. A CVSS format version (`3.1`, `4.0`) or vector is never a software version. Conflicting/invalid optional scores are omitted with `OPTIONAL_FIELD_AMBIGUOUS` / `OPTIONAL_FIELD_INVALID`; unkeyed multi-CVE metrics are omitted as `UNKEYED_METRIC`. Omitting secondary metadata cannot resolve a genuine product conflict. Official KEV identity fields are copied only from the same active, verified record and SHA256.

Protocol 2.5 / c2-facts/14 additionally recognizes a zero-padded **final** component of a four-to-six-component firmware build (for example `9.4.0.033`). Bounds are normative in `runtime-policy.json.protocols["2.5"].version_grammar`. Padding is significant: `9.4.0.033` is not interchangeable with `9.4.0.33`. Earlier policies keep their original rejection decisions. These builds are still versions: model-written version prose remains forbidden and code-derived placeholders/bindings are required. No number/date/CVE/name rule is relaxed.

Internal snapshot projection uses the destination profile’s normative maximum of 1000 fact locations for 2.4/2.5; the old 2.1 wire maximum remains 20. More than the destination maximum is still rejected.

## Host-bound bulletin extraction

Mitel MISA extraction applies only to the exact approved host/path and matching advisory heading. Keep product+CVE paragraphs for declared group members and the exact target-product version row; exclude foreign products/CVEs with reasons. A literal global recommendation may be joined to that exact row, retaining both DOM locators. A fixed build in the solution column is preserved literally; a base release is not substituted for its corrected build.

Barracuda extraction applies only to the exact approved host/path and matching CVE in the explicit advisory-information table. The Affected Product field must confirm the target. Preserve Overview context, scope relevant Guidance, and retain separate affected Firmware Version table rows. Numeric prefixes of wildcard branches are typed only from that official column or an explicit firmware/version label; table values such as `9.4.x` remain literal. Unknown ranges are not guessed. Foreign-CVE/foreign-product/secondary marketing blocks are excluded with reasons.

Both extractors send the complete cleaned bulletin container to PID **before** selected fragments become model evidence. The 30-fragment limit is unchanged; exceeding it fails rather than silently taking the first 30. Full response/container bodies remain private audit, not public fixtures or unselected model facts. Transport admission, robots, encodings, limits and redirects remain governed by ENRICHMENT-v2.1.md; these extraction rules grant no network exception.


## Retrieval amendment, 20 December

The owner-approved `c2-retrieval/1` rules in ENRICHMENT-v2.1.md and the identity policy files are normative: official verified Drupal-to-classic security redirect, private streaming single-member gzip, 5,000,000 decoded bytes, 100:1 ratio, unchanged wire/request/robots/PID bounds. Both original/final URLs and wire/decoded hashes are frozen in optional `transport_provenance` for 2.5. The final verified URL becomes the bulletin group key; the original reference remains auditable. This amendment does not fetch private snapshots into Git or enable publication. Worker2.5 must accept the new optional source provenance and `c2-source-domains/4`; old workers continue to use their separately negotiated snapshots.

## Import coverage amendment, 24 December 2026 — release c2-bulletin-identity-20261224.2 (current: .3)

Registry approved by the owner on 24 December, not installed. Revisions: identity `c2-product-identity/3`, registry `c2-source-domains/5`, generic extractor `c2-bulletin-text/1`. Snapshots frozen under `/2` and `/4` stay valid and are not recomputed; the 2.5 schemas accept both registry revisions.

**One vendor, several products.** A KEV product field that names several products of one vendor (`iOS and iPadOS`, `Portal and DXP`) is a family. Members come from the literal KEV field (`policy.json.family.split_pattern`), at most six. The joint name is the target product; a name over 40 characters is contracted from its members and never cut. The family is provisional: admission requires that the fetched official bulletin of this CVE names every member. The group then carries the optional `bulletin_group.product_family {literal, members}`, checked by `group_reference.py` and PHP `Group`. Two vendors, a placeholder (`Multiple Products`) or a missing member keep the refusal. `vendor_names` lists the spellings of one vendor in KEV and CPE; it never joins two vendors.

**Generic bulletin text.** Used only for registered vendor URLs without a host-bound extractor. It keeps passages bound to the target CVE and product, literal affected-version rows and useful sections, and records a reason for every exclusion. A versioned line that stands next to another CVE is not attributed. The version box of a repository advisory (Package, Affected versions, Patched versions) gives literal rows when both columns have the same number of lines and each fixed release has the major version of the range beside it; at most ten rows, otherwise none. The complete cleaned text still goes to PID first. A raw page that contains a credential-shaped string is not stored (`original_body_omitted`).

**Official JSON.** `official_json` maps an approved bulletin URL to the CSAF file of the same vendor (`api.msrc.microsoft.com`, `www.cisco.com/.well-known/csaf/`). The mapped address passes the same robots, HTTPS, host, path and size rules.

**Related records.** A related record without a confirmed original report is written to the audit as unverified. It is not evidence and it no longer refuses a story that has enough sources. The two-organization requirement is unchanged. Of several bulletins of the vendor, the first verified one binds the group.

**Versions.** `V1.20` and `7.0.x` in an official passage are typed as versions; CVSS numbers, percentages and sizes are not. A passage with a number that cannot be typed is excluded with a reason.

**Codes.** A record about several CVEs without one bulletin subject gets `MULTI_CVE_DIGEST` once per content hash and is not read again. Lower-case Research codes are shown in upper case (`EVIDENCE_SIZE`); `AUTO_IMPORT_FAILED` is left for errors without a safe code. A refusal known before the evidence is read is stored under the item hash and is not repeated within 24 hours.

`article_support.how_to_check_support` may be empty in 2.5: the bulletin often gives no check, and nothing is invented for it. A passage is a check only when it tells the reader to check, review, verify, confirm or determine something. The worker must accept registry `/5`, `product_family` and an empty check list before the VPS creates such jobs.

## Vendor CVE records and story admission, 24 December 2026

Owner decision of 24 December 2026. Normative files: `identity/cna-owners.json` (`c2-cna-records/1`), `v2.5/story-rules.json` (now `c2-story-derivation/3`, see the last section), `v2.5/group_reference.py`.

**Records.** The registry entry `cve-program` admits one address per CVE: `raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<Nxxx>/<CVE>.json`. Only a `PUBLISHED` record and only its container `cna` are read. The record becomes a `vendor_advisory` source when the container's `orgId` belongs to the KEV vendor in `cna-owners.json`; its independence group is the vendor's, so a bulletin and a record of one vendor count once. Any other CNA gives `CNA_NOT_VENDOR` and no source. The snapshot carries `cna_record {cve, org_id, short_name, date_updated}`; `group_reference.py` and PHP `Group` check owner, address and group again. Such a record proves its own CVE; a family of several products must still be named in it. Without an approved bulletin the record is the group's `bulletin_url`. Credits and contacts are not taken, and the raw record is not stored.

**Fields.** Description, solutions, workarounds, affected ranges, CWE. A range is written out from `version`, `lessThan` and `lessThanOrEqual` (template `cna-affected/1`). `lessThan` of an affected range is the fixed release unless the record says the default is affected. After `lessThanOrEqual` a fix is taken only from the solution text, or from a description sentence that names no affected range. A pre-release, an address or a wildcard is never a release. The table is complete or absent, at most ten rows.

**Rules /2.** A 2.5 snapshot with `derivation_policy` freezes its description passages in `article_support.attack_step_support` and its action passages in `article_support.action_support`, chosen by their place in the source: record field, bulletin section heading, KEV `requiredAction`. `mechanism_pattern` and `directive_pattern` are not used. `fix` may cite CISA KEV, but only its required action; `attack_mechanism` must cite a frozen description passage. A passage that is not in a Latin script proves nothing, because every sentence is checked against it word by word.

**Open questions.** One description sentence means the vendor gives no technical details: omission `attack_details`. `fixed_versions` is an omission only when no official text names a fix next to a number. Both must be told in `unknowns`, otherwise `SUPPORT_UNKNOWN`. Snapshots without the marker keep `c2-story-derivation/1`.

## Who says what, and what a fix is, 24 December 2026 — release c2-bulletin-identity-20261224.3

Owner task of 24 December 2026, not installed. All rules live in `v2.5/story-rules.json` and apply to snapshots with `derivation_policy` (`c2-story-derivation/3` since release .4); `group_reference.py` and PHP `CDCA_C2_Story_Rules` implement them independently, `tests/content-c2-statement-rules.test.py` compares both on the texts that went wrong. Selection and admission of stories are unchanged.

**Statements.** A sentence that credits a party must match the evidence of that party (`statements`). Exploitation: CISA when a KEV record is in the snapshot, the vendor only when its own text says so. A fix: the vendor only. A deadline: CISA only when the KEV record carries `dueDate`. "The developers have confirmed that attackers are already exploiting this weakness" for a flaw that only CISA lists is `ATTRIBUTION_ROLE`, in every field including the scenario.

**Directives.** A digit is allowed in prose in one more place: the name of a directive (`BOD 26-04 Prioritizing Security Updates Based on Risk`) written exactly as the cited CISA text writes it. The general ban stays. Words that qualify the guidance or say what it is about must stand in the cited text: "the fixed release guidance" and "CISA guidance on the fixed release" are `ATTRIBUTION_ROLE`.

**A fix without a release number.** Replaced in release .4 by the quoted step `fix` of the next section. Until then: `article_support.fix_statement` froze the vendor passage that says a fix exists, `story_support.fix_origins` repeats it. The story then carries exactly one sentence, `{vendor} reports a fix. Check the official source for details and instructions.`, bound to that passage; without it `FIX_VERSIONS_MISSING`. The omission `fixed_versions` is not frozen in that case. No notice is frozen when the vendor marks the product unsupported or plans no release (`withdrawn`).

**Version tables.** A fixed release may not lie inside the affected range of its own branch, in its own row, in another row of the component, or as a release the vendor's frozen text names as fixed (`fixed_releases`). Such a table is not frozen; a frozen one is refused with `AFFECTED_ROW_NOT_LITERAL`.

**KEV record.** `vulnerability_description` may cite CISA KEV, but only `shortDescription`. A KEV entry that names another CVE ("can be chained with CVE-...") loses that sentence and keeps its other fields. `version_grammar` is `c2-vendor-build/2`: a component may be an eight-digit date (`20261121.1943`).

**Cover line.** After the two general repair calls one more may rewrite the cover line alone: a last call with `scope: /cover_line`. Any other third repair is `REPAIR_LIMIT`.

**Evidence text.** Crash reports, register dumps and stack traces in a vendor text are excluded with `DEBUG_OUTPUT`. A commit id is not a release: the record line reads "fixed in the source code, listed by commit". A Drupal advisory carries its identity in two fields; the literal line `<project> <CVE>` names both locators, and a bulletin that proves no pair is replaced by the vendor's own record that does.

## A useful and living story, 24 December 2026 — release c2-bulletin-identity-20261224.4

Owner task of 24 December 2026, not installed. `c2-story-derivation/3` replaces /2, which was never installed. Everything below applies only to snapshots with `derivation_policy`; other jobs keep `/1`. PHP `CDCA_C2_Story_Rules` and `group_reference.py` implement it independently; `tests/content-c2-group-differential.py` compares whole documents and every sentence.

**Sentences built from facts (`code_lines`, `lines`).** The server and the worker build the same sentences from frozen facts: the fixed release with the table, a second CVE number of the same flaw, every step of the vendor, what the attack needs, the day of the vendor's record against the day of the CISA listing, ransomware use, the CISA deadline. In a story they stand word for word in one of the listed wordings, with exactly one attribution (`NOTICE`); then no other check of that field applies. Every one of them is required, otherwise `FIX_VERSIONS_MISSING` or `ACTION_STEP_MISSING`. Approved product context (`check_version`, `check_exposure`, `after_patching`) may be told on top. The quotation of the CISA directive is gone; what remains is one sentence with the deadline.

**Steps (`article_support.step_support`).** The server freezes what the vendor tells the reader to do, literally: `affected`, `record`, `fix`, `builds`, `workaround`, `no_workaround`, `advice`, `check`. All workarounds are kept whole, with settings, paths and commands; a long one is split between lines, never cut. Left out are links, sentences about policies and licences, questions, and console listings after "Example:" (a page can lose the placeholders in them). The text must stand in the cited fragment of a complete vendor source (`FACT_NOT_IN_EVIDENCE`). For the reader link targets disappear and "as described in the ... section of this advisory" becomes `[…]`.

**The vendor's record.** When the description says "upgrade to 6.1.6 or later", that release beats the bound "before 6.1.5". A sentence that gives the flaw a second CVE number stays out of the evidence text, but the number and its releases are kept in `cna_record.same_vulnerability`, the range is extended to them, and the story says it. `cna_record.date_published` is the day of the record. The CVSS vector is written out in three plain sentences (template `cna-cvss/1`).

**Document.** `what_this_means` is a list: first one `scene`, then cited facts. `how_attack_works` and `unknowns` may be empty. The scene starts with "Imagine", has three to six sentences and 80 to 150 words, names the product and holds at least four words that the official texts use about this flaw and that are not general attack vocabulary; otherwise `SCENE_GENERIC`. A sentence about the attacker, the flaw or a version must be carried by an official sentence. A find ("you notice a strange account") or a past event is `SCENARIO_TEXT_UNSUPPORTED`. The headline names somebody and what he can do; the name of a weakness class is `STYLE_HEADLINE`, also in the cover line.

**Length.** 450 to 900 words. A story with fewer checked facts is not filled up: it carries `flags: ["SHORT_ON_FACTS"]` (200 to 449 words), is accepted as a draft and shown to the editor with a note. The flag on a longer story, or a short story without it, is `STORY_LENGTH`.

**Words that count as the same.** The citation rule still wants half of the content words of a sentence in one source sentence with the same denial. A plural, a verb form and a short list of everyday words (flaw, let, run, admin) now count as the word of the source (`same_words`). The "not" inside the weakness name "not failing securely" is no denial.

**Names with digits.** The exact name of the vendor or product may carry digits when an official source of the snapshot writes it ("SMA1000 Appliances", "F5"). Every other digit stays forbidden.

**Product when KEV and CPE disagree.** The KEV product is kept for now when the KEV vendor assigns its own CVE numbers (selection reason `VENDOR_RECORD_SCOPE`). The vendor's own record must then name that product; a bulletin does not replace it. Otherwise the record stays a card with `PRODUCT_IDENTITY_CONFLICT`.

## The last round before the installation, 25 December 2026 — release c2-bulletin-identity-20261224.5

Owner task of 24 December 2026, not installed. `c2-story-derivation/4` replaces /3, which was never installed. PHP and Python implement it independently; `tests/content-c2-group-differential.py` compares 168 documents and the sentences of 56 snapshots.

**What is only possible stays possible.** "could", "may", "might" and "potentially" of the source stay in the headline, on the picture and in the text (`HEDGE_DROPPED`). A release the vendor only announces ("upcoming") is no fix: the story says that it is not out yet.

**No code, no advice in the wrong place.** Names of variables, functions and flags are refused in prose (`CODE_NAME_IN_PROSE`), advice to update belongs to `what_to_do` (`ADVICE_MISPLACED`). Names of protocols with a digit (IPv6, IKEv2) are allowed when an official text of the snapshot writes them (`digit_names`).

**A lost step is an error.** A condition, a setting, a workaround, a mitigation, a note about the fix or an announced fix that cannot be carried over stops the import with `VENDOR_STEP_LOST`. New kinds of `step_support`: `condition`, `settings`, `done` (what the vendor did itself), `unaffected`, `version` (check your version first), `pending`, `withdrawn`, `unfixed`, `eol`, `note`, `howto`, `mitigation`, `recovery`, `recovery_step`, `ioc`, `more`. Lists of `unfixed` and `unaffected` are proven line by line. Every full advisory ends with a pointer to its links and details (`more`).

**Vendor quotations keep their form.** Sentences stand in quotation marks, steps as a list, commands indented; no word is changed. `[1]` in a setting is written `\[1\]`, so that it is no citation. The renderer shows lists and command blocks.

**Tables.** An asterisk or a footnote no longer cancels a table. Releases of different parts are no "branches" of one product. Up to 40 rows. Builds of Microsoft updates are told with their KB number, a hotpatch by its name. A record line "Windows Server 2012 R2: ..." is no longer taken for a register dump.

**The vendor against itself.** "Affected through 9.0.81" beside "upgrade to 9.0.81 onwards": both stand there, and one sentence says that the texts disagree and that a later release is the safe choice (`disagree`).

**Several flaws in one bulletin.** The model writes about the lead flaw only. Every other one is told with its number, the day of the CISA listing and CISA's own description (`flaw:CVE`).

**Source code.** A fix that is only in the source code is told as such, with the hint that the update comes from the distribution or the device maker.

## One prompt, 25 December 2026 — release c2-bulletin-identity-20261225.6

Owner task of 25 December 2026, not installed. `c2-story-derivation/5` replaces /4, which was never installed. PHP and Python implement it independently; `tests/content-c2-group-differential.py` compares 192 documents and the sentences of 59 snapshots.

**Conditions.** "only present when", "if ... is configured", "when ... are configured on", "under default configuration" and "behind a reverse proxy" in a description become `condition`. "Deployments using ... are not affected" becomes `unaffected`. A description that is a change log ("In the ..., the following vulnerability has been resolved") gives no steps (`change_log`). An instruction that starts with "To determine whether" is a `check`.

**Two ways to the fix.** A release without a fix of its own names the advice of the vendor and the separate update of a component when the vendor describes one (`moved_component`). When the table is about one product that is not the one of the KEV entry, the update names it (`other_product`: Google Chrome for Chromium V8); the scene may use either name.

**The explanation of the attack.** An explainer in `how_attack_works` is checked like the scene (`explained`): a sentence about the attacker or the flaw needs an official sentence, otherwise `EXPLAINER_FACT`. An effect hung on at the end (", potentially ...") needs words of the sources too.

**What is no claim.** An aside that explains a word (`gloss`), the words of the workplace a scene has introduced, what a product protects against (`purpose`), "without a password" when an official text says that no account is needed. "does not check" may retell "unchecked" (`negation`). Names in capitals are allowed when an official text writes them exactly so, in a cited paragraph only when its own passage does; names of the ledger stay bound (`source_names`).

**Scene.** 3 to 12 sentences, 80 to 150 words, the name of the product. Other required words are gone.

**Calls.** Up to four `repair` calls (`repairs`): the story and a look at it, twice at most.

## Everyday words, 25 December 2026 — release c2-bulletin-identity-20261225.7

Owner task of 25 December 2026, not installed. `c2-story-derivation/6` replaces /5, which was never installed. PHP and Python implement it independently; `tests/content-c2-group-differential.py` compares 197 documents and the sentences of 60 snapshots.

**Word comparison.** The rule is the old one: a plural, a verb form and an everyday word for the same thing count as the word of the source. The table (`same_words.map`) now holds the everyday words writers really use (filter for neutralize, login for authentication, crash and offline for denial of service, link for URL, password for credential). Words of grammar (`same_words.grammar`: which, how, someone, instead) are not counted, "'s" is no word of its own. A source sentence is also read up to its "but", and "without valid credentials" in a source is a condition of access, no denial. "The system" and "the software" are the product by another word.

**What a scene may name.** Of two products sold under one name ("Portal and DXP", "NG/MF") a workplace runs one: "Liferay DXP" is enough (`one_of`). "Drupal" stands for "Drupal core". The hook of the cover may carry a product name shortened at a word (`cover_name`, 40 characters).

**New lines from frozen facts.** CISA's sentence that names a setting is quoted with its name (`setting`). The line about what the attacker needs has four wordings, so that articles in a row do not repeat it.

**Freezing.** "... application ... that allows ..." and "when configured with ..." are conditions. A fix that points to a "column", "matrix" or "table below" is dropped when the CVE record names the releases itself. A line may begin with a name like ".NET".

## Same name amendment, 2 January 2027

Owner decision of 2 January 2027. Revision: identity `c2-product-identity/4`. Snapshots frozen under `/2` and `/3` stay valid. Protocol 2.5, its job schema and the text of a story do not change.

**The record of the CVE decides whose product it is.** When KEV and CPE disagree, the KEV product is provisional. It is admitted when `affected` of the published record of this exact number, from `CVEProject/cvelistV5`, holds the same product, whoever assigned the number. The vendor may be spelled differently. Two names are the same only if they are equal after: case, spaces, `_` and `-`; the vendor name in front; an abbreviation in brackets at the end; one general word at the end (`policy.json.same_name`). No similarity, no substring, no acronym. `prepareScoped` uses the same comparison. Reason code of a confirmed name: `CVE_RECORD_SCOPE`. A record that is withdrawn, unavailable or of another number confirms nothing, and the refusal `PRODUCT_IDENTITY_CONFLICT` stays. An owner decision always wins.

A record of a CNA that is not in `cna-owners.json` for this product confirms the name and nothing else: it is no source of the article, no organization and no statement of the vendor.

**A silent page is no bulletin.** A vendor page without the CVE number forms no group and blocks nothing; the topic is assessed without it. The page is not asked again for a day. Two topics with the same product and the same KEV date, without a common bulletin, give one article; the second one is `DUPLICATE_14_DAYS` with the field `same_product_same_day`.

**Sources with a condition.** See `SOURCE-DOMAINS-5.md`: `github-advisory` and `cisa-csaf` are read only for a CVE whose record names them.

**A row that waits.** `waits_for_worker` in `cna-owners.json` marks an owner of numbers the running worker does not know yet. Its topics stay cards with `CNA_WAITS_FOR_WORKER` and no request is made, until the option `cdca_c2_cna_ready` names the group.

**Another look.** Attempts, requests and refusals count for the identity revision they were made under. A new revision looks at refused topics in the next cycle. Journal and decisions of the owner stay.
