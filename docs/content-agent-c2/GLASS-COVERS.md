# Glass cover presentation — c2-cover/5

Source-only presentation changes above0a3febe1. Installation requires a separate owner command after pilot4. This task does not operate the staging queue, worker, database or site. Protocol2.3/2.2, document4/3, facts7/6, image profiles1/2, existing approval/publication fences and quotas are unchanged. The source-flags pilot hotfix is retained byte-for-byte.

## Shared facts, two layouts

Both hero1600×900 and social1200×630 consume one canonical `CDCA_Cover_Panels::display` projection of the validated article and its immutable snapshot. Normalization is idempotent and preserves original literals/proofs. Social selects one of these same panels: Affected→Fixed, otherwise Threat card (Cyber); Model card (AI). There is no separate unnormalized social data path. Missing proof never becomes an invented fact.

- Numeric exclusive three-component version ranges with a positive upper patch become a closed printed range: `>=11.4.0 <11.4.14` → `11.4.0 – 11.4.13`. A major/minor boundary does not get a guessed predecessor: retain the explicit `≥ lower · < upper` predicates. `<`/`before` becomes `< `.
- Supported stable/latest clauses become separate rows only when each bound matches an actual fixed release. Fixed values remain exact release tokens separated with ` · `, without product names or “and”.
- Unrecognized, prerelease, reversed, unsupported-disjunction or unmapped-branch syntax means the entire displayed table shows only the Fixed column, in BOTH sizes. Source vulnerable/fixed literals and references remain in data. No vulnerable interval is inferred.
- Threat card uses a maximum40-codepoint impact from attributed key_facts.impact, otherwise the attributed headline. A longer headline can supply only an explicitly present complete consequence clause after “open to”, “leads to”, “results in”, “allows”, “enables” or “gives attackers”. Negative/uncertain wording is not shortened that way. No arbitrary character prefix, raw-paragraph fallback, generated rewrite or space before punctuation. If there is no suitable phrase, omit that panel in both sizes.
- An Affected panel that only repeats product/vendor is omitted. Azure has one informative hero Threat card; no replacement fact is invented. Existing source-based Automatic eligibility and paired social priority remain unchanged.

Known exploitation/KEV/zero-day chips reuse the existing qualified policy. CWE requires the article field, an official KEV/NVD ledger fact and a literal attributed fragment. Known dates use only an actual advisory published_at or CISA dateAdded literal/approved catalog-added template, present in the article's source list. Calendar dates are checked. No first-exploitation or patch date is inferred.

Version tables require complete article rows (maximum three before explicit stable/latest expansion), vendor attribution and literal values. No source row is silently omitted. Commands must occur verbatim in how_to_check and its attributed source; original spaces are retained. Commands are drawn, never executed; no prompt/output is invented.

AI remains a conservative renderer-only adapter: Model card from explicit License/Modalities/Variants/Sizes; Benchmark/Ranking from an explicit attributed number with source; Run locally from an exact article/source command, otherwise2–3 attributed What's new items. The fictional Kestrel demo is not a real model release or an accepted general AI C2 job. The current contract remains CVE-oriented.

## Hero: flat aligned stack

All hero panels are800px wide, begin at X760 and have equal22px edge-to-edge vertical gaps. The complete stack is vertically centered, with a bounded total height of810px. There is no rotateX/rotateY, perspective homography, depth offset or per-panel width/X variation. Layout corners are axis-aligned and remain inside1600×900. Unfittable content fails closed or Automatic falls back to Simple; it is never clipped or hidden by shrinking whole panels.

Native GD crops the real background, blurs it, adds a dark translucent tint, a fine category-colored rounded border, subtle top highlight and layered transparent shadow. Rendering is at2× for smooth text/corners, followed by resampling into the flat rectangle. No HTML screenshot engine, network image generation or external font request.

Panel headings27pt, version labels22pt, version values32pt, components29pt, other main values40pt. Impact starts45pt with bounded fitting45/43/41/39pt. The left product heading wraps only at whitespace into at most two lines, stepping down by2pt until words/lines fit (64pt start,20pt floor). Vendor badge participates in width calculation. No “Managemen/t”, ellipsis or lost words. Footer has only CyberDat3B; vendor identification stays beside the product title with original aspect ratio/colors.

## Social: one panel

Social retains one panel at X555, width610px, vertically centered according to content height. Left rubric/product/vendor badge/event/footer geometry is unchanged. The existing subtle social-edge treatment is retained; no hero-style3D is added. Normalized version rows and short impact now match the corresponding hero panel exactly, with32pt values and the established readable400px preview floor. Content height is allowed to change when rows normalize; the old raw-data pixel baseline is intentionally superseded by this owner decision.

Unknown version syntax uses only Fixed, including in social. Normalization tests compare expected literal display rows, both layouts' complete panel data and the text nodes that actually get painted. Social still never squeezes several mini-panels into its canvas.

## Choice, privacy and approval

**Since 29 December 2026 Automatic is always Simple (owner's decision: no glass cards on covers), however many panels the facts would fill. The form no longer offers Glass; a cover that was approved with it keeps its picture.** Before that: the owner/editor selector stores auto/glass/plain. Automatic remains Glass when the existing source-based eligibility has at least two panels and both renditions fit; otherwise Simple. Explicit Glass with insufficient/unreadable content requires an editorial correction. Changing background, template, text or approved vendor logo rebuilds the pair and invalidates final-cover approval. Revision5 is signature-bound, so old approval cannot authorize new pixels.

Choice/resolved template/projected facts/assets remain in the private manifest with its existing32KiB bound. Up to12 representative proof refs plus full proof count/SHA are kept per panel; full references remain in the immutable document. No worker field, schema migration, public route or publication API is introduced. Plain output remains byte-identical for identical inputs.

## Isolated acceptance

The same four examples (Drupal, Xen Orchestra, Azure API Management, fictional AI Kestrel) are rendered as Glass/Simple, hero/social:16outputs. Owner mockup photos and offline logo fixtures are local demo assets, never live owner selections or approvals. Font assets are bundled Space Grotesk and unmodified DejaVu Sans Mono2.37 with their existing notices/hashes.

Tests cover canonical data equality/idempotence, exact Drupal/Xen rows, short impact, conservative unknown-range fallback, painted social values, uniform hero width/X/gaps, zero3D, frame bounds, word-only headings, original factual/security/approval regressions, category colors and one-panel social. Disposable WordPress/SQL and localhost browser fixtures do not load staging configuration. Research, map, theme, queue, production and main remain untouched.
