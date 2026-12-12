# Glass cover presentation — c2-cover/3

This is a presentation-only extension above 600c8729. Protocol2.3/2.2, document4/3, facts7/6, the worker, image profiles1/2, existing approval/publication fences and quotas are unchanged. No installation or staging state change is part of this source task.

## Rendering and choice

Glass uses the editor-selected existing background pair. The server bakes the gradient, product/vendor heading, CyberDat3B footer and frosted panels into lossless WEBP at1600×900 and1200×630. There is no HTML screenshot engine, network image generation, external font request or executable markup. The visual reference is the owner's cover-glass-mockup.zip; the HTML is not copied into a runtime page.

Native GD downsamples a crop of the actual background, blurs it, adds a dark translucent tint, a fine category-colored rounded border and a layered transparent shadow. Bounded vertical strips project the panel into a weak perspective. Social has a smaller angle. Text uses bundled Space Grotesk; commands use the unmodified bundled DejaVu Sans Mono2.37 (Bitstream Vera notice included, hashes in ASSETS.json). Vendor pixels/colors/aspect ratio remain unchanged and only an approved library logo is eligible. The footer has only CyberDat.

The owner/editor selector stores `auto`, `glass` or `plain`. Automatic is the default: use Glass when at least two sourced panels are available and both renditions fit without clipping; otherwise keep the existing simple panel. Explicit Glass with insufficient/unreadable data fails closed; the editor can select Simple. The paired choice is deterministic, not random rotation. A template change requires Rebuild; attempting to approve different pending controls is refused. Choice, resolved template, projected facts and asset revision are signature-bound. Rebuilding resets final-cover approval. Changing background or approved logo preserves the editor's choice for the same document. No migration or worker field is introduced.

Plain output is byte-identical to600c8729 for the same eight demo inputs (four articles × two sizes). Revision3 deliberately does not inherit approval of older pixels. No posts are published by this feature.

## Factual projection

Panels read the already server-validated article and its immutable snapshot. The editable cover claim is not a source for panel facts. References must resolve to real selected source fragments. Missing/unattributed/oversized values are omitted; there are no placeholder claims or fabricated command output. Up to12 representative proof references plus the full proof count/SHA256 are kept per panel; full references remain in the immutable document. The private manifest keeps its32KiB bound.

Cyber panels:

- **Threat card:** verbatim article impact, TLDR or first paragraph, with its source references. Exploitation/KEV/zero-day chips reuse the existing qualified policy; CWE also requires the article field, an official KEV/NVD ledger fact and a literal attributed fragment. Known dates use only an actual advisory published_at or CISA dateAdded literal/approved catalog-added template, present in the article's source list. Calendar dates are checked. No first-exploitation or patch date is inferred; absent milestones stay absent. Known dates are sorted, not padded into a fictitious four-step chronology.
- **Affected → Fixed:** complete article table (maximum three rows), vendor references and literal vulnerable/fixed values; no partial version table is silently displayed. Fixed cell presentation extracts only the literal release tokens, using middle dots; the original cell remains as fixed_literal. Unknown/negative fixes are never painted as fixed releases. Without a table, **Affected** can show the attributed product and a vendor actually mentioned by the article and source.
- **How to check:** only a backtick command actually present in how_to_check and exactly present in its attributed fragment. Monospace retains the original spaces and never adds `$`, output or explanatory shell comments. Commands are drawn, never executed. A general interface instruction is not converted into a fabricated command.

AI panels:

- **Model card:** only explicitly labelled License / Modalities / Variants / Sizes clauses in attributed article text, also literal in the source.
- **Benchmark / Ranking:** an explicit `Benchmark: name; score: number; variant: name` (or rank) clause, literal in the referenced source, with the source title displayed. No unlabeled scores, invented percentages, comparative bars or ordering.
- **Run locally:** an exact command in how_to_check/what_to_do and its source; otherwise **What's new** can reuse two or three attributed article TLDR items.

Current C2 is still a CVE-oriented contract and has no generic AI model-card schema. These conservative text projections do not add one. The fictional Kestrel AI example is clearly marked as a render-only fixture, not a valid new C2 job or a real model release. It is never queued or submitted. A future general AI article workflow remains separate contract work.

## Social and overflow

Social has exactly one main panel: versions, else threat (Cyber); model card (AI). If a usable social panel cannot be built, Automatic chooses Plain for the pair. Three reduced panels are never squeezed into social. Social panel values are32pt; the measured capital height after worst-case perspective and1200→400 scaling is at least9px in the acceptance cases. Labels may be smaller. The left event wraps to at most two balanced lines and retains the60-codepoint limit. Long names wrap, with bounded type sizes. No ellipsis or lost words is introduced. If physical space is insufficient, choose Simple or require editorial rewording; no unreadable font shrink or clipping.

## Isolated acceptance

The four local examples are Drupal, Xen Orchestra, Azure API Management and a synthetic AI article. Render both Glass/Plain and hero/social:16outputs. They use owner-provided mockup background photos and local official-logo fixtures, never a live library approval. AI benchmark/model values are synthetic and labelled outside the cover on the contact sheet. No factual numbers from the mockup JPG are copied as real news claims.

Tests cover source omission, commands/spacing/no output, version/CWE provenance, date scope, numerical benchmark sources, templates/approval/idempotency, exact Plain baseline, category colors, long text and one-panel social. Native WordPress and browser tests use only disposable Unix-socket databases and localhost previews. Staging, queue, timers, safety, Research, theme, production and main are not changed.
