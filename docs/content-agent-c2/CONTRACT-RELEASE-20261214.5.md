# c2-story-20261214.5

Protocol 2.4, document/5, c2-facts/12, c2-scenario/4 and the current c2-context/2. This release supersedes .4 for the following checks. Existing frozen inputs stay on their original release.

## Calls

Only the optional scenario step may choose a temperature in the closed interval [0, 0.7]. Record it on that call. Keep the assigned context and output limits. All other calls and the top-level parameters must match generation.parameters.

A successful scenario belongs between draft and verify of the same model and digest. A primary verify failure after scenario allows a full backup plan, draft, scenario, verify replay. Keep the failed verify, reason and both attempts in chronological order. Each call has a consecutive index, matching role and stage, its own parameters, model, digest, duration and token accounting. The accepted model is the backup. Missing replay, swapped digests, unsupported failure reasons and mixed attempts fail. The existing eight-call maximum still applies. Two four-call attempts exhaust it.

## Scenario wording

The policy combines verb and object alternatives for each of the fourteen effects. Require the exact declared effect set within the attack type. The pronoun in “look through its data” maps to read_exposed_data for data_exposure and read_site_data for site_takeover. An action outside the declared map remains denied. Apply neutral expressions only after identifying effects. “The installer was left wide open” describes a state. “Open new accounts” adds an action. Preserve the existing modal, event, entity and number guards. This is a deterministic language check with bounded synonyms.

## Cited guide names

Only in a fact field with an actual [n] marker, match the entire straight or curly double-quoted phrase verbatim against the corresponding source title or one of its attributed fragments. Mask just the opening first, First or Your followed by whitespace and a word, using one space per code point before scanning. Retain all other ledger, binding, citation and entity checks. A partial match, unquoted text or another source grants no exception. The title alone cannot substantiate the underlying claim.

The normative cases are the r5/ entries in examples.story-cases.json and examples.document-cases.json. All inputs are synthetic.
