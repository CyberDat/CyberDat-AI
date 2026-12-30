<?php
/** The only window with source records; assets/js/threat-analytics.js fills it as text. */
defined( 'ABSPATH' ) || exit;
?>
<dialog class="ta-dialog" data-analytics-dialog data-cvss-page="<?php echo esc_url( cyberdat_cvss_page_url() ); ?>" aria-labelledby="ta-title"><div class="ta-header"><div><p class="eyebrow">VERIFIED SOURCE RECORDS</p><h2 id="ta-title" data-ta-title>Threat records</h2></div><button type="button" data-ta-close aria-label="Close threat records">Close ×</button></div>
<div class="ta-switch" role="group" aria-label="Source" data-ta-switch hidden></div>
<details class="ta-more"><summary>Details</summary><p class="ta-scope">Partial local NVD. Not indexed locally does not mean absent globally. Not in KEV does not prove no exploitation.</p></details>
<form class="ta-form" data-ta-form><label>Search CVE ID<input name="q" maxlength="32" placeholder="CVE-2026-" autocomplete="off" pattern="[A-Za-z0-9-]{0,32}"></label><label>Sort<select name="sort"><option value="date_desc">Newest source date</option><option value="date_asc">Oldest source date</option><option value="severity_desc">Severity (selected CVSS)</option><option value="cvss_desc">CVSS score</option></select></label><button type="submit">Apply</button></form>
<p role="status" aria-live="polite" data-ta-status></p><button type="button" data-ta-refresh hidden>Refresh current selection</button><div class="ta-results" data-ta-results></div>
<nav class="ta-pagination" aria-label="Record pages"><button type="button" data-ta-page="previous">Previous</button><span data-ta-page-label></span><button type="button" data-ta-page="next">Next</button></nav></dialog>
