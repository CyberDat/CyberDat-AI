<?php
/** Editorial policy and use of AI. */
defined( 'ABSPATH' ) || exit;
?>
<p><strong>In short.</strong> AI writes the first draft from official sources. A person reads it, decides whether it goes online and is responsible for it. No article is published without that decision.</p>

<h2>Where our facts come from</h2>
<p>We use the vendor's own notice, the official vulnerability records (CVE, NVD, the CISA list of exploited vulnerabilities), security authorities, and the researchers who found the flaw. Every article links to its sources. We do not rewrite articles from other news sites.</p>

<h2>How an article is made</h2>
<ol>
<li>Our software collects official notices and proposes topics.</li>
<li>An AI model on our own computer writes a draft from those sources.</li>
<li>Software compares CVE numbers, versions, dates and names in the draft with the sources. Other AI tools also help us look for errors.</li>
<li>A person reads the draft, has it corrected or rejects it, and approves what goes online.</li>
</ol>

<h2>Pictures</h2>
<p>Most of our article pictures are drawn by an AI model. They carry the label "AI illustration" and are not photos of real events.</p>

<h2>What we leave out</h2>
<p>We explain how an attack works so that you can protect yourself. We do not publish ready-made attack code. If something is not known, we say so.</p>

<h2>Corrections</h2>
<p>If you find a mistake, write to <a href="mailto:info@cyberdat.eu">info@cyberdat.eu</a> with the link to the article. We check it and correct the article. If the correction changes the meaning, we say in the article what was changed and when.</p>

<h2>Independence</h2>
<p>Nobody pays us to write about a product or to leave something out. CyberDat shows no advertising at the moment. If that changes, advertising and partner links will be clearly marked.</p>

<h2>Who is responsible</h2>
<p>The person named in the <?php echo cyberdat_legal_link( 'impressum', 'Impressum' ); // phpcs:ignore WordPress.Security.EscapeOutput ?> has editorial responsibility for everything on CyberDat.</p>
<?php cyberdat_legal_changed(); ?>
