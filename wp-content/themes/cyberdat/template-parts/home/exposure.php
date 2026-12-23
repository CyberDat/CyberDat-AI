<?php
/** "Am I affected?": works only in the browser. The field has no name and the form never submits. */
defined( 'ABSPATH' ) || exit;
?>
<section class="cd-panel home-exposure" id="am-i-affected" aria-labelledby="exposure-heading" data-exposure="<?php echo esc_url( rest_url( 'cyberdat/v1/exposure' ) ); ?>">
	<div><h2 id="exposure-heading"><?php esc_html_e( 'Am I affected?', 'cyberdat' ); ?></h2>
		<p><?php esc_html_e( 'Type a product, a vendor or a CVE. Your browser searches a downloaded copy of the CISA KEV catalogue, recent advisories and our stories. What you type never leaves this page.', 'cyberdat' ); ?></p></div>
	<div>
		<form class="exposure-form" data-exposure-form hidden>
			<label for="exposure-query"><?php esc_html_e( 'Product, vendor or CVE', 'cyberdat' ); ?></label>
			<div class="exposure-field"><input id="exposure-query" type="text" maxlength="80" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="<?php esc_attr_e( 'For example: Exchange Server 2019', 'cyberdat' ); ?>"><button type="submit"><?php esc_html_e( 'Check', 'cyberdat' ); ?></button></div>
		</form>
		<div class="exposure-results" data-exposure-results role="status" aria-live="polite"><noscript><p><?php esc_html_e( 'This check runs in your browser and needs JavaScript. You can search the CISA catalogue directly instead:', 'cyberdat' ); ?> <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" rel="noopener noreferrer">cisa.gov</a></p></noscript></div>
	</div>
</section>
