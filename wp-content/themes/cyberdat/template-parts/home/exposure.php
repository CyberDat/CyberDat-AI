<?php
/**
 * "Am I affected?": works only in the browser. The field has no name and the form never submits. $args['place'], see cyberdat_exposure_place():
 * on the page of search results the words of the address are in the field already, and the promise that they stay here is left out.
 */
defined( 'ABSPATH' ) || exit;
$search = 'search' === ( $args['place'] ?? '' );
$tag    = $search ? 'h3' : 'h2';
?>
<section class="cd-panel home-exposure" id="am-i-affected" aria-labelledby="exposure-heading" data-exposure="<?php echo esc_url( rest_url( 'cyberdat/v1/exposure' ) ); ?>" data-script="<?php echo esc_url( add_query_arg( 'ver', cyberdat_theme_asset_version( '/assets/js/exposure.js' ), get_theme_file_uri( '/assets/js/exposure.js' ) ) ); ?>" data-pages="<?php echo esc_attr( wp_json_encode( cyberdat_cvss_pages( '{cve}' ) ) ); ?>" data-calculator="<?php echo esc_url( cyberdat_cvss_page_url() ); ?>">
	<div><<?php echo $tag; // h2 or h3. ?> id="exposure-heading"><?php esc_html_e( 'Am I affected?', 'cyberdat' ); ?></<?php echo $tag; ?>>
		<p><?php esc_html_e( 'Type a product, a vendor or a CVE. Your browser searches a downloaded copy of the CISA KEV catalogue, the latest CVEs, recent advisories and our stories.', 'cyberdat' ); ?><?php if ( ! $search ) { echo ' ' . esc_html__( 'What you type never leaves this page.', 'cyberdat' ); } ?></p></div>
	<div>
		<form class="exposure-form" data-exposure-form hidden>
			<label for="exposure-query"><?php esc_html_e( 'Product, vendor or CVE', 'cyberdat' ); ?></label>
			<div class="exposure-field"><input id="exposure-query" type="text" maxlength="80" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="<?php esc_attr_e( 'For example: Exchange Server 2019', 'cyberdat' ); ?>"<?php if ( $search ) { echo ' value="' . esc_attr( mb_substr( trim( get_search_query( false ) ), 0, 80 ) ) . '"'; } ?>><button type="submit"><?php esc_html_e( 'Check', 'cyberdat' ); ?></button></div>
		</form>
		<p class="exposure-summary" data-exposure-summary role="status" aria-live="polite"></p>
		<div class="exposure-results" data-exposure-results><noscript><p><?php esc_html_e( 'This check runs in your browser and needs JavaScript. You can search the CISA catalogue directly instead:', 'cyberdat' ); ?> <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" rel="noopener noreferrer">cisa.gov</a></p></noscript></div>
	</div>
</section>
