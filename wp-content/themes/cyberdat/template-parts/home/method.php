<?php
/** How a story is made. */
defined( 'ABSPATH' ) || exit;
$steps = array(
	array( __( 'Research', 'cyberdat' ), __( 'Verified sources', 'cyberdat' ), __( 'CISA KEV, NVD, vendor advisories and CERT bulletins, collected on a schedule.', 'cyberdat' ) ),
	array( __( 'Verify', 'cyberdat' ), __( 'Facts from data', 'cyberdat' ), __( 'Versions and CVE numbers come from the source data, never from a model.', 'cyberdat' ) ),
	array( __( 'Explain', 'cyberdat' ), __( 'Plain language', 'cyberdat' ), __( 'A human editor approves every story before it goes live.', 'cyberdat' ) ),
);
?>
<section class="home-section" aria-labelledby="method-heading">
	<h2 id="method-heading" class="screen-reader-text"><?php esc_html_e( 'How we work', 'cyberdat' ); ?></h2>
	<ol class="cd-panel home-method"><?php foreach ( $steps as $step ) : ?><li><span><?php echo esc_html( $step[0] ); ?></span><h3><?php echo esc_html( $step[1] ); ?></h3><p><?php echo esc_html( $step[2] ); ?></p></li><?php endforeach; ?></ol>
</section>
