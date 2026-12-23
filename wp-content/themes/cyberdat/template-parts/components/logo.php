<?php
/** The approved 3B logo, unchanged, with a light sweep and node pulses on top (CSS only: once on load, again on hover). */
defined( 'ABSPATH' ) || exit;
$logo = get_theme_file_uri( '/assets/branding/3b/cyberdat-3b-horizontal-dark-bg.svg' );
?>
<span class="cd-logo">
	<img class="site-brand__logo" src="<?php echo esc_url( $logo ); ?>" width="960" height="304" alt="<?php esc_attr_e( 'CyberDat', 'cyberdat' ); ?>" decoding="async">
	<span class="cd-logo__fx" aria-hidden="true"><b></b><i></i><i></i><i></i><i></i><i></i><i></i></span>
</span>
