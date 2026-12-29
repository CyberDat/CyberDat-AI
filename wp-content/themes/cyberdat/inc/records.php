<?php
/**
 * One window with source records for the home page and Threat Intelligence: a figure with data-drill-* opens it, the plugin
 * cyberdat-threat-analytics (staging only) answers. Without the plugin the figures are plain text and no window is printed.
 */
defined( 'ABSPATH' ) || exit;

/** Period model of the plugin, null when its records cannot be asked for. */
function cyberdat_records_model( $data = null ) {
	static $models = array();
	if ( ! function_exists( 'cdta_periods' ) || ! function_exists( 'cdta_staging' ) || ! cdta_staging() ) { return null; }
	$data = $data ?? ( function_exists( 'cyberdat_research_dashboard' ) ? cyberdat_home_projection() : null );
	if ( ! $data ) { return null; }
	$key = $data['generated_at'];
	if ( ! array_key_exists( $key, $models ) ) { $models[ $key ] = cdta_periods( $data ); }
	return is_array( $models[ $key ] ) ? $models[ $key ] : null;
}

/** The block whose figures open records names the revision they were counted from: a list of newer data then says so. */
function cyberdat_records_attributes( $model ) {
	return $model ? ' data-analytics-endpoint="' . esc_url( rest_url( 'cyberdat-analytics/v1/records' ) ) . '" data-analytics-generated="' . esc_attr( $model['generated_at'] ) . '" data-analytics-revision="' . esc_attr( $model['revision'] ) . '"' : '';
}

/** Revision of the shown projection, the same value the route /live answers with. */
function cyberdat_records_revision( $data ) {
	if ( ! empty( $data['_revision'] ) ) { return (string) $data['_revision']; }
	return $data ? (string) ( cyberdat_records_model( $data )['revision'] ?? '' ) : '';
}

/** A figure, as a button when its records can be opened. $drill: group, value and, where needed, days. */
function cyberdat_records_figure( $value, $label, $drill, $class, $attributes = '' ) {
	$number = '<span' . $attributes . '>' . esc_html( number_format_i18n( $value ) ) . '</span>';
	if ( ! $drill ) { return '<strong class="' . esc_attr( $class ) . '">' . $number . '</strong>'; }
	$out = '<strong class="' . esc_attr( $class ) . '"><button type="button" class="cd-figure" aria-haspopup="dialog"';
	foreach ( $drill as $key => $text ) { $out .= ' data-drill-' . $key . '="' . esc_attr( $text ) . '"'; }
	/* translators: %s: what is counted, for example Critical CVEs. */
	return $out . '>' . $number . '<span class="screen-reader-text"> ' . esc_html( sprintf( __( '%s: open the list', 'cyberdat' ), $label ) ) . '</span><i aria-hidden="true">→</i></button></strong>';
}

/** One word for a source that is behind or failed, '' when all is well. The exact status stays under Details. */
function cyberdat_status_word( $status ) {
	if ( false !== stripos( $status, 'error' ) || false !== stripos( $status, 'fail' ) ) { return __( 'Error', 'cyberdat' ); }
	$first = trim( explode( '·', $status )[0] );
	return '' === $first || preg_match( '/^(?:fresh|partial|projection pending|current|up to date)\b/i', $first ) ? '' : __( 'Delayed', 'cyberdat' );
}

/** "Updated 5 min ago"; the scripts keep it current. $time: seconds, 0 when nothing is known. */
function cyberdat_updated( $time, $status = '' ) {
	$word = cyberdat_status_word( $status );
	$when = $time ? sprintf( /* translators: %s: for example 5 min ago. */ __( 'Updated %s', 'cyberdat' ), '<time data-ago="' . (int) $time . '" datetime="' . esc_attr( gmdate( DATE_W3C, $time ) ) . '">' . esc_html( cyberdat_feed_time( (int) $time, false, max( time(), (int) $time ) ) ) . '</time>' ) : esc_html__( 'Not available', 'cyberdat' );
	return '<span class="cd-updated">' . $when . '</span>' . ( $word ? ' <b class="cd-late">' . esc_html( $word ) . '</b>' : '' );
}

function cyberdat_records_wanted() {
	return ( cyberdat_design_is_home() || cyberdat_is_intelligence_page() ) && function_exists( 'cdta_staging' ) && cdta_staging();
}
add_action( 'wp_enqueue_scripts', static function () {
	if ( ! cyberdat_records_wanted() ) { return; }
	// Threat Intelligence loads both already (inc/assets.php); the home page needs the same two files.
	if ( cyberdat_design_is_home() ) {
		cyberdat_design_style( 'cyberdat-analytics', '/assets/css/threat-analytics.css', array( 'cyberdat-design' ) );
		cyberdat_design_script( 'cyberdat-analytics', '/assets/js/threat-analytics.js' );
	}
	cyberdat_design_style( 'cyberdat-records', '/assets/css/records.css', array( 'cyberdat-analytics' ) );
}, 32 );
add_action( 'wp_footer', static function () {
	if ( cyberdat_records_wanted() && cyberdat_records_model() ) { cyberdat_component( 'records-dialog' ); }
}, 5 );
