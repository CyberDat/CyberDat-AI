<?php
/** Home page signals from the cached Research projection and published stories. No request, no write, no estimate. */
defined( 'ABSPATH' ) || exit;

function cyberdat_home_projection() {
	static $data = false;
	if ( false === $data ) { $data = function_exists( 'cyberdat_research_dashboard' ) ? cyberdat_research_dashboard() : null; }
	return is_array( $data ) && isset( $data['feed'], $data['chart_series'], $data['generated_at'] ) ? $data : null;
}

/**
 * The newest signals, $per_kind of every kind, so that one busy source cannot push a KEV addition out. Of the many new
 * CVEs only those rated Critical or High, or listed in KEV.
 * Row: kind, label, title, url, time, exploited, first (the newest of its kind: a phone shows only these).
 */
function cyberdat_home_signals( $per_kind = 2 ) {
	$data  = cyberdat_home_projection();
	$names = function_exists( 'cdra_sources' ) ? cdra_sources() : array();
	$rows  = array();
	foreach ( $data['feed'] ?? array() as $item ) {
		$time = strtotime( ( $item['published'] ?? '' ) . ' UTC' );
		if ( ! $time || $time > $data['generated_at'] || empty( $item['title'] ) || ! preg_match( '~^https://~i', $item['url'] ?? '' ) ) { continue; }
		$source = $item['source'];
		if ( 'kev' === $source ) {
			$kind  = 'kev';
			$label = __( 'Added to CISA KEV', 'cyberdat' );
		} elseif ( 'nvd' === $source ) {
			if ( empty( $item['kev'] ) && ! in_array( $item['severity'], array( 'Critical', 'High' ), true ) ) { continue; }
			$kind  = 'cve';
			/* translators: %s: CVSS severity, for example Critical. */
			$label = sprintf( __( 'New CVE · %s', 'cyberdat' ), $item['severity'] );
		} else {
			$kind  = 'advisory';
			$label = $names[ $source ]['name'] ?? __( 'Advisory', 'cyberdat' );
		}
		$rows[] = array( 'kind' => $kind, 'label' => $label, 'title' => $item['title'], 'url' => $item['url'], 'time' => $time, 'exploited' => 'kev' === $kind || ! empty( $item['kev'] ) );
	}
	foreach ( cyberdat_stories( $per_kind ) as $story ) {
		$rows[] = array( 'kind' => 'story', 'label' => __( 'Published on CyberDat', 'cyberdat' ), 'title' => get_the_title( $story ), 'url' => get_permalink( $story ), 'time' => (int) get_post_time( 'U', true, $story ), 'exploited' => false );
	}
	usort( $rows, static function ( $a, $b ) {
		return ( $b['time'] <=> $a['time'] ) ?: ( $b['exploited'] <=> $a['exploited'] ) ?: strcmp( $a['url'], $b['url'] );
	} );
	$out  = array();
	$used = array();
	foreach ( $rows as $row ) {
		$used[ $row['kind'] ] = ( $used[ $row['kind'] ] ?? 0 ) + 1;
		$row['first'] = 1 === $used[ $row['kind'] ];
		if ( $used[ $row['kind'] ] <= $per_kind ) { $out[] = $row; }
	}
	return $out;
}

/** The last $days of the projection's two daily series, [date => [nvd, kev]]; null without a complete window. */
function cyberdat_home_timeline( $days = 14 ) {
	$series = cyberdat_home_projection()['chart_series'] ?? array();
	$nvd    = array_slice( $series['nvd'] ?? array(), -$days, null, true );
	$kev    = array_slice( $series['kev'] ?? array(), -$days, null, true );
	if ( count( $nvd ) !== $days || array_keys( $nvd ) !== array_keys( $kev ) || 0 === array_sum( $nvd ) + array_sum( $kev ) ) { return null; }
	$out = array();
	foreach ( $nvd as $date => $count ) { $out[ $date ] = array( 'nvd' => (int) $count, 'kev' => (int) $kev[ $date ] ); }
	return $out;
}
