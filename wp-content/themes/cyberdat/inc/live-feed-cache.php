<?php
/** Last good NVD list. Visitors only read; Research CLI completion refreshes a private atomic file. */
defined( 'ABSPATH' ) || exit;

function cyberdat_live_feed_cache_dir() {
	if ( defined( 'CYBERDAT_LIVE_FEED_CACHE_DIR' ) ) { return CYBERDAT_LIVE_FEED_CACHE_DIR; } // Isolated tests / operator configuration only.
	return '/var/www/cyberdat-staging/public' === rtrim( ABSPATH, '/' ) ? '/var/lib/cyberdat-staging/tmp/live-feed' : '';
}
function cyberdat_live_feed_cache() {
	$dir = cyberdat_live_feed_cache_dir();
	if ( ! $dir || is_link( $dir ) || is_link( $dir . '/nvd.json' ) || ! is_file( $dir . '/nvd.json' ) || ! is_readable( $dir . '/nvd.json' ) ) { return null; }
	try {
		if ( filesize( $dir . '/nvd.json' ) > 262144 ) { return null; }
		$data = json_decode( file_get_contents( $dir . '/nvd.json' ), true, 32, JSON_THROW_ON_ERROR );
		return is_array( $data ) && 1 === ( $data['schema'] ?? null ) && is_int( $data['generated_at'] ?? null ) && preg_match( '/^[a-f0-9]{64}$/D', $data['revision'] ?? '' ) && is_array( $data['items'] ?? null ) && count( $data['items'] ) <= 100 ? $data : null;
	} catch ( Throwable $error ) { return null; }
}

/** Never called from a page, REST or AJAX request. No fetch of external sources and no Research writes. */
function cyberdat_live_feed_refresh_nvd() {
	if ( ! defined( 'WP_CLI' ) || ! WP_CLI || ! function_exists( 'cdta_records' ) || ! function_exists( 'cdta_staging' ) || ! cdta_staging() ) { return 'unavailable'; }
	$dir = cyberdat_live_feed_cache_dir();
	if ( ! $dir || is_link( $dir ) || ( ! is_dir( $dir ) && ! @mkdir( $dir, 0700, true ) ) || is_link( $dir . '/refresh.lock' ) ) { return 'unavailable'; }
	$lock = @fopen( $dir . '/refresh.lock', 'c' );
	if ( ! $lock ) { return 'unavailable'; }
	@chmod( $dir . '/refresh.lock', 0600 );
	if ( ! flock( $lock, LOCK_EX | LOCK_NB ) ) { fclose( $lock ); return 'busy'; }
	$temp = null;
	try {
		// Fresh read after the Research command, not the per-request projection memo.
		$projection = cyberdat_research_dashboard();
		if ( ! is_array( $projection ) || empty( $projection['_revision'] ) || empty( $projection['generated_at'] ) ) { return 'unavailable'; }
		$previous = cyberdat_live_feed_cache();
		if ( $previous && $previous['revision'] === $projection['_revision'] ) { return 'unchanged'; }
		$items = array();
		$revision = '';
		foreach ( array( 'High', 'Critical' ) as $severity ) {
			$batch = cdta_records( cdta_filters( array( 'group' => 'severity', 'value' => $severity, 'sort' => 'date_desc', 'per_page' => 50, 'revision' => $revision ) ) );
			if ( ! is_array( $batch ) || ( $batch['revision'] ?? null ) !== $projection['_revision'] || ( $batch['generated_at'] ?? null ) !== $projection['generated_at'] || ! is_array( $batch['items'] ?? null ) || count( $batch['items'] ) > 50 ) { throw new RuntimeException( 'inconsistent_projection' ); }
			$revision = $batch['revision'];
			foreach ( $batch['items'] as $row ) {
				if ( ( $row['source'] ?? '' ) !== 'nvd' || ! in_array( $row['severity'] ?? '', array( 'High', 'Critical' ), true ) || ! preg_match( '/^CVE-\d{4}-\d{4,}$/D', $row['id'] ?? '' ) ) { continue; }
				$item = array( 'source' => 'nvd', 'id' => $row['id'], 'cve_ids' => array( $row['id'] ), 'severity' => $row['severity'], 'published' => $row['published'], 'url' => $row['url'], 'title' => $row['title'], 'summary' => $row['description'] );
				if ( cyberdat_signal_text( $item ) ) { $items[ $item['id'] ] = $item; }
			}
		}
		if ( ! $items ) { return 'empty'; } // Keep the last good file; without one, pages use the projection.
		usort( $items, static function ( $a, $b ) { return strcmp( $b['published'], $a['published'] ) ?: strcmp( $a['id'], $b['id'] ); } );
		$data = array( 'schema' => 1, 'revision' => $revision, 'generated_at' => $projection['generated_at'], 'built_at' => time(), 'items' => array_slice( $items, 0, 60 ) );
		$text = json_encode( $data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES );
		if ( strlen( $text ) > 262144 ) { throw new RuntimeException( 'cache_size' ); }
		$temp = tempnam( $dir, '.nvd-' );
		if ( false === $temp || dirname( $temp ) !== $dir || ! chmod( $temp, 0600 ) || file_put_contents( $temp, $text ) !== strlen( $text ) || ! rename( $temp, $dir . '/nvd.json' ) ) { throw new RuntimeException( 'cache_write' ); }
		$temp = null;
		return 'updated';
	} catch ( Throwable $error ) { return 'failed'; }
	finally { if ( $temp && is_file( $temp ) ) { unlink( $temp ); } flock( $lock, LOCK_UN ); fclose( $lock ); }
}

if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI' ) ) {
	// Existing Research timers invoke this command family with the active theme loaded.
	WP_CLI::add_hook( 'after_invoke:cyberdat-research', 'cyberdat_live_feed_refresh_nvd' );
}
