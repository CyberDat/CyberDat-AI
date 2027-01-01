<?php
/** Five synthetic drafts of every age with drawn backgrounds, and a topic without a draft. php /repo/preview/queue/seed.php in the web container (up.sh) */
if ( PHP_SAPI !== 'cli' ) { exit; }
$_SERVER['HTTP_HOST'] = '127.0.0.1'; require '/var/www/html/wp-load.php';
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND || ! class_exists( 'CDCA_C2_Store', false ) ) { exit( 1 ); }
global $wpdb; wp_set_current_user( 1 ); CDRA_Store::install(); ( new CDRA_Discovery_Store() )->install(); CDCA_Store::install(); CDCA_Evidence_Store::install(); $s = new CDCA_Store(); $charset = $wpdb->get_charset_collate();
foreach ( CDCA_C2_Store::c2Schemas( $s->p, $charset ) as $ddl ) { $wpdb->query( str_replace( 'CREATE TABLE ', 'CREATE TABLE IF NOT EXISTS ', $ddl ) ); }
foreach ( $wpdb->get_col( "SHOW TABLES LIKE '{$wpdb->prefix}cd_a_%'" ) as $t ) { if ( $t !== $wpdb->prefix . 'cdra_state' ) { $wpdb->query( "TRUNCATE $t" ); } } // the stand starts from the beginning every time
foreach ( array( 'illustrations', 'covers', 'branding' ) as $d ) { $d = '/var/lib/cyberdat-staging/content-c2/' . $d; if ( ! is_dir( $d ) ) { mkdir( $d, 0700, true ); } foreach ( array_diff( scandir( $d ), array( '.', '..' ) ) as $f ) { unlink( $d . '/' . $f ); } }
$vendor = CDCA_Logo_Library::validate( array( 'id' => 'vates', 'display_name' => 'Vates', 'domains' => array( 'vates.tech' ), 'aliases' => array() ) ); $vendor['searched_at'] = time(); $vendor['search_error'] = 'LOGO_NOT_FOUND';
update_option( CDCA_Logo_Library::OPTION, array( 'revision' => 1, 'vendors' => array( 'vates' => $vendor ) + ( isset( $stand_logos ) ? $stand_logos() : array() ) ), false ); update_option( 'cdca_cover_compositor_enabled', true, false );
$items = $wpdb->prefix . 'cdra_'; $S = '/repo/schemas/content-agent-c2/'; $read = static fn( $f ) => json_decode( file_get_contents( $f ) );
$pages = $read( $S . 'v2.5/example.page.json' ); $story = $read( $S . 'v2.4/example.story.json' ); $group = $read( $S . 'v2.5/example.group.json' ); $old = $read( $S . 'v2.3/example.explained-cycle.json' );
$drafts = isset( $stand_drafts ) ? $stand_drafts( $group, $pages, $read ) : array( // seed-source.php brings its own
	array( 'Xen Orchestra: a login bypass, document 8', $group->input, $pages->group->document, 'c2-page/1' ),
	array( 'An investigation, document 8', $read( '/repo/tests/fixtures/content-c2-investigation/example.json' )->input, $pages->investigation->document, 'c2-page/1' ),
	array( 'Document 6', $group->input, $group->result->document, 'c2-facts/14' ),
	array( 'Document 5', $story->input, $story->result->document, 'c2-facts/12' ),
	array( 'Document 4', $old->claim_response->job->input, $old->complete->result->document, 'c2-facts/7' ),
	array( 'A topic without a draft', null, null, '' ),
);
$draw = static function ( int $w, int $h, int $n ): string { // a dark background as the worker sends it: the right side shows, the left stays calm
	$i = imagecreatetruecolor( $w, $h ); $c = array( array( 18, 92, 104 ), array( 96, 58, 24 ), array( 40, 56, 118 ), array( 88, 30, 54 ) )[ $n % 4 ];
	for ( $x = 0; $x < $w; $x += 4 ) { $k = 0.18 + 0.82 * max( 0, $x / $w - 0.35 ) / 0.65; imagefilledrectangle( $i, $x, 0, $x + 3, $h, imagecolorallocate( $i, (int) ( $c[0] * $k ), (int) ( $c[1] * $k ), (int) ( $c[2] * $k ) ) ); }
	for ( $r = 0; $r < 7; $r++ ) { $y = (int) ( $h * ( 0.1 + 0.12 * $r ) ); imagefilledrectangle( $i, (int) ( $w * 0.62 ), $y, (int) ( $w * 0.94 ), $y + (int) ( $h * 0.09 ), imagecolorallocate( $i, 14, 20, 26 ) ); for ( $q = 0; $q < 9; $q++ ) { imagefilledellipse( $i, (int) ( $w * ( 0.65 + 0.03 * $q ) ), $y + (int) ( $h * 0.045 ), 10, 10, imagecolorallocate( $i, 60 + 20 * ( ( $q + $r + $n ) % 5 ), 210, 190 ) ); } }
	ob_start(); imagepng( $i, null, 9 ); return CDCA_C2_Image::container( ob_get_clean(), true, 1572864 )[1];
};
$images = cdca_images_service( $s ); $clock = time() - 7200; $s->clock = static function () use ( &$clock ) { return $clock; }; $uuid = static fn() => wp_generate_uuid4(); $worker = 'stand-worker'; $key = $uuid();
foreach ( $drafts as $n => list( $title, $input, $document, $policy ) ) {
	$url = 'https://example.com/stand/' . $n; $when = gmdate( 'Y-m-d H:i:s', $clock ); $hash = hash( 'sha256', $title );
	$payload = array( 'source' => 'cisa-advisories', 'original_title' => $title, 'summary' => str_repeat( 'Synthetic advisory text for the local stand, no real event. ', 4 ), 'canonical_url' => $url, 'publisher' => 'Synthetic publisher', 'published' => gmdate( 'c', $clock ), 'cve_ids' => array( 'CVE-2026-1234' . $n ) );
	$wpdb->insert( $items . 'items', array( 'source' => 'cisa-advisories', 'source_key' => $hash, 'source_id' => $title, 'url_key' => hash( 'sha256', $url ), 'canonical_url' => $url, 'content_hash' => $hash, 'payload' => wp_json_encode( $payload ), 'source_updated' => $when, 'published' => $when, 'first_seen' => $when, 'last_seen' => $when, 'editorial_status' => 'ready_for_content_agent', 'approved_hash' => $hash, 'reasons' => '[]' ) );
	$item = (int) $wpdb->insert_id; $wpdb->insert( $items . 'discovery', array( 'item_id' => $item, 'stream' => 'security', 'topic_id' => hash( 'sha256', 'item:' . $item ), 'metadata' => '{}', 'published' => $when ) );
	$id = $s->create( cdca_selected_evidence( $item ), 'news', false, 'user:1' ); if ( ! $document ) { continue; }
	$input = unserialize( serialize( $input ) ); $input->job_id = $id; $sha = CDCA_C2_JSON::hash( $input ); $doc = CDCA_C2_JSON::canonical( $document ); $dsha = CDCA_C2_JSON::hash( $document );
	$quality = array( 'input_sha256' => $sha, 'evidence_sha256' => $input->evidence_sha256, 'worker_id' => $worker, 'key_id' => $key, 'provenance' => array( 'model' => 'synthetic' ), 'server_checks' => array( 'facts_valid' => true, 'policy' => $policy ) );
	$wpdb->insert( $s->p . 'versions', array( 'job_id' => $id, 'version' => 1, 'submission' => hash( 'sha256', 'stand' . $id ), 'document_hash' => $dsha, 'document' => $doc, 'quality' => wp_json_encode( $quality ), 'is_mock' => 0, 'created' => $clock ) );
	$wpdb->insert( $s->p . 'c2_snapshots', array( 'job_id' => $id, 'revision' => 1, 'input_json' => CDCA_C2_JSON::canonical( $input ), 'input_hash' => $sha, 'source_hash' => $hash, 'brief_hash' => $hash, 'legacy_brief' => '{}', 'created' => $clock, 'actor' => 'stand' ) );
	$s->write( $id, array( 'status' => 'draft_ready', 'revision' => 2 ) );
	if ( 'cyberdat-ai-news-document/1' === $document->schema ) { $wpdb->update( $s->p . 'jobs', array( 'template' => 'ai_news' ), array( 'id' => $id ) ); }
	$request = $read( $S . 'v2.3/example.illustration-prepare.json' ); $request->job_id = $id; $request->document_sha256 = $dsha; $request->request_id = $uuid(); $request->idempotency_key = $uuid(); $bytes = array();
	if ( isset( $stand_first ) ) { $request->variants[] = unserialize( serialize( $request->variants[0] ) ); } // four backgrounds, as the worker draws them
	foreach ( $request->variants as $k => $v ) { $v->variant_id = $uuid(); if ( 'cyberdat-ai-news-document/1' === $document->schema ) { $v->section_style = 'ai_news'; } foreach ( array( 'hero' => array( 1600, 900 ), 'social' => array( 1200, 630 ) ) as $r => $z ) { $b = $draw( $z[0], $z[1], $k + $n ); $v->$r = (object) array( 'mime' => 'image/png', 'width' => $z[0], 'height' => $z[1], 'bytes' => strlen( $b ), 'sha256' => hash( 'sha256', $b ) ); $bytes[ $v->variant_id . $r ] = $b; } }
	$clock += 61; $batch = $s->tx( fn() => $images->prepare( $worker, $key, $request ) );
	foreach ( $request->variants as $v ) { foreach ( array( 'hero', 'social' ) as $r ) { $clock += 15; $b = $bytes[ $v->variant_id . $r ]; $s->tx( fn() => $images->upload( $worker, $key, $batch->batch_token, $batch->batch_id, $v->variant_id, $r, $b, array( 'content-type' => 'image/png', 'content-length' => (string) strlen( $b ), 'x-content-sha256' => $v->$r->sha256 ) ) ); } }
	$s->tx( fn() => $images->command( 'commit', $worker, $key, $batch->batch_token, CDCA_C2_JSON::object( array( 'schema' => 'cyberdat-content-illustration-command/1', 'protocol' => '2.3', 'request_id' => $uuid(), 'idempotency_key' => $uuid(), 'batch_id' => $batch->batch_id, 'document_sha256' => $dsha ) ) ) );
	if ( isset( $stand_first ) ) { $t = microtime( true ); wp_set_current_user( 0 ); $done = cdca_images_first( $s, $batch->batch_id, $images ); wp_set_current_user( 1 ); printf( "first background %s in %.2f s\n", $done ? 'stands' : 'not taken', microtime( true ) - $t ); } // as the server does after the pictures of the worker
	echo $id . ' ' . $title . "\n";
}
