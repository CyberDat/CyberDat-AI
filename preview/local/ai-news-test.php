<?php
/** Checks of the plugin inside WordPress on the local stand (wp eval-file). Everything it creates is removed again. */
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND ) { exit( 1 ); }
require_once ABSPATH . 'wp-admin/includes/template.php';
require_once WP_PLUGIN_DIR . '/cyberdat-ai-news/includes/admin.php';
$made = array();
$n    = 0;
$same = static function ( $name, $got, $want ) use ( &$n ) { if ( $got !== $want ) { WP_CLI::error( $name . ': ' . var_export( $got, true ), false ); throw new RuntimeException( $name ); } $n++; };
$doc  = array( 'type' => 'model_release', 'short_version' => array( 'One <b>bold</b>.', 'Two [gallery].', 'Under <5 ms.' ), 'sections' => array( 'what_is_new' => array( '<script>alert(1)</script>' ), 'why_it_matters' => array( 'Why.' ), 'unknowns' => array( 'Unknown.' ) ), 'key_facts' => array( 'Model' => 'Test-1', 'Released' => '2026-01-01' ), 'sources' => array( array( 'title' => 'Source', 'url' => 'https://example.com/a' ) ) );
$new  = static function ( $title = 'Test: story' ) use ( &$made ) { return $made[] = wp_insert_post( array( 'post_type' => 'ai_news', 'post_status' => 'draft', 'post_title' => $title, 'post_excerpt' => 'Dek.' ) ); };
$try  = static function ( $id, $status = 'publish', $more = array() ) { wp_update_post( array( 'ID' => $id, 'post_status' => $status ) + $more ); return get_post_status( $id ); };
$user = static function ( $role ) use ( &$made ) { $id = username_exists( 'cd-test-' . $role ) ?: wp_insert_user( array( 'user_login' => 'cd-test-' . $role, 'user_pass' => wp_generate_password( 32 ), 'role' => $role ) ); $made['users'][] = $id; return $id; };
$made['users'] = array();
try {
	$editor = $user( 'editor' );
	$writer = $user( 'contributor' );
	wp_set_current_user( 0 );
	$id = $new();
	cdan_save_document( $id, $doc );
	$same( 'no person, no publication', $try( $id ), 'draft' );
	$same( 'no person, no schedule', $try( $id, 'future', array( 'post_date' => '2099-01-01 00:00:00', 'edit_date' => true ) ), 'draft' );
	wp_set_current_user( $writer );
	$same( 'a contributor cannot publish', $try( $id ), 'draft' );
	wp_set_current_user( $editor );
	foreach ( array( 'sources' => array(), 'short_version' => array( 'One.' ), 'type' => '', 'key_facts' => array(), 'sections' => array() ) as $field => $value ) {
		cdan_save_document( $id, array( $field => $value ) + $doc );
		$same( 'incomplete without ' . $field, $try( $id ), 'draft' );
	}
	cdan_save_document( $id, $doc );
	add_filter( 'wp_doing_cron', '__return_true' );
	$same( 'a cron job cannot publish', $try( $id ), 'draft' );
	remove_filter( 'wp_doing_cron', '__return_true' );
	$same( 'an editor publishes a complete story', $try( $id, 'publish', array( 'post_date' => '2020-01-01 00:00:00', 'edit_date' => true ) ), 'publish' );
	$html = get_post( $id )->post_content;
	$same( 'stored copy is inert', array( str_contains( $html, '<script' ), str_contains( $html, '<b>' ), has_shortcode( $html, 'gallery' ), str_contains( $html, 'Under &lt;5 ms.' ) ), array( false, false, false, true ) );

	$same( 'not reviewed at first', cdan_review( $id ), null );
	$same( 'a contributor cannot review', cdan_mark_reviewed( $id, $writer ), false );
	$same( 'an editor can', cdan_mark_reviewed( $id, $editor ), true );
	$same( 'the review counts', cdan_review( $id )['user'], $editor );
	$same( 'saving the same text keeps it', null !== cdan_review( $id ) && null !== cdan_save_document( $id, $doc ) && null !== cdan_review( $id ), true );
	cdan_save_document( $id, array( 'term' => array( 'name' => 'Term', 'text' => 'What it means.' ) ) + $doc );
	$same( 'an explained term is part of the reviewed text', array( cdan_review( $id ), cdan_document( $id )['term']['name'] ), array( null, 'Term' ) );
	$other = $doc;
	$other['sections']['why_it_matters'] = array( 'Something else.' );
	cdan_save_document( $id, $other );
	$same( 'a changed text ends it', cdan_review( $id ), null );
	cdan_save_document( $id, $doc );
	$same( 'the reviewed text again', null !== cdan_review( $id ), true );
	wp_update_post( array( 'ID' => $id, 'post_title' => 'Test: another headline' ) );
	$same( 'a changed headline ends it', cdan_review( $id ), null );

	// The form as the edit screen sends it.
	$term  = (int) get_term_by( 'slug', 'models', 'ai_topic' )->term_id;
	$post  = array( 'type' => 'model_release', 'topic' => (string) $term, 'format' => 'article', 'short_version' => "A.\r\nB.\r\nC.", 'section_what_is_new' => "First.\r\n\r\nSecond \"quoted\".", 'section_why_it_matters' => 'W.', 'section_unknowns' => 'U.', 'fact_0' => "It's Test-2", 'numbers_by' => 'Test data', 'numbers_unit' => 'percent', 'numbers_rows' => "Old | 10 % | 10\nNew | 20 % | 20", 'sources' => "T | P | https://example.com/x | 2026-02-03 | first_party\nBad | P | javascript:alert(1) | | ", 'term_name' => ' Token ', 'term_text' => "A piece\r\nof a word.", 'reviewed' => '1' );
	$_POST = array( 'post_ID' => (string) $id, 'cdan_nonce' => 'wrong', 'cdan' => wp_slash( $post ) );
	wp_update_post( array( 'ID' => $id ) );
	$same( 'a wrong nonce changes nothing', cdan_document( $id )['key_facts']['Model'], 'Test-1' );
	$_POST['cdan_nonce'] = wp_create_nonce( 'cdan_save_' . $id );
	wp_update_post( array( 'ID' => $id ) );
	$saved = cdan_document( $id );
	$same( 'form: paragraphs and quotes', $saved['sections']['what_is_new'], array( 'First.', 'Second "quoted".' ) );
	$same( 'form: facts', $saved['key_facts'], array( 'Model' => "It's Test-2" ) );
	$same( 'form: only https sources', array_column( $saved['sources'], 'url' ), array( 'https://example.com/x' ) );
	$same( 'form: chart', array_column( $saved['numbers']['rows'], 'amount' ), array( 10.0, 20.0 ) );
	$same( 'form: term', $saved['term'], array( 'name' => 'Token', 'text' => 'A piece of a word.' ) );
	$same( 'the address', get_permalink( $id ), home_url( '/news/ai/' . get_post( $id )->post_name . '/' ) );
	$same( 'form: topic', wp_get_object_terms( $id, 'ai_topic', array( 'fields' => 'ids' ) ), array( $term ) );
	$same( 'form: review of the text just saved', cdan_review( $id )['user'] ?? 0, $editor );
	$same( 'form: still public', get_post_status( $id ), 'publish' );
	$_POST['cdan'] = wp_slash( array( 'term_text' => '' ) + $post );
	wp_update_post( array( 'ID' => $id ) );
	$same( 'form: a term without its explanation goes back to draft', get_post_status( $id ), 'draft' );
	$_POST['cdan'] = wp_slash( array( 'sources' => '' ) + $post );
	wp_update_post( array( 'ID' => $id ) );
	$same( 'form: without a source it goes back to draft', get_post_status( $id ), 'draft' );
	ob_start();
	cdan_box( get_post( $id ) );
	cdan_side_box( get_post( $id ) );
	$same( 'the form lists what is missing', str_contains( ob_get_clean(), 'At least one source' ), true );
	WP_CLI::success( $n . ' checks of the AI News plugin.' );
	$failed = false;
} catch ( Throwable $e ) { WP_CLI::warning( $e->getMessage() ); $failed = true; }
$_POST = array();
$users = $made['users'];
unset( $made['users'] );
foreach ( $made as $id ) { wp_delete_post( $id, true ); }
require_once ABSPATH . 'wp-admin/includes/user.php';
foreach ( $users as $id ) { wp_delete_user( $id ); }
if ( $failed ) { WP_CLI::halt( 1 ); }
