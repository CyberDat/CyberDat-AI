<?php
/**
 * One button: drafts of Cybersecurity and of AI News with their first background standing, one whose line does not fit, one approved
 * earlier while publication was off. Everything synthetic. Instead of seed.php: php /repo/preview/queue/seed-one-button.php in the web container
 */
if ( PHP_SAPI !== 'cli' ) { exit; }
$stand_first = true;
$stand_drafts = static function ( $group, $pages, $read ): array {
	$snapshot = array( 'schema' => 'cyberdat-ai-news-evidence/1', 'event' => 'larch-3', 'sources' => array( array( 'id' => 'S1', 'publisher' => 'Halden Labs', 'title' => 'Larch 3', 'url' => 'https://halden.example/blog/larch-3', 'published_at' => '2030-05-14', 'role' => 'first_party', 'supplementary' => false, 'text' => 'Halden Labs releases Larch 3 with 40 billion parameters. It costs $2 per million input tokens, Larch 2 costs $4.' ) ) );
	$ai = static function ( string $headline, string $line ) use ( $snapshot ): array {
		$page = array( 'schema' => 'cyberdat-ai-news-document/1', 'language' => 'en', 'type' => 'model_release', 'topic' => 'models', 'headline' => $headline, 'dek' => 'Halden Labs has released a new model for long inputs.', 'short_version' => array( 'Larch 3 is a new model from Halden Labs.', 'It has 40 billion parameters.', 'It costs half as much as Larch 2.' ), 'what_is_new' => array( 'Halden Labs has released Larch 3. The model has 40 billion parameters.' ), 'why_it_matters' => array( 'Long inputs become cheaper for teams that call the model through its API.' ), 'the_numbers' => array( 'Larch 3 costs $2 per million input tokens. Larch 2 costs $4.' ), 'how_to_try' => array(), 'unknowns' => array( 'The license is not named.' ), 'key_facts' => array( array( 'name' => 'Model', 'value' => 'Larch 3' ), array( 'name' => 'Price', 'value' => '$2 per million input tokens' ) ), 'term_name' => '', 'term_text' => '', 'cover_company' => 'Halden Labs', 'cover_product' => 'Larch 3', 'cover_line' => $line, 'commands' => '', 'chart_caption' => 'Price per million input tokens', 'chart_by' => 'Halden Labs', 'chart_rows' => array( array( 'label' => 'Larch 2', 'value' => '$4' ), array( 'label' => 'Larch 3', 'value' => '$2' ) ), 'source_ids' => array( 'S1' ), 'marks' => array() );
		$input = json_decode( json_encode( array( 'schema' => 'cyberdat-ai-news-input/1', 'job_id' => 1, 'revision' => 1, 'brief' => array( 'kind' => 'model_release', 'event' => 'larch-3', 'subject' => 'Larch 3', 'owner_words' => null ), 'evidence_snapshot' => $snapshot ) ) ); $input->evidence_sha256 = CDCA_C2_JSON::hash( $input->evidence_snapshot );
		return array( $headline, $input, json_decode( json_encode( $page ) ), 'ai-news/1' );
	};
	$security = static fn( string $title ) => array( $title, $group->input, $pages->group->document, 'c2-page/1' );
	return array(
		$security( 'Xen Orchestra: a login bypass' ), $ai( 'Larch 3 costs $2 per million input tokens', 'Half the price of Larch 2' ),
		array( 'An investigation, in review', $read( '/repo/tests/fixtures/content-c2-investigation/example.json' )->input, $pages->investigation->document, 'c2-page/1' ), $ai( 'Halden Labs halves the price of its model', 'Larch 3 for half the price' ),
		$ai( 'The line of this one does not fit on the cover', 'A line of the worker that goes on and on and never fits on the cover' ), $security( 'For the button Reject' ), $security( 'Approved earlier, publication was off' ), $security( 'For publishing at once' ),
	);
};
require __DIR__ . '/seed.php';
$s->clock = 'time'; if ( ! term_exists( 'threat-intelligence', 'category' ) ) { wp_insert_term( 'Threat Intelligence', 'category', array( 'slug' => 'threat-intelligence' ) ); } CDCA_Publications::install(); if ( ! CDCA_AI_Store::installed() ) { CDCA_AI_Store::install(); } $wpdb->query( 'TRUNCATE ' . ( new CDCA_Publications( $s ) )->table() ); delete_option( 'cdca_publication_enabled' );
foreach ( get_posts( array( 'post_type' => array( 'post', 'ai_news', 'attachment' ), 'post_status' => 'any', 'numberposts' => -1, 'meta_query' => array( 'relation' => 'OR', array( 'key' => '_cdca_c2_publication', 'compare' => 'EXISTS' ), array( 'key' => '_cdca_c2_publication_image', 'compare' => 'EXISTS' ) ) ) ) as $p ) { wp_delete_post( $p->ID, true ); }
foreach ( array( 3, 4 ) as $id ) { $s->transition( $id, 'in_review', (int) $s->read( $id )['revision'], 'user:1' ); }
$v = $wpdb->get_row( "SELECT * FROM {$s->p}versions WHERE job_id=7", ARRAY_A ); $c = cdca_cover_service( $s )->current( 7, 1, $v['document_hash'] );
echo wp_json_encode( array( 'approved' => CDCA_One_Button::approve( $s, 7, (int) $s->read( 7 )['revision'], 1, $v['document_hash'], $c['signature'], 0 ), 'enabled' => CDCA_Publications::enabled() ) ) . "\n";
foreach ( array( 'news' => 'News' ) as $slug => $name ) { if ( ! term_exists( $slug, 'editorial_format' ) ) { wp_insert_term( $name, 'editorial_format', array( 'slug' => $slug ) ); } }
update_option( 'cdca_publication_enabled', true, false );
