<?php
/** Stored stories: saving, the publication guard, and the queries behind the section page. */
defined( 'ABSPATH' ) || exit;

function cdan_document( $post_id ) {
	return cdan_clean( get_post_meta( $post_id, '_cdan_document', true ) );
}

/** Saves a document. The type and format are also stored on their own because the section page asks for them. */
function cdan_save_document( $post_id, $doc ) {
	$doc = cdan_clean( $doc );
	update_post_meta( $post_id, '_cdan_document', wp_slash( $doc ) );
	update_post_meta( $post_id, '_cdan_type', $doc['type'] );
	update_post_meta( $post_id, '_cdan_format', $doc['format'] );
	return $doc;
}

/** Where a story stands on the section page: lead (bool), deep_dive (bool), rank (0 = none, 1 to 5). Not part of its text. */
function cdan_save_placement( $post_id, $placement ) {
	foreach ( array( '_cdan_lead' => ! empty( $placement['lead'] ) ? 1 : 0, '_cdan_deep_dive' => ! empty( $placement['deep_dive'] ) ? 1 : 0, '_cdan_rank' => min( 5, max( 0, (int) ( $placement['rank'] ?? 0 ) ) ) ) as $key => $value ) {
		if ( $value ) { update_post_meta( $post_id, $key, $value ); } else { delete_post_meta( $post_id, $key ); }
	}
}

/** Records that this person has read exactly this text. */
function cdan_mark_reviewed( $post_id, $user_id ) {
	$post = get_post( $post_id );
	if ( ! $post || ! $user_id || ! user_can( $user_id, 'publish_posts' ) || ! user_can( $user_id, 'edit_post', $post_id ) ) { return false; }
	update_post_meta( $post_id, '_cdan_review', array( 'user' => (int) $user_id, 'time' => time(), 'text' => cdan_fingerprint( cdan_document( $post_id ), $post->post_title, $post->post_excerpt ) ) );
	return true;
}

/** The review of the text as it is now; null when nobody reviewed it or it was changed since. */
function cdan_review( $post_id ) {
	$review = get_post_meta( $post_id, '_cdan_review', true );
	$post   = get_post( $post_id );
	if ( ! $post || ! is_array( $review ) || empty( $review['user'] ) ) { return null; }
	return hash_equals( (string) $review['text'], cdan_fingerprint( cdan_document( $post_id ), $post->post_title, $post->post_excerpt ) ) ? $review : null;
}

/**
 * Nothing is published by a program: a story goes public (now or at a set time) only when a logged-in person who may
 * publish saves it and nothing is missing; otherwise it stays a draft. The HTML copy follows the fields.
 */
function cdan_guard( $data, $input ) {
	if ( 'ai_news' !== $data['post_type'] || 'auto-draft' === $data['post_status'] ) { return $data; }
	$form = function_exists( 'cdan_form' ) ? cdan_form( (int) ( $input['ID'] ?? 0 ) ) : null;
	$doc  = $form ? cdan_clean( $form ) : cdan_document( (int) ( $input['ID'] ?? 0 ) );
	$data['post_content'] = wp_slash( cdan_html( $doc ) );
	if ( in_array( $data['post_status'], array( 'publish', 'future', 'private' ), true ) ) {
		$allowed = is_user_logged_in() && current_user_can( 'publish_posts' ) && ! wp_doing_cron();
		if ( ! $allowed || cdan_problems( $doc, wp_unslash( $data['post_title'] ), wp_unslash( $data['post_excerpt'] ) ) ) { $data['post_status'] = 'draft'; }
	}
	return $data;
}
add_filter( 'wp_insert_post_data', 'cdan_guard', 20, 2 );

/** One story for a template, or null: document fields plus labels, topic, placement and review. */
function cdan_item( $post ) {
	$post = get_post( $post );
	if ( ! $post || 'ai_news' !== $post->post_type ) { return null; }
	$terms = get_the_terms( $post, 'ai_topic' );
	return cdan_document( $post->ID ) + array(
		'post'      => $post,
		'topic'     => is_array( $terms ) ? $terms[0] : null,
		'label'     => cdan_types()[ get_post_meta( $post->ID, '_cdan_type', true ) ]['label'] ?? '',
		'deep_dive' => (bool) get_post_meta( $post->ID, '_cdan_deep_dive', true ),
		'review'    => cdan_review( $post->ID ),
	);
}

function cdan_posts( $args ) {
	$query = new WP_Query( $args + array( 'post_type' => 'ai_news', 'post_status' => 'publish', 'has_password' => false, 'posts_per_page' => 1, 'orderby' => array( 'date' => 'DESC', 'ID' => 'DESC' ), 'no_found_rows' => true, 'ignore_sticky_posts' => true ) );
	return $query->posts;
}

/** The lead: the newest story marked as lead, else the newest article with a cover, else the newest story. */
function cdan_lead() {
	static $lead = false;
	if ( false === $lead ) {
		$marked = array( 'key' => '_cdan_lead', 'value' => '1' );
		$lead   = cdan_posts( array( 'meta_query' => array( $marked ) ) )[0]
			?? cdan_posts( array( 'meta_query' => array( array( 'key' => '_cdan_format', 'value' => 'article' ), array( 'key' => '_thumbnail_id', 'compare' => 'EXISTS' ) ) ) )[0]
			?? cdan_posts( array() )[0] ?? null;
	}
	return $lead;
}

/** Short updates (format card), newest first. */
function cdan_wire( $count = 6 ) {
	return cdan_posts( array( 'posts_per_page' => $count, 'meta_key' => '_cdan_format', 'meta_value' => 'card' ) );
}

/** The editors' ranking without the lead: for every place the newest story that was given it. */
function cdan_top( $without = 0 ) {
	$out = array();
	for ( $rank = 1; $rank <= 5; $rank++ ) {
		foreach ( cdan_posts( array( 'post__not_in' => array_merge( array( (int) $without ), wp_list_pluck( $out, 'ID' ) ), 'meta_key' => '_cdan_rank', 'meta_value' => (string) $rank ) ) as $post ) { $out[] = $post; }
	}
	return $out;
}

/** Model releases that name their model, the latest release date first. */
function cdan_radar( $count = 8 ) {
	$rows = array();
	foreach ( cdan_posts( array( 'posts_per_page' => 30, 'meta_key' => '_cdan_type', 'meta_value' => 'model_release' ) ) as $post ) {
		$facts = cdan_document( $post->ID )['key_facts'];
		if ( isset( $facts['Model'] ) ) { $rows[] = array( 'post' => $post, 'facts' => $facts, 'released' => cdan_date( $facts['Released'] ?? '' ) ); }
	}
	usort( $rows, static function ( $a, $b ) { return strcmp( $b['released'], $a['released'] ) ?: $b['post']->ID <=> $a['post']->ID; } );
	return array_slice( $rows, 0, $count );
}

function cdan_deep_dive() {
	return cdan_posts( array( 'meta_key' => '_cdan_deep_dive', 'meta_value' => '1' ) )[0] ?? null;
}

/** Real figures for the head of the section: time of the newest story, stories since midnight, and whether it is under a day old. */
function cdan_pulse() {
	$newest = cdan_posts( array() )[0] ?? null;
	if ( ! $newest ) { return null; }
	$time  = (int) get_post_time( 'U', true, $newest );
	$today = cdan_posts( array( 'posts_per_page' => 100, 'fields' => 'ids', 'date_query' => array( array( 'after' => wp_date( 'Y-m-d 00:00:00' ), 'inclusive' => true ) ) ) );
	return array( 'time' => $time, 'today' => count( $today ), 'live' => time() - $time < DAY_IN_SECONDS );
}

/** Same topic first, then the newest others. */
function cdan_related( $post, $count = 3 ) {
	$terms = wp_get_object_terms( $post->ID, 'ai_topic', array( 'fields' => 'ids' ) );
	$same  = $terms && ! is_wp_error( $terms ) ? cdan_posts( array( 'posts_per_page' => $count, 'post__not_in' => array( $post->ID ), 'tax_query' => array( array( 'taxonomy' => 'ai_topic', 'terms' => $terms ) ) ) ) : array();
	return array_merge( $same, count( $same ) < $count ? cdan_posts( array( 'posts_per_page' => $count - count( $same ), 'post__not_in' => array_merge( array( $post->ID ), wp_list_pluck( $same, 'ID' ) ) ) ) : array() );
}

/** The stream under the lead does not repeat it, on no page; its rows have three cards. */
function cdan_archive_query( $query ) {
	if ( is_admin() || ! $query->is_main_query() || ! $query->is_post_type_archive( 'ai_news' ) || $query->is_feed() ) { return; }
	$lead = cdan_lead();
	if ( $lead ) { $query->set( 'post__not_in', array( $lead->ID ) ); }
	$query->set( 'posts_per_page', 9 );
}
add_action( 'pre_get_posts', 'cdan_archive_query' );
