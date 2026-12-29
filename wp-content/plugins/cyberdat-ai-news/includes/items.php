<?php
/** Stored stories: saving, the review and the publication guard. */
defined( 'ABSPATH' ) || exit;

function cdan_document( $post_id ) {
	return cdan_clean( get_post_meta( $post_id, '_cdan_document', true ) );
}

/** Saves a document. The type and format are also stored on their own, so a list can be asked for them. */
function cdan_save_document( $post_id, $doc ) {
	$doc = cdan_clean( $doc );
	update_post_meta( $post_id, '_cdan_document', wp_slash( $doc ) );
	update_post_meta( $post_id, '_cdan_type', $doc['type'] );
	update_post_meta( $post_id, '_cdan_format', $doc['format'] );
	return $doc;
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
		// The Content Queue publishes at its slot what the owner approved there: this one post, during this one call, with its review.
		$allowed = $allowed || ( apply_filters( 'cdan_owner_approved', false, (int) ( $input['ID'] ?? 0 ) ) && cdan_review( (int) ( $input['ID'] ?? 0 ) ) );
		if ( ! $allowed || cdan_problems( $doc, wp_unslash( $data['post_title'] ), wp_unslash( $data['post_excerpt'] ) ) ) { $data['post_status'] = 'draft'; }
	}
	return $data;
}
add_filter( 'wp_insert_post_data', 'cdan_guard', 20, 2 );

/** One story for a template, or null: document fields plus label, topic and review. */
function cdan_item( $post ) {
	$post = get_post( $post );
	if ( ! $post || 'ai_news' !== $post->post_type ) { return null; }
	$terms = get_the_terms( $post, 'ai_topic' );
	return cdan_document( $post->ID ) + array(
		'post'   => $post,
		'topic'  => is_array( $terms ) ? $terms[0] : null,
		'label'  => cdan_types()[ get_post_meta( $post->ID, '_cdan_type', true ) ]['label'] ?? '',
		'review' => cdan_review( $post->ID ),
	);
}
