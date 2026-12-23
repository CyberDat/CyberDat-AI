<?php
/** The form of a story on its edit screen. Plain fields, no script. */
defined( 'ABSPATH' ) || exit;

add_action( 'add_meta_boxes_ai_news', static function () {
	add_meta_box( 'cdan-story', 'Story', 'cdan_box', 'ai_news', 'normal', 'high' );
	add_meta_box( 'cdan-placement', 'Section page and review', 'cdan_side_box', 'ai_news', 'side', 'high' );
} );

function cdan_field( $label, $control, $help = '' ) {
	echo '<p style="margin:14px 0"><label><strong>' . esc_html( $label ) . '</strong>' . ( $help ? ' <span class="description">' . esc_html( $help ) . '</span>' : '' ) . '<br>' . $control . '</label></p>'; // $control is escaped by the callers.
}
function cdan_area( $name, $value, $rows ) {
	return '<textarea class="widefat" name="cdan[' . esc_attr( $name ) . ']" rows="' . (int) $rows . '">' . esc_textarea( $value ) . '</textarea>';
}
function cdan_select( $name, $options, $value ) {
	$html = '<select name="cdan[' . esc_attr( $name ) . ']">';
	foreach ( $options as $key => $label ) { $html .= '<option value="' . esc_attr( $key ) . '"' . selected( (string) $value, (string) $key, false ) . '>' . esc_html( $label ) . '</option>'; }
	return $html . '</select>';
}

function cdan_box( $post ) {
	$doc = cdan_document( $post->ID );
	wp_nonce_field( 'cdan_save_' . $post->ID, 'cdan_nonce' );
	$problems = 'auto-draft' === $post->post_status ? array() : cdan_problems( $doc, $post->post_title, $post->post_excerpt );
	if ( $problems ) { echo '<div class="notice notice-warning inline"><p><strong>Cannot be published yet:</strong></p><ul style="list-style:disc;padding-left:20px"><li>' . implode( '</li><li>', array_map( 'esc_html', $problems ) ) . '</li></ul></div>'; }
	echo '<p class="description">The headline is the title, the dek is the excerpt. Plain text only: every number and claim as the source states it, with the claimant named.</p>';
	cdan_field( 'Type', cdan_select( 'type', array( '' => '—' ) + array_map( static function ( $t ) { return $t['label']; }, cdan_types() ), $doc['type'] ), 'Sections and facts depend on it: saving another type drops those of the old one. Save the draft to see the new fields.' );
	$terms = get_the_terms( $post, 'ai_topic' );
	cdan_field( 'Topic', cdan_select( 'topic', array( '' => '—' ) + get_terms( array( 'taxonomy' => 'ai_topic', 'hide_empty' => false, 'fields' => 'id=>name' ) ), is_array( $terms ) ? $terms[0]->term_id : '' ) );
	cdan_field( 'Format', cdan_select( 'format', array( 'article' => 'Article', 'card' => 'Card: a short update without text sections' ), $doc['format'] ) );
	cdan_field( 'The short version', cdan_area( 'short_version', implode( "\n", $doc['short_version'] ), 3 ), 'Exactly three lines.' );
	foreach ( cdan_sections( $doc['type'] ) as $key => $label ) {
		cdan_field( $label, cdan_area( 'section_' . $key, implode( "\n\n", $doc['sections'][ $key ] ?? array() ), 5 ), 'An empty line starts a new paragraph.' );
	}
	foreach ( cdan_types()[ $doc['type'] ]['facts'] ?? array() as $i => $field ) {
		cdan_field( 'Key fact: ' . $field, '<input type="text" class="widefat" name="cdan[fact_' . (int) $i . ']" value="' . esc_attr( $doc['key_facts'][ $field ] ?? '' ) . '">', 'Released' === $field ? 'YYYY-MM-DD' : ( 'Runs locally' === $field ? 'Starts with Yes or No.' : 'Leave empty when the source does not say.' ) );
	}
	$n    = $doc['numbers'] + array( 'caption' => '', 'by' => '', 'unit' => '', 'rows' => array() );
	$rows = implode( "\n", array_map( static function ( $r ) { return $r['label'] . ' | ' . $r['value'] . ' | ' . $r['amount']; }, $n['rows'] ) );
	cdan_field( 'Chart: what is measured', '<input type="text" class="widefat" name="cdan[numbers_caption]" value="' . esc_attr( $n['caption'] ) . '">', 'Optional.' );
	cdan_field( 'Chart: whose data', '<input type="text" class="widefat" name="cdan[numbers_by]" value="' . esc_attr( $n['by'] ) . '">' );
	cdan_field( 'Chart: unit', cdan_select( 'numbers_unit', array( '' => 'Other: the longest bar is the largest value', 'percent' => 'Percent: the full width is 100' ), $n['unit'] ) );
	cdan_field( 'Chart: rows', cdan_area( 'numbers_rows', $rows, 4 ), 'Label | value as shown | number. At least two rows.' );
	cdan_field( 'Commands', cdan_area( 'commands', $doc['commands'], 4 ), 'Optional, shown under "How to try it". Only commands the source gives.' );
	cdan_field( 'Sources', cdan_area( 'sources', implode( "\n", array_map( static function ( $s ) { return implode( ' | ', array( $s['title'], $s['publisher'], $s['url'], $s['published'], $s['role'] ) ); }, $doc['sources'] ) ), 4 ), 'Title | publisher | https address | YYYY-MM-DD | ' . implode( ', ', array_keys( cdan_source_roles() ) ) );
}

function cdan_side_box( $post ) {
	$rank = (int) get_post_meta( $post->ID, '_cdan_rank', true );
	echo '<p><label><input type="checkbox" name="cdan[lead]" value="1"' . checked( (bool) get_post_meta( $post->ID, '_cdan_lead', true ), true, false ) . '> Lead story</label></p>';
	echo '<p><label>Place in the top five ' . cdan_select( 'rank', array( '—', '1', '2', '3', '4', '5' ), $rank ) . '</label></p>';
	echo '<p><label><input type="checkbox" name="cdan[deep_dive]" value="1"' . checked( (bool) get_post_meta( $post->ID, '_cdan_deep_dive', true ), true, false ) . '> Deep dive</label></p><hr>';
	$review = cdan_review( $post->ID );
	if ( $review ) {
		$user = get_userdata( $review['user'] );
		echo '<p>Reviewed by ' . esc_html( $user ? $user->display_name : 'a former user' ) . ', ' . esc_html( wp_date( 'j M Y, H:i', $review['time'] ) ) . '. A change of the text ends this review.</p>';
	} elseif ( current_user_can( 'publish_posts' ) ) {
		echo '<p><label><input type="checkbox" name="cdan[reviewed]" value="1"> I have checked this text against its sources</label></p><p class="description">Only then the page says "reviewed by an editor".</p>';
	}
}

/** The submitted form as a document plus placement, or null when this request is not a valid submission for the story. */
function cdan_form( $post_id ) {
	if ( ! $post_id || ! isset( $_POST['cdan'], $_POST['cdan_nonce'] ) || ! is_array( $_POST['cdan'] ) || ! is_string( $_POST['cdan_nonce'] ) || (int) ( $_POST['post_ID'] ?? 0 ) !== $post_id
		|| ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['cdan_nonce'] ) ), 'cdan_save_' . $post_id ) || ! current_user_can( 'edit_post', $post_id ) ) { return null; }
	$raw   = array_map( static function ( $v ) { return is_string( $v ) ? str_replace( "\r", '', $v ) : ''; }, wp_unslash( $_POST['cdan'] ) );
	$raw  += array_fill_keys( array( 'type', 'topic', 'format', 'short_version', 'numbers_caption', 'numbers_by', 'numbers_unit', 'numbers_rows', 'commands', 'sources', 'rank' ), '' );
	$cells = static function ( $text, $names ) {
		$out = array();
		foreach ( array_filter( array_map( 'trim', explode( "\n", $text ) ) ) as $line ) { $out[] = array_combine( $names, array_slice( array_pad( array_map( 'trim', explode( '|', $line ) ), count( $names ), '' ), 0, count( $names ) ) ); }
		return $out;
	};
	$stored = cdan_document( $post_id );
	$form   = array( 'type' => $raw['type'], 'format' => $raw['format'], 'short_version' => explode( "\n", $raw['short_version'] ), 'sections' => array(), 'key_facts' => array(), 'commands' => $raw['commands'],
		'numbers' => array( 'caption' => $raw['numbers_caption'], 'by' => $raw['numbers_by'], 'unit' => $raw['numbers_unit'], 'rows' => $cells( $raw['numbers_rows'], array( 'label', 'value', 'amount' ) ) ),
		'sources' => $cells( $raw['sources'], array( 'title', 'publisher', 'url', 'published', 'role' ) ),
		'topic' => (int) $raw['topic'], 'placement' => array( 'lead' => ! empty( $raw['lead'] ), 'deep_dive' => ! empty( $raw['deep_dive'] ), 'rank' => (int) $raw['rank'] ), 'reviewed' => ! empty( $raw['reviewed'] ) );
	// The form was drawn for the stored type: its fact fields carry the positions of that type.
	foreach ( cdan_sections( $stored['type'] ) as $key => $label ) { $form['sections'][ $key ] = preg_split( '/\n\s*\n/', $raw[ 'section_' . $key ] ?? '' ); }
	foreach ( cdan_types()[ $stored['type'] ]['facts'] ?? array() as $i => $field ) { $form['key_facts'][ $field ] = $raw[ 'fact_' . $i ] ?? ''; }
	return $form;
}

add_action( 'save_post_ai_news', static function ( $post_id ) {
	if ( wp_is_post_revision( $post_id ) || wp_is_post_autosave( $post_id ) ) { return; }
	$form = cdan_form( $post_id );
	if ( ! $form ) { return; }
	cdan_save_document( $post_id, $form );
	cdan_save_placement( $post_id, $form['placement'] );
	wp_set_object_terms( $post_id, $form['topic'] && term_exists( $form['topic'], 'ai_topic' ) ? array( $form['topic'] ) : array(), 'ai_topic' );
	if ( $form['reviewed'] ) { cdan_mark_reviewed( $post_id, get_current_user_id() ); }
} );
