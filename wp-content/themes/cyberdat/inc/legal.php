<?php
/**
 * The six legal pages: Impressum, Privacy, Disclaimer, Editorial policy, Sources, Contact. Their texts are files of the theme
 * (template-parts/legal/), the pages in the database hold only a title and an address. Name and address of the owner are entered
 * in wp-admin under Settings and stand in the option cyberdat_legal, nowhere in the code. The template of the Impressum reads them
 * while it draws the page, so REST, feeds, search, schema and preview cards have nothing of them to show.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_LEGAL_CHANGED = '2027-01-01'; // "Last changed" on all pages.

/** Slug => headline and the words of the link in the footer, in the order of the footer. */
function cyberdat_legal_pages() {
	return array(
		'impressum'        => array( 'title' => 'Impressum / Legal notice', 'link' => 'Impressum / Legal notice' ),
		'privacy-policy'   => array( 'title' => 'Privacy Policy', 'link' => 'Privacy' ),
		'disclaimer'       => array( 'title' => 'Disclaimer and terms of use', 'link' => 'Disclaimer' ),
		'editorial-policy' => array( 'title' => 'Editorial policy and use of AI', 'link' => 'Editorial policy and AI' ),
		'sources'          => array( 'title' => 'Sources and licences', 'link' => 'Sources' ),
		'contact'          => array( 'title' => 'Contact', 'link' => 'Contact' ),
	);
}

/** The slug when this is one of the six pages, else ''. */
function cyberdat_legal_key( $page ) {
	$page = get_post( $page );
	return $page && 'page' === $page->post_type && ! $page->post_parent && isset( cyberdat_legal_pages()[ $page->post_name ] ) ? $page->post_name : '';
}

function cyberdat_legal_current() {
	return is_page() ? cyberdat_legal_key( get_queried_object_id() ) : '';
}

/** The address of a page a visitor can open, else ''. */
function cyberdat_legal_url( $slug ) {
	$page = get_page_by_path( $slug );
	return $page && 'publish' === $page->post_status && ( 'impressum' !== $slug || ! cyberdat_impressum_missing() ) ? get_permalink( $page ) : '';
}

/** Words with a link, or the words alone while the page is not open. */
function cyberdat_legal_link( $slug, $words ) {
	$url = cyberdat_legal_url( $slug );
	return $url ? '<a href="' . esc_url( $url ) . '">' . esc_html( $words ) . '</a>' : esc_html( $words );
}

function cyberdat_legal_changed() {
	echo '<p>Last changed: <time datetime="' . esc_attr( CYBERDAT_LEGAL_CHANGED ) . '">' . esc_html( gmdate( 'j F Y', strtotime( CYBERDAT_LEGAL_CHANGED . ' UTC' ) ) ) . '</time></p>';
}

/* ---- Name and address ---- */

/** Key => label in the form and whether the Impressum needs it. */
function cyberdat_legal_fields() {
	return array(
		'name'   => array( 'First and last name', true ),
		'co'     => array( 'c/o line', false ),
		'street' => array( 'Street and number', true ),
		'city'   => array( 'Postcode and city', true ),
		'vat'    => array( 'VAT ID (optional)', false ),
		'letters' => array( 'Service that receives the letters (optional)', false ),
		'mail'   => array( 'Company that runs the mailbox', false ),
	);
}

function cyberdat_legal_clean( $value ) {
	$out = array();
	foreach ( cyberdat_legal_fields() as $key => $field ) {
		$text        = is_array( $value ) && is_string( $value[ $key ] ?? null ) ? $value[ $key ] : '';
		$out[ $key ] = mb_substr( trim( sanitize_text_field( $text ) ), 0, 200 );
	}
	return $out;
}

function cyberdat_legal_data() {
	return cyberdat_legal_clean( get_option( 'cyberdat_legal' ) );
}

/** Labels of the fields the Impressum still needs; none means that it may be shown. */
function cyberdat_impressum_missing() {
	$data    = cyberdat_legal_data();
	$missing = array();
	foreach ( cyberdat_legal_fields() as $key => list( $label, $needed ) ) {
		if ( $needed && '' === $data[ $key ] ) { $missing[] = $label; }
	}
	return $missing;
}

add_action( 'admin_init', static function () {
	register_setting( 'cyberdat_legal', 'cyberdat_legal', array( 'type' => 'array', 'show_in_rest' => false, 'sanitize_callback' => 'cyberdat_legal_clean' ) );
} );
add_action( 'admin_menu', static function () {
	add_options_page( 'Legal pages', 'Legal pages', 'manage_options', 'cyberdat-legal', 'cyberdat_legal_form' );
} );

function cyberdat_legal_form() {
	if ( ! current_user_can( 'manage_options' ) ) { return; }
	$data    = cyberdat_legal_data();
	$missing = cyberdat_impressum_missing();
	echo '<div class="wrap"><h1>Legal pages</h1><p>These details are shown in the Impressum and the Privacy Policy. They are stored only in the database of this site.</p>';
	echo '<div class="notice inline notice-' . ( $missing ? 'warning' : 'success' ) . '"><p>' . ( $missing ? 'Visitors cannot open the Impressum yet. Missing: ' . esc_html( implode( ', ', $missing ) ) . '.' : 'The Impressum has everything it needs.' ) . '</p></div>';
	if ( '' === $data['mail'] ) { echo '<div class="notice inline notice-warning"><p>The Privacy Policy does not name the company that runs the mailbox yet.</p></div>'; }
	echo '<form method="post" action="options.php" autocomplete="off">';
	settings_fields( 'cyberdat_legal' );
	echo '<table class="form-table" role="presentation">';
	foreach ( cyberdat_legal_fields() as $key => list( $label ) ) {
		echo '<tr><th scope="row"><label for="cyberdat-legal-' . esc_attr( $key ) . '">' . esc_html( $label ) . '</label></th><td><input class="regular-text" type="text" maxlength="200" id="cyberdat-legal-' . esc_attr( $key ) . '" name="cyberdat_legal[' . esc_attr( $key ) . ']" value="' . esc_attr( $data[ $key ] ) . '"></td></tr>';
	}
	echo '</table>';
	submit_button();
	echo '</form></div>';
}

/* ---- The Impressum is open only when it is complete, and never in a search engine ---- */

/** A draft is in no list, no sitemap, no search and no REST answer: the page is published and withdrawn with the data. */
function cyberdat_impressum_sync() {
	$page = get_page_by_path( 'impressum' );
	$want = cyberdat_impressum_missing() ? 'draft' : 'publish';
	if ( $page && $page->post_status !== $want && in_array( $page->post_status, array( 'draft', 'publish' ), true ) ) { wp_update_post( array( 'ID' => $page->ID, 'post_status' => $want ) ); }
}
foreach ( array( 'add', 'update', 'delete' ) as $cyberdat_change ) { add_action( $cyberdat_change . '_option_cyberdat_legal', 'cyberdat_impressum_sync', 10, 0 ); }
unset( $cyberdat_change );
add_filter( 'wp_insert_post_data', static function ( $data ) {
	if ( 'page' === $data['post_type'] && 'impressum' === $data['post_name'] && ! $data['post_parent'] && in_array( $data['post_status'], array( 'publish', 'future', 'private' ), true ) && cyberdat_impressum_missing() ) { $data['post_status'] = 'draft'; }
	return $data;
} );

add_action( 'wp', static function () {
	global $wp_query;
	$key = cyberdat_legal_current();
	if ( 'impressum' === $key ) {
		if ( ! headers_sent() ) { header( 'X-Robots-Tag: noindex, noarchive', false ); } // Beside the line of staging, not in its place.
		if ( cyberdat_impressum_missing() && ! current_user_can( 'manage_options' ) ) {
			$wp_query->set_404();
			status_header( 404 );
			nocache_headers();
		}
	}
}, 1 );

/** What a search engine and a preview card say about a page. The Impressum has none. Rank Math asks for it; without Rank Math nobody does. */
function cyberdat_legal_description( $text ) {
	$about = array(
		'privacy-policy'   => 'CyberDat sets no cookies and uses no trackers. What our server writes down, how the contact form works, and the rights you have.',
		'disclaimer'       => 'What CyberDat articles and free tools can and cannot do for you, what we are liable for, and how you may use our texts and pictures.',
		'editorial-policy' => 'How CyberDat articles are made: official sources, a draft by AI, checks by software, and a person who decides what goes online.',
		'sources'          => 'The public data, tools, pictures and fonts CyberDat is built on, with their owners and licences: CVE, NVD, CISA KEV, MITRE, FIRST and others.',
		'contact'          => 'Found a mistake, have a question or a tip? Write to CyberDat with the form or by email. No account, no cookies.',
	);
	$key   = cyberdat_legal_current();
	return $key ? $about[ $key ] ?? '' : $text;
}
add_filter( 'rank_math/frontend/description', 'cyberdat_legal_description', 99 );
add_filter( 'rank_math/opengraph/facebook/og_description', 'cyberdat_legal_description', 99 );

function cyberdat_is_impressum() { return 'impressum' === cyberdat_legal_current(); }
add_filter( 'wp_robots', static function ( $robots ) {
	if ( cyberdat_is_impressum() ) { unset( $robots['index'] ); $robots['noindex'] = $robots['noarchive'] = true; }
	return $robots;
}, 99 );
add_filter( 'rank_math/frontend/robots', static function ( $robots ) {
	if ( cyberdat_is_impressum() ) { $robots['index'] = 'noindex'; $robots['noarchive'] = 'noarchive'; }
	return $robots;
}, 99 );
add_filter( 'rank_math/sitemap/entry', static function ( $url, $type, $object ) {
	return 'post' === $type && isset( $object->ID ) && 'impressum' === cyberdat_legal_key( $object->ID ) ? false : $url;
}, 10, 3 );
add_filter( 'wp_sitemaps_posts_query_args', static function ( $args, $post_type ) {
	$page = 'page' === $post_type ? get_page_by_path( 'impressum' ) : null;
	if ( $page ) { $args['post__not_in'] = array_merge( $args['post__not_in'] ?? array(), array( $page->ID ) ); }
	return $args;
}, 10, 2 );

/** In the list of pages: why the editor shows an empty page. */
add_filter( 'display_post_states', static function ( $states, $post ) {
	if ( cyberdat_legal_key( $post ) ) { $states['cyberdat_legal'] = 'Text in the theme'; }
	return $states;
}, 10, 2 );
