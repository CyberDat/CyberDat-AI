<?php
/** Local stand of the queue only: whoever opens 127.0.0.1 is the owner (a visitor with the cookie stand_visitor); no mail; the Research plugin takes this place for staging. */
defined( 'ABSPATH' ) || exit;
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND || 'local' !== wp_get_environment_type() ) { return; }
add_filter( 'pre_wp_mail', '__return_true' );
add_filter( 'determine_current_user', static fn( $id ) => $id ?: ( WP_HOME === 'http://' . ( $_SERVER['HTTP_HOST'] ?? '' ) && ! isset( $_COOKIE['stand_visitor'] ) ? 1 : $id ), 99 );
function auth_redirect() {} // the same owner in wp-admin, no login form
// The formats belong to the site, not to its plugins; their pages are /news/, /analysis/, /guides/ and /learning/ as there.
add_action( 'init', static function () {
	if ( taxonomy_exists( 'editorial_format' ) ) { return; }
	register_taxonomy( 'editorial_format', 'post', array( 'public' => true, 'label' => 'Format', 'rewrite' => false, 'query_var' => 'editorial_format' ) );
	add_rewrite_rule( '^(analysis|guides|learning)/?$', 'index.php?editorial_format=$matches[1]', 'top' );
	add_filter( 'term_link', static fn( $url, $term, $taxonomy ) => 'editorial_format' === $taxonomy && get_option( 'permalink_structure' ) ? home_url( '/' . $term->slug . '/' ) : $url, 10, 3 );
} );
// A page shows pictures from https or from its own site; this stand has only http, so the address goes without the host.
add_filter( 'admin_url', static fn( $url, $path ) => ! is_admin() && str_starts_with( (string) $path, 'admin-post.php' ) ? wp_make_link_relative( $url ) : $url, 10, 2 );
