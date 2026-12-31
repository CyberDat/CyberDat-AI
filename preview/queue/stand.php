<?php
/** Local stand of the queue only: whoever opens 127.0.0.1 is the owner; no mail; the Research plugin takes this place for staging. */
defined( 'ABSPATH' ) || exit;
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND || 'local' !== wp_get_environment_type() ) { return; }
add_filter( 'pre_wp_mail', '__return_true' );
add_filter( 'determine_current_user', static fn( $id ) => $id ?: ( WP_HOME === 'http://' . ( $_SERVER['HTTP_HOST'] ?? '' ) ? 1 : $id ), 99 );
function auth_redirect() {} // the same owner in wp-admin, no login form
// The formats belong to the site, not to its plugins; without them the theme has no page News (?editorial_format=news here).
add_action( 'init', static function () { if ( ! taxonomy_exists( 'editorial_format' ) ) { register_taxonomy( 'editorial_format', 'post', array( 'public' => true, 'label' => 'Format' ) ); } } );
