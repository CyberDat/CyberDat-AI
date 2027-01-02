<?php
/**
 * The six guides in the database: ordinary posts of the format "guides", so that an editor can change their text.
 *
 *   wp --user=ADMIN eval-file deploy/guides/guides.php check               what is there, what would be added; changes nothing
 *   wp --user=ADMIN eval-file deploy/guides/guides.php apply NEW.json      adds the missing guides and writes their numbers into NEW.json; may be run again
 *   wp --user=ADMIN eval-file deploy/guides/guides.php rollback NEW.json   removes what apply added, pictures too
 *
 * Headline, excerpt, date and picture come from inc/guides.json of the theme, the text from texts/SLUG.html beside this file. A guide that is
 * there already, whatever an editor made of it, also in the trash, is never touched. On production a guide with "owner_tested": false is
 * refused. Everything happens in one transaction. Nothing is sent, no setting is saved.
 */
defined( 'ABSPATH' ) || exit( 1 );
( static function ( $mode, $file ) {
	global $wpdb;
	$need = static function ( $ok, $why ) { if ( ! $ok ) { WP_CLI::error( 'STOP: ' . $why . ' Nothing was changed.' ); } };
	$site = wp_get_environment_type();
	$need( defined( 'WP_CLI' ) && WP_CLI && in_array( $site, array( 'staging', 'local', 'production' ), true ) && 'cyberdat' === get_stylesheet(), 'This is not a site of CyberDat.' );
	$need( current_user_can( 'manage_options' ), 'Run it with --user=ADMIN.' );
	$need( in_array( $mode, array( 'check', 'apply', 'rollback' ), true ) && ( 'check' === $mode ) === ( '' === $file ), 'Say check, apply FILE or rollback FILE.' );
	$need( function_exists( 'cyberdat_guide_book' ) && count( cyberdat_guide_book()['guides'] ) > 0, 'Install the files first (package.py apply).' );
	$need( (bool) get_option( 'permalink_structure' ), 'The site has no readable addresses.' );
	$term = get_term_by( 'slug', 'guides', 'editorial_format' );
	$need( $term instanceof WP_Term, 'The format "guides" is missing.' );
	$fields = array( 'post_title', 'post_name', 'post_content', 'post_excerpt', 'post_status', 'post_date', 'post_type' );
	$look   = static fn( $post ) => array_intersect_key( get_object_vars( $post ), array_flip( $fields ) ) + array( 'picture' => (int) get_post_meta( $post->ID, '_thumbnail_id', true ) );
	$clear  = static function () { // By type: the call without one empties more than the sitemap. editorial_format: the sitemap with /guides/ itself.
		if ( class_exists( '\RankMath\Sitemap\Cache' ) ) { foreach ( array( '1', 'page', 'post', 'editorial_format' ) as $type ) { \RankMath\Sitemap\Cache::invalidate_storage( $type ); } }
	};

	if ( 'rollback' !== $mode ) {
		$todo = $refused = array();
		foreach ( cyberdat_guide_book()['guides'] as $slug => $entry ) {
			$text = __DIR__ . '/texts/' . $slug . '.html';
			$need( is_file( $text ), 'The text of ' . $slug . ' is missing.' );
			// Each section is a block "Custom HTML" of its own: short enough to edit, and no editor changes its code, tables and ids.
			$html  = trim( str_replace( "\r\n", "\n", (string) file_get_contents( $text ) ) );
			$count = preg_match_all( '~<section id="[\w-]+">.*?</section>~s', $html, $sections );
			$need( $count && '' === trim( str_replace( $sections[0], '', $html ) ), 'The text of ' . $slug . ' is not a row of sections.' );
			$html  = implode( "\n\n", array_map( static fn( $section ) => "<!-- wp:html -->\n" . $section . "\n<!-- /wp:html -->", $sections[0] ) );
			$own   = $wpdb->get_col( $wpdb->prepare( "SELECT p.ID FROM {$wpdb->posts} p JOIN {$wpdb->postmeta} m ON m.post_id = p.ID WHERE m.meta_key = %s AND m.meta_value = %s AND p.post_type = 'post' ORDER BY p.ID", CYBERDAT_GUIDE_KEY, $slug ) );
			$need( count( $own ) < 2, 'Two posts say that they are the guide ' . $slug . ': ' . implode( ', ', $own ) . '.' );
			$line  = static fn( $say ) => WP_CLI::log( sprintf( '%-34s %s', '/guides/' . $slug . '/', $say ) );
			if ( $own ) {
				$post = get_post( (int) $own[0] );
				$same = $post->post_content === $html && $post->post_title === $entry['h1'] && $post->post_excerpt === $entry['dek'];
				$line( 'there, id ' . $post->ID . ', ' . $post->post_status . ( $same ? '' : ', changed by an editor' ) . ': stays as it is' );
				continue;
			}
			if ( 'production' === $site && true !== $entry['owner_tested'] ) { // Every step is tried out by the owner before a guide goes live.
				$refused[] = $slug;
				$line( 'REFUSED: not tested by the owner yet (owner_tested in inc/guides.json)' );
				continue;
			}
			$taken = $wpdb->get_var( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE post_type = 'post' AND post_name IN ( %s, %s ) LIMIT 1", $slug, $slug . '__trashed' ) );
			$need( ! $taken, 'The address of ' . $slug . ' belongs to another post (id ' . $taken . ').' );
			$need( is_file( get_theme_file_path( '/assets/guides/stills/' . $entry['hero'] . '.webp' ) ), 'The picture of ' . $slug . ' is missing.' );
			$at = min( strtotime( $entry['date'] . ' 00:30:00' ) - 60 * (int) $entry['order'], (int) current_time( 'timestamp' ) - 60 * (int) $entry['order'] ); // Of one day, the first guide stands first.
			$todo[ $slug ] = array( 'post_type' => 'post', 'post_status' => 'publish', 'post_title' => $entry['h1'], 'post_name' => $slug, 'post_excerpt' => $entry['dek'], 'post_content' => $html, 'post_date' => gmdate( 'Y-m-d H:i:s', $at ), 'comment_status' => 'closed', 'ping_status' => 'closed' );
			$line( 'missing, is published by apply' );
		}
		if ( 'check' === $mode ) { return; }
		if ( ! $todo ) {
			$need( ! $refused, count( $refused ) . ' guides wait for the test of the owner.' );
			WP_CLI::success( 'Everything is there already, nothing to do.' );
			return;
		}
		$need( ! file_exists( $file ) && is_dir( dirname( $file ) ), 'The file for the numbers exists already or its directory is missing.' );
		$upload = wp_upload_dir( null, false );
		$dirs   = array(); // What is not there now goes again with the rollback.
		for ( $dir = $upload['path']; strlen( $dir ) >= strlen( $upload['basedir'] ) && ! is_dir( $dir ); $dir = dirname( $dir ) ) { $dirs[] = $dir; }
		$record = array( 'package' => 'guides', 'dirs' => $dirs, 'guides' => array() );
		$save   = static function () use ( &$record, $file ) { return false !== file_put_contents( $file, wp_json_encode( $record, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ) . "\n" ) && json_decode( file_get_contents( $file ), true ) === $record; };
		$need( $save(), 'The numbers could not be stored.' );
		require_once ABSPATH . 'wp-admin/includes/image.php';
		remove_action( 'publish_post', '_publish_post_hook', 5 ); // No pings.
		kses_remove_filters();                                    // The text is a file of this package; it is compared below.
		$files = array();
		$undo  = static function () use ( &$files, $dirs ) {
			foreach ( $files as $one ) { if ( is_file( $one ) ) { unlink( $one ); } }
			foreach ( $dirs as $dir ) { if ( is_dir( $dir ) && array( '.', '..' ) === scandir( $dir ) ) { rmdir( $dir ); } }
		};
		$wpdb->query( 'START TRANSACTION' );
		try {
			foreach ( $todo as $slug => $post ) {
				$entry = cyberdat_guide_book()['guides'][ $slug ];
				$still = wp_upload_bits( 'guide-' . $slug . '.webp', null, file_get_contents( get_theme_file_path( '/assets/guides/stills/' . $entry['hero'] . '.webp' ) ) );
				if ( $still['error'] ) { throw new RuntimeException( $still['error'] ); }
				$files[] = $still['file'];
				$alt     = array_column( $entry['pictures'], 'alt', 'name' )[ $entry['hero'] ];
				$image   = wp_insert_attachment( wp_slash( array( 'post_mime_type' => 'image/webp', 'post_title' => $entry['short'], 'post_status' => 'inherit', 'post_date' => $post['post_date'], 'comment_status' => 'closed', 'ping_status' => 'closed', 'meta_input' => array( '_wp_attachment_image_alt' => $alt ) ) ), $still['file'], 0, true );
				if ( is_wp_error( $image ) ) { throw new RuntimeException( $image->get_error_message() ); }
				$sizes = wp_generate_attachment_metadata( $image, $still['file'] );
				foreach ( $sizes['sizes'] ?? array() as $size ) { $files[] = dirname( $still['file'] ) . '/' . $size['file']; }
				wp_update_attachment_metadata( $image, $sizes );
				$id = wp_insert_post( wp_slash( $post + array( 'tax_input' => array( 'editorial_format' => array( $term->term_id ) ), 'meta_input' => array( CYBERDAT_GUIDE_KEY => $slug, '_thumbnail_id' => $image ) ) ), true );
				if ( is_wp_error( $id ) ) { throw new RuntimeException( $id->get_error_message() ); }
				clean_post_cache( $id );
				$now = get_post( $id );
				foreach ( $post as $key => $value ) { if ( $now->$key !== $value ) { throw new RuntimeException( $slug . ': ' . $key . ' was not stored as it is.' ); } }
				if ( ! cyberdat_is_guide( $now ) || get_permalink( $now ) !== home_url( user_trailingslashit( 'guides/' . $slug ) ) ) { throw new RuntimeException( $slug . ' did not get its format or its address.' ); }
				$record['guides'][ $slug ] = array( 'id' => $id, 'image' => $image ) + $look( $now );
			}
			if ( $wpdb->last_error ) { throw new RuntimeException( $wpdb->last_error ); }
			if ( ! $save() ) { throw new RuntimeException( 'The numbers could not be stored.' ); }
			if ( false === $wpdb->query( 'COMMIT' ) ) { throw new RuntimeException( 'The database did not take it.' ); }
		} catch ( Throwable $e ) {
			$wpdb->query( 'ROLLBACK' );
			$undo();
			unlink( $file );
			wp_cache_flush();
			WP_CLI::error( 'FAILED, the old state is back: ' . $e->getMessage() );
		}
		$clear();
		WP_CLI::success( count( $todo ) . ' guides published. Their numbers are in ' . $file );
		return;
	}

	$record = is_file( $file ) ? json_decode( file_get_contents( $file ), true ) : null;
	$need( is_array( $record ) && 'guides' === ( $record['package'] ?? '' ), 'This is not a file written by apply.' );
	$left = array();
	foreach ( $record['guides'] as $slug => $old ) {
		$post = get_post( $old['id'] );
		if ( ! $post ) { WP_CLI::log( '/guides/' . $slug . '/ is not there any more.' ); continue; }
		$now = $look( $post );
		$need( $now === array_intersect_key( $old, $now ), 'The guide /guides/' . $slug . '/ (id ' . $post->ID . ') was changed after the installation. Look at it first.' );
		$left[ $slug ] = $old;
	}
	$wpdb->query( 'START TRANSACTION' );
	$paths = array();
	try {
		foreach ( $record['guides'] as $slug => $old ) {
			if ( isset( $left[ $slug ] ) && ! wp_delete_post( $old['id'], true ) ) { throw new RuntimeException( $slug . ' could not be removed.' ); }
			$main = get_attached_file( $old['image'] );
			if ( ! $main || 'attachment' !== get_post_type( $old['image'] ) ) { continue; }
			$paths[] = $main;
			foreach ( wp_get_attachment_metadata( $old['image'] )['sizes'] ?? array() as $size ) { $paths[] = dirname( $main ) . '/' . $size['file']; }
			add_filter( 'wp_delete_file', '__return_empty_string', 99 ); // The files go when the database has agreed.
			if ( ! wp_delete_attachment( $old['image'], true ) ) { throw new RuntimeException( 'The picture of ' . $slug . ' could not be removed.' ); }
			remove_filter( 'wp_delete_file', '__return_empty_string', 99 );
		}
		if ( $wpdb->last_error ) { throw new RuntimeException( $wpdb->last_error ); }
		if ( false === $wpdb->query( 'COMMIT' ) ) { throw new RuntimeException( 'The database did not take it.' ); }
	} catch ( Throwable $e ) {
		$wpdb->query( 'ROLLBACK' );
		wp_cache_flush();
		WP_CLI::error( 'FAILED, the guides are still there: ' . $e->getMessage() );
	}
	foreach ( array_unique( $paths ) as $path ) { if ( is_file( $path ) ) { unlink( $path ); } }
	foreach ( $record['dirs'] as $dir ) { if ( is_dir( $dir ) && array( '.', '..' ) === scandir( $dir ) ) { rmdir( $dir ); } }
	$clear();
	WP_CLI::success( count( $left ) . ' guides removed, the site is what it was.' );
} )( $args[0] ?? 'check', $args[1] ?? '' );
