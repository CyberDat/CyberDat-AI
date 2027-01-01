<?php
/**
 * The six legal pages in the database. Their texts are files of the theme; here are only title, address and status.
 *
 *   wp --user=ADMIN eval-file deploy/legal-pages/pages.php check               what is there, what would change; changes nothing
 *   wp --user=ADMIN eval-file deploy/legal-pages/pages.php apply NEW.json      stores the old state in NEW.json, then writes; may be run again
 *   wp --user=ADMIN eval-file deploy/legal-pages/pages.php rollback NEW.json   gives the old state back, removes the pages apply made
 *
 * The draft "Privacy Policy" of WordPress becomes the page /privacy-policy/. An unpublished page at one of the other addresses is used as
 * well; a published one with a text of its own stops everything. The Impressum stays a draft until name and address are entered under
 * Settings > Legal pages. Everything happens in one transaction. Staging and local only. Names and addresses are never printed.
 */
defined( 'ABSPATH' ) || exit( 1 );
( static function ( $mode, $file ) {
	global $wpdb;
	$need = static function ( $ok, $why ) { if ( ! $ok ) { WP_CLI::error( 'STOP: ' . $why . ' Nothing was changed.' ); } };
	$need( defined( 'WP_CLI' ) && WP_CLI && in_array( wp_get_environment_type(), array( 'staging', 'local' ), true ) && 'cyberdat' === get_stylesheet(), 'This is not the staging site.' );
	$need( current_user_can( 'manage_options' ), 'Run it with --user=ADMIN.' );
	$need( in_array( $mode, array( 'check', 'apply', 'rollback' ), true ) && ( 'check' === $mode ) === ( '' === $file ), 'Say check, apply FILE or rollback FILE.' );
	$need( function_exists( 'cyberdat_legal_pages' ), 'Install the files first (package.py apply).' );
	$option = 'wp_page_for_privacy_policy';
	$row    = static fn( $id ) => $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->posts} WHERE ID = %d", $id ), ARRAY_A );
	$meta   = static fn( $id ) => $wpdb->get_results( $wpdb->prepare( "SELECT meta_key, meta_value FROM {$wpdb->postmeta} WHERE post_id = %d ORDER BY meta_id", $id ), ARRAY_A );
	$copies = static fn( $id ) => array_map( 'intval', $wpdb->get_col( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE post_parent = %d AND post_type = 'revision' ORDER BY ID", $id ) ) );
	$write  = static function ( $work, $ids ) use ( $wpdb ) {
		$wpdb->query( 'START TRANSACTION' );
		try {
			$work();
			if ( $wpdb->last_error ) { throw new RuntimeException( $wpdb->last_error ); }
			$wpdb->query( 'COMMIT' );
		} catch ( Throwable $e ) {
			$wpdb->query( 'ROLLBACK' );
			wp_cache_flush();
			WP_CLI::error( 'FAILED, the old state is back: ' . $e->getMessage() );
		}
		foreach ( $ids() as $id ) { clean_post_cache( $id ); }
		if ( class_exists( '\RankMath\Sitemap\Cache' ) ) { \RankMath\Sitemap\Cache::invalidate_storage(); } // It keeps the lists of pages and of authors.
	};

	if ( 'rollback' !== $mode ) {
		$todo = array();
		foreach ( cyberdat_legal_pages() as $slug => $text ) {
			$page = get_page_by_path( $slug );
			if ( ! $page && 'privacy-policy' === $slug ) {
				$page = get_post( (int) get_option( $option ) );
				$page = $page && 'page' === $page->post_type && in_array( $page->post_status, array( 'draft', 'pending', 'private' ), true ) ? $page : null;
			}
			$want = array( 'post_title' => $text['title'], 'post_name' => $slug, 'post_content' => '', 'post_excerpt' => '', 'post_parent' => 0, 'post_status' => 'impressum' === $slug && cyberdat_impressum_missing() ? 'draft' : 'publish', 'comment_status' => 'closed', 'ping_status' => 'closed' );
			$same = $page && ! get_page_template_slug( $page ) && ! array_filter( $want, static fn( $value, $key ) => (string) $page->$key !== (string) $value, ARRAY_FILTER_USE_BOTH );
			$need( $same || ! $page || 'publish' !== $page->post_status || '' === trim( $page->post_content ), 'A published page with a text of its own has the address /' . $slug . '/ (id ' . ( $page->ID ?? 0 ) . ').' );
			if ( ! $same ) { $todo[ $slug ] = array( 'id' => $page ? $page->ID : 0, 'want' => $want ); }
			WP_CLI::log( sprintf( '%-18s %s', '/' . $slug . '/', $same ? 'ready, ' . $page->post_status . ', id ' . $page->ID : ( $page ? 'id ' . $page->ID . ', now ' . $page->post_status . ', becomes ' : 'missing, becomes ' ) . $want['post_status'] ) );
		}
		foreach ( array( 'privacy', 'datenschutz', 'ai-disclosure' ) as $slug ) { // Linked by the footer before.
			$page = get_page_by_path( $slug );
			if ( $page && 'publish' === $page->post_status ) { WP_CLI::log( 'An older page is still open and no longer linked: /' . $slug . '/ (id ' . $page->ID . ').' ); }
		}
		$privacy = get_page_by_path( 'privacy-policy' );
		$linked  = $privacy && (int) get_option( $option ) === $privacy->ID;
		if ( cyberdat_impressum_missing() ) { WP_CLI::log( 'The Impressum waits for: ' . implode( ', ', cyberdat_impressum_missing() ) . '. Visitors get 404 and see no link.' ); }
		if ( 'check' === $mode ) { return; }
		if ( ! $todo && $linked ) { WP_CLI::success( 'Everything is there already, nothing to do.' ); return; }

		$need( ! file_exists( $file ) && is_dir( dirname( $file ) ), 'The file for the old state exists already or its directory is missing.' );
		$record = array( 'package' => 'legal-pages', 'option' => get_option( $option, null ), 'pages' => array() );
		foreach ( $todo as $slug => $t ) { $record['pages'][ $slug ] = array( 'id' => $t['id'], 'row' => $t['id'] ? $row( $t['id'] ) : null, 'meta' => $t['id'] ? $meta( $t['id'] ) : array(), 'revisions' => $t['id'] ? $copies( $t['id'] ) : array() ); }
		$save = static function () use ( &$record, $file ) { return false !== file_put_contents( $file, wp_json_encode( $record, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ) . "\n" ) && json_decode( file_get_contents( $file ), true ) === $record; };
		$need( $save(), 'The old state could not be stored.' );
		$ids = array();
		$write( static function () use ( $todo, $option, $need, $save, &$record, &$ids ) {
			foreach ( $todo as $slug => $t ) {
				$id = wp_insert_post( wp_slash( array( 'ID' => $t['id'], 'post_type' => 'page' ) + $t['want'] ), true );
				if ( is_wp_error( $id ) ) { throw new RuntimeException( $id->get_error_message() ); }
				delete_post_meta( $id, '_wp_page_template' );
				clean_post_cache( $id );
				$now = get_post( $id );
				if ( $now->post_name !== $slug || $now->post_status !== $t['want']['post_status'] || '' !== $now->post_content || get_page_by_path( $slug )->ID !== $id ) { throw new RuntimeException( 'The page /' . $slug . '/ did not get its address or its status.' ); }
				$record['pages'][ $slug ]['id'] = $ids[ $slug ] = $id;
			}
			update_option( $option, get_page_by_path( 'privacy-policy' )->ID );
			if ( ! $save() ) { throw new RuntimeException( 'The new ids could not be stored.' ); }
		}, static function () use ( &$ids ) { return $ids; } );
		WP_CLI::success( count( $ids ) . ' pages written. The old state is in ' . $file );
		return;
	}

	$record = is_file( $file ) ? json_decode( file_get_contents( $file ), true ) : null;
	$need( is_array( $record ) && 'legal-pages' === ( $record['package'] ?? '' ), 'This is not a file written by apply.' );
	foreach ( $record['pages'] as $slug => $old ) {
		$now = get_post( $old['id'] );
		$need( $now && $now->post_name === $slug && '' === $now->post_content, 'The page /' . $slug . '/ was changed or removed after the installation. Look at it first.' );
	}
	$write( static function () use ( $wpdb, $record, $row, $meta, $copies, $option ) {
		foreach ( $record['pages'] as $slug => $old ) {
			$id = (int) $old['id'];
			if ( ! $old['row'] ) {
				if ( ! wp_delete_post( $id, true ) ) { throw new RuntimeException( 'The page /' . $slug . '/ could not be removed.' ); }
				continue;
			}
			foreach ( array_diff( $copies( $id ), $old['revisions'] ) as $copy ) { wp_delete_post_revision( $copy ); }
			$wpdb->update( $wpdb->posts, $old['row'], array( 'ID' => $id ) );
			$wpdb->delete( $wpdb->postmeta, array( 'post_id' => $id ) );
			foreach ( $old['meta'] as $m ) { $wpdb->insert( $wpdb->postmeta, array( 'post_id' => $id ) + $m ); }
			wp_cache_delete( $id, 'post_meta' );
			if ( $row( $id ) !== $old['row'] || $meta( $id ) !== $old['meta'] ) { throw new RuntimeException( 'The page /' . $slug . '/ is not what it was.' ); }
		}
		if ( null === $record['option'] ) { delete_option( $option ); } else { update_option( $option, $record['option'] ); }
	}, static fn() => array_column( $record['pages'], 'id' ) );
	WP_CLI::success( count( $record['pages'] ) . ' pages are what they were.' );
} )( $args[0] ?? 'check', $args[1] ?? '' );
