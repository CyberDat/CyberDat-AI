<?php
/**
 * The page /tools/cvss-calculator/ and the search titles and descriptions of the 11 older tools (pages.json).
 *
 *   wp --user=ADMIN eval-file deploy/calculator-and-news/pages.php check               was / becomes, changes nothing
 *   wp --user=ADMIN eval-file deploy/calculator-and-news/pages.php apply NEW.json      stores the old values in NEW.json, then writes
 *   wp --user=ADMIN eval-file deploy/calculator-and-news/pages.php rollback NEW.json   puts the old values back, removes the new page
 *
 * Titles, addresses and texts of the older pages stay as they are; only their Rank Math title and description change, and the
 * Facebook copies of both where the page has them. Everything happens in one transaction. Staging and local only.
 */
defined( 'ABSPATH' ) || exit( 1 );
( static function ( $mode, $file ) {
	global $wpdb;
	$need = static function ( $ok, $why ) { if ( ! $ok ) { WP_CLI::error( 'STOP: ' . $why . ' Nothing was changed.' ); } };
	$need( defined( 'WP_CLI' ) && WP_CLI && in_array( wp_get_environment_type(), array( 'staging', 'local' ), true ) && 'cyberdat' === get_stylesheet(), 'This is not the staging site.' );
	$need( current_user_can( 'manage_options' ), 'Run it with --user=ADMIN.' );
	$need( in_array( $mode, array( 'check', 'apply', 'rollback' ), true ) && ( 'check' === $mode ) === ( '' === $file ), 'Say check, apply FILE or rollback FILE.' );
	$new  = json_decode( file_get_contents( __DIR__ . '/pages.json' ), true, 32, JSON_THROW_ON_ERROR );
	$copy = $new['page'];
	$mark = 'cvss-calculator-1';
	$page = get_page_by_path( 'tools/cvss-calculator' );
	$hub  = get_page_by_path( 'tools' );
	$need( $hub && 'publish' === $hub->post_status, 'The page /tools/ is missing.' );
	$need( function_exists( 'cyberdat_cvss_is_page' ) && function_exists( 'cyberdat_tool_search_text' ), 'Install the files first (package.py apply).' );
	$need( ! $page || $mark === get_post_meta( $page->ID, '_cyberdat_tools_editorial_revision', true ), 'Another page has the address /tools/cvss-calculator/.' );

	// The values to write: [page id, meta key] => [old values, new value].
	$ids = array(); $todo = array();
	foreach ( $new['seo'] as $slug => $seo ) {
		$tool = get_page_by_path( 'tools/' . $slug );
		$need( $tool && 'publish' === $tool->post_status && cyberdat_tool_ready( $tool->ID ), 'The page of ' . $slug . ' is not published.' );
		$ids[ $slug ] = $tool->ID;
		foreach ( array( 'title', 'description' ) as $part ) {
			foreach ( array( 'rank_math_' . $part, 'rank_math_facebook_' . $part ) as $key ) {
				$old = get_post_meta( $tool->ID, $key, false );
				if ( $old || 'rank_math_' . $part === $key ) { $todo[] = array( 'slug' => $slug, 'id' => $tool->ID, 'key' => $key, 'old' => $old, 'new' => $seo[ $part ] ); }
			}
		}
	}

	if ( 'check' === $mode ) {
		foreach ( $todo as $t ) {
			if ( str_starts_with( $t['key'], 'rank_math_facebook_' ) ) { continue; }
			WP_CLI::log( $t['slug'] . ' ' . substr( $t['key'], 10 ) . "\n  was:     " . ( $t['old'] ? implode( ' || ', $t['old'] ) : '(empty: Rank Math builds it itself)' ) . "\n  becomes: " . ( $t['old'] === array( $t['new'] ) ? '(is there already)' : $t['new'] ) );
		}
		WP_CLI::log( 'cvss-calculator page: ' . ( $page ? $page->post_status . ', id ' . $page->ID : 'will be created' ) );
		return;
	}

	$write = static function ( $work, $touched ) use ( $wpdb ) {
		$wpdb->query( 'START TRANSACTION' );
		try {
			$work();
			if ( $wpdb->last_error ) { throw new RuntimeException( $wpdb->last_error ); }
			$wpdb->query( 'COMMIT' );
		} catch ( Throwable $e ) {
			$wpdb->query( 'ROLLBACK' );
			foreach ( $touched as $id ) { clean_post_cache( $id ); wp_cache_delete( $id, 'post_meta' ); }
			WP_CLI::error( 'FAILED, the old values are back: ' . $e->getMessage() );
		}
	};
	$set = static function ( $id, $key, $values ) {
		delete_post_meta( $id, $key );
		foreach ( $values as $v ) { add_post_meta( $id, $key, wp_slash( $v ) ); }
		if ( get_post_meta( $id, $key, false ) !== $values ) { throw new RuntimeException( $key . ' of page ' . $id ); }
	};

	if ( 'apply' === $mode ) {
		$need( ! file_exists( $file ) && is_dir( dirname( $file ) ), 'The file for the old values exists already or its directory is missing.' );
		$need( ! $page, 'The page /tools/cvss-calculator/ is there already.' );
		$record = array( 'package' => $mark, 'old' => $todo );
		$need( false !== file_put_contents( $file, wp_json_encode( $record, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ) . "\n" ), 'The old values could not be stored.' );
		$need( json_decode( file_get_contents( $file ), true ) === $record, 'The stored old values are not readable.' );
		$write( static function () use ( $todo, $set, $copy, $mark, $hub, $ids ) {
			foreach ( $todo as $t ) { $set( $t['id'], $t['key'], array( $t['new'] ) ); }
			$id = wp_insert_post( wp_slash( array( 'post_type' => 'page', 'post_status' => 'draft', 'post_title' => $copy['title'], 'post_name' => 'cvss-calculator', 'post_parent' => $hub->ID, 'post_excerpt' => $copy['summary'], 'comment_status' => 'closed', 'ping_status' => 'closed' ) ), true );
			if ( is_wp_error( $id ) ) { throw new RuntimeException( $id->get_error_message() ); }
			$url  = home_url( '/tools/cvss-calculator/' );
			$like = $ids['email-header-analyzer']; // The new page may be indexed exactly when this one may.
			$tool = array( 'reviewed' => true ) + array_intersect_key( $copy, array_flip( array( 'summary', 'how_it_works', 'documentation', 'examples', 'faq' ) ) );
			$meta = array(
				'_wp_page_template' => 'page-templates/tool.php', '_cyberdat_tool' => cyberdat_tool_sanitize( $tool ), '_cyberdat_tools_editorial_revision' => $mark,
				'rank_math_title' => $copy['seo']['title'], 'rank_math_description' => $copy['seo']['description'], 'rank_math_focus_keyword' => $copy['seo']['keywords'], 'rank_math_canonical_url' => $url,
				'rank_math_facebook_title' => $copy['seo']['title'], 'rank_math_facebook_description' => $copy['seo']['description'], 'rank_math_twitter_use_facebook' => 'on', 'rank_math_rich_snippet' => 'off',
				'rank_math_schema_SoftwareApplication' => array( '@type' => 'SoftwareApplication', '@id' => $url . '#software', 'name' => $copy['title'], 'url' => $url, 'description' => $copy['summary'], 'applicationCategory' => 'SecurityApplication', 'operatingSystem' => 'Web browser', 'browserRequirements' => 'JavaScript enabled', 'inLanguage' => 'en', 'metadata' => array( 'title' => 'SoftwareApplication', 'type' => 'template', 'isPrimary' => true ) ),
				'rank_math_schema_FAQPage' => array( '@type' => 'FAQPage', '@id' => $url . '#faq', 'mainEntity' => array_map( static fn( $q ) => array( '@type' => 'Question', 'name' => $q['question'], 'acceptedAnswer' => array( '@type' => 'Answer', 'text' => $q['answer'] ) ), $copy['questions'] ), 'metadata' => array( 'title' => 'FAQPage', 'type' => 'template', 'isPrimary' => false ) ),
			);
			$robots = get_post_meta( $like, 'rank_math_robots', true );
			if ( $robots ) { $meta['rank_math_robots'] = $robots; }
			foreach ( $meta as $key => $value ) { update_post_meta( $id, $key, wp_slash( $value ) ); }
			if ( ! cyberdat_tool_ready( $id ) ) { throw new RuntimeException( 'The new page is not ready.' ); }
			$done = wp_update_post( array( 'ID' => $id, 'post_status' => 'publish' ), true );
			if ( is_wp_error( $done ) || get_permalink( $id ) !== $url || 'publish' !== get_post_status( $id ) ) { throw new RuntimeException( 'The new page could not be published.' ); }
		}, $ids );
		WP_CLI::success( 'New page: ' . home_url( '/tools/cvss-calculator/' ) . '. ' . count( $todo ) . ' values changed, the old ones are in ' . $file );
		return;
	}

	$record = is_file( $file ) ? json_decode( file_get_contents( $file ), true ) : null;
	$need( is_array( $record ) && $mark === ( $record['package'] ?? '' ), 'This is not a file written by apply.' );
	foreach ( $record['old'] as $t ) {
		$is = get_post_meta( $t['id'], $t['key'], false );
		$need( $is === array( $t['new'] ) || $is === $t['old'], $t['key'] . ' of ' . $t['slug'] . ' was changed after the installation. Look at it first.' );
	}
	$write( static function () use ( $record, $set, $page ) {
		foreach ( $record['old'] as $t ) { $set( $t['id'], $t['key'], $t['old'] ); }
		if ( $page && ! wp_delete_post( $page->ID, true ) ) { throw new RuntimeException( 'The page could not be removed.' ); }
	}, array_merge( $ids, $page ? array( $page->ID ) : array() ) );
	WP_CLI::success( count( $record['old'] ) . ' old values are back, the page /tools/cvss-calculator/ is removed.' );
} )( $args[0] ?? 'check', $args[1] ?? '' );
