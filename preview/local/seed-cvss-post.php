<?php
/** A synthetic post whose CVSS scores the theme turns into links to the calculator; needs the rows of analytics-db.php. */
defined( 'ABSPATH' ) || exit( 1 );
$old = get_page_by_path( 'cvss-links', OBJECT, 'post' );
$body = '<h2>What happened</h2><p>Example Router has two flaws. CVE-2026-900001 has a CVSS score of 9.8, CVE-2026-900010 has a CVSS score of 4.3. This is a test text.</p><h2>What to do</h2><p>Install the update. A CVSS score of 7.0 or more is called High.</p>';
$id = wp_insert_post( array( 'ID' => $old->ID ?? 0, 'post_title' => 'Test: scores that lead to the calculator', 'post_name' => 'cvss-links', 'post_status' => 'publish', 'post_date' => '2026-01-02 08:00:00', 'post_content' => $body, 'post_excerpt' => 'A synthetic post.' ), true );
echo is_wp_error( $id ) ? $id->get_error_message() : get_permalink( $id ), "\n";
