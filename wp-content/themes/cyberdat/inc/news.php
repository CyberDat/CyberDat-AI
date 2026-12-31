<?php
/**
 * News: /news/ with everything and one address per topic below it, also /news/ai/ with its stories below. Lists, labels and filters are
 * read from the published stories; the menu, the database and the older addresses stay as they are.
 */
defined( 'ABSPATH' ) || exit;

/**
 * The topics. A new one is one entry here: slug (its address below /news/), label (tab and chip), title (page heading), about,
 * tone (is-cyber, is-ai, is-mint) and categories, whose stories belong to it. A topic without categories takes every other
 * story. Tab, door and address exist only while the topic has a published story; "always" keeps an empty one.
 */
function cyberdat_news_topics() {
	return array(
		'cyber'  => array( 'slug' => 'cybersecurity', 'label' => __( 'Cybersecurity', 'cyberdat' ), 'title' => __( 'Cybersecurity News', 'cyberdat' ), 'about' => __( 'Vulnerabilities, attacks and what to do about them.', 'cyberdat' ), 'tone' => 'cyber', 'always' => true ),
		'ai'     => array( 'slug' => 'ai', 'label' => __( 'AI', 'cyberdat' ), 'title' => __( 'AI News', 'cyberdat' ), 'about' => __( 'Models, tools and the rules for them.', 'cyberdat' ), 'tone' => 'ai' ),
		'crypto' => array( 'slug' => 'crypto-security', 'label' => __( 'Crypto security', 'cyberdat' ), 'title' => __( 'Crypto Security News', 'cyberdat' ), 'about' => __( 'Wallets, contracts and exchanges under attack.', 'cyberdat' ), 'tone' => 'mint', 'categories' => array( 'crypto-security', 'crypto' ) ),
	);
}

/** Views of the Cybersecurity page: [value of ?show=, label]. A view without stories has no button. */
function cyberdat_news_views() {
	return array( 'exploited' => __( 'Actively exploited', 'cyberdat' ), 'vulnerabilities' => __( 'Vulnerabilities', 'cyberdat' ), 'investigations' => __( 'Investigations', 'cyberdat' ) );
}

const CYBERDAT_NEWS_TOP   = 4;  // big stories of a first page, at most
const CYBERDAT_NEWS_KEEP  = 3;  // stories that stay in the list below before a second one goes to the top
const CYBERDAT_NEWS_CARDS = 8;  // cards below the big stories
const CYBERDAT_NEWS_PAGE  = 12; // cards on the pages after it
const CYBERDAT_NEWS_INDEX = 'cyberdat_news_index_1';

/** What the stored text of a story says about it: investigation, vulnerability or '', and whether it states that no fix exists. */
function cyberdat_news_kind( $post ) {
	$html  = $post->post_content;
	$badge = preg_match( '~<span class="cdca-article-badge[^"]*">([^<]*)</span>~', $html, $m ) ? trim( $m[1] ) : '';
	if ( 'Attack investigation' === $badge || str_contains( $html, 'class="cdca-article-origin"' ) ) { return 'investigations'; }
	return '' !== $badge || preg_match( '/\bCVE-\d{4}-\d{4,}\b/i', $post->post_title . ' ' . $html ) ? 'vulnerabilities' : '';
}

/** Only a plain statement about today counts, and never beside a fixed version. "No fix named" is a gap of the source, not a fact. */
function cyberdat_news_no_fix( $post ) {
	if ( str_contains( $post->post_content, 'cdca-article-fixed"' ) || str_contains( $post->post_content, 'cdca-article-fact-fixed_in' ) ) { return false; }
	$text = html_entity_decode( wp_strip_all_tags( $post->post_title . '. ' . $post->post_excerpt . ' ' . $post->post_content ), ENT_QUOTES, 'UTF-8' );
	return (bool) preg_match( '/\b(?:there is no (?:fix|patch|security update) (?:yet|available)|no (?:fix|patch|security update) (?:is available|yet|is out yet)|has not (?:yet )?released a (?:fix|patch|security update))\b/i', $text );
}

/**
 * Every published news story, newest first: [id, topic, time, exploited, kind, no fix]. "News" are posts of the format news and
 * AI News; a C2 article without any format is news too, that is all the worker writes. Kept for ten minutes and dropped with
 * every change of a story.
 */
function cyberdat_news_index() {
	static $rows = null;
	if ( null !== $rows ) { return $rows; }
	$catalog = ( cyberdat_kev_view()['cache']['catalog']['catalogVersion'] ?? '' ) . ( cyberdat_ai_news_active() ? ' ai' : '' ); // The list follows both.
	$cached  = get_transient( CYBERDAT_NEWS_INDEX );
	if ( is_array( $cached ) && ( $cached['catalog'] ?? null ) === $catalog ) { return $rows = $cached['rows']; }
	global $wpdb;
	$term  = get_term_by( 'slug', 'news', 'editorial_format' );
	$types = $wpdb->prepare( "p.post_type = 'post' AND ( p.ID IN ( SELECT object_id FROM {$wpdb->term_relationships} WHERE term_taxonomy_id = %d ) OR ( EXISTS ( SELECT 1 FROM {$wpdb->postmeta} m WHERE m.post_id = p.ID AND m.meta_key = '_cdca_c2_publication' ) AND NOT EXISTS ( SELECT 1 FROM {$wpdb->term_relationships} r JOIN {$wpdb->term_taxonomy} t ON t.term_taxonomy_id = r.term_taxonomy_id WHERE r.object_id = p.ID AND t.taxonomy = 'editorial_format' ) ) )", $term ? $term->term_taxonomy_id : 0 );
	if ( cyberdat_ai_news_active() ) { $types = "( $types ) OR p.post_type = 'ai_news'"; }
	$claimed = array();
	foreach ( cyberdat_news_topics() as $key => $topic ) {
		foreach ( $topic['categories'] ?? array() as $slug ) { $claimed[ $slug ] = $key; }
	}
	$rows = array();
	for ( $offset = 0; $offset < 5000; $offset += 200 ) {
		$posts = $wpdb->get_results( $wpdb->prepare( "SELECT p.ID, p.post_type, p.post_title, p.post_excerpt, p.post_content, p.post_date_gmt FROM {$wpdb->posts} p WHERE p.post_status = 'publish' AND p.post_password = '' AND ( $types ) ORDER BY p.post_date DESC, p.ID DESC LIMIT %d, 200", $offset ) ); // $types is prepared above.
		foreach ( $posts as $post ) {
			$ai    = 'ai_news' === $post->post_type;
			$topic = $ai ? 'ai' : 'cyber';
			$terms = $ai || ! $claimed ? array() : get_the_terms( (int) $post->ID, 'category' );
			foreach ( is_array( $terms ) ? $terms : array() as $term_of_post ) { $topic = $claimed[ $term_of_post->slug ] ?? $topic; }
			$rows[] = array( (int) $post->ID, $topic, (int) strtotime( $post->post_date_gmt . ' UTC' ), ! $ai && '' !== cyberdat_story_kev( $post ), $ai ? '' : cyberdat_news_kind( $post ), ! $ai && cyberdat_news_no_fix( $post ) );
		}
		if ( count( $posts ) < 200 ) { break; }
	}
	set_transient( CYBERDAT_NEWS_INDEX, array( 'catalog' => $catalog, 'rows' => $rows ), 10 * MINUTE_IN_SECONDS );
	return $rows;
}
foreach ( array( 'save_post_post', 'save_post_ai_news', 'deleted_post', 'transition_post_status', 'set_object_terms' ) as $cyberdat_news_change ) {
	add_action( $cyberdat_news_change, static function () { delete_transient( CYBERDAT_NEWS_INDEX ); } );
}

/** The rows of one list: a topic ('' = all news) and a view of it. */
function cyberdat_news_rows( $topic = '', $show = '' ) {
	return array_values( array_filter( cyberdat_news_index(), static function ( $row ) use ( $topic, $show ) {
		return ( '' === $topic || $topic === $row[1] ) && ( '' === $show || ( 'exploited' === $show ? $row[3] : $show === $row[4] ) );
	} ) );
}

/** The newest posts of a topic ('' = all news) without those of $exclude (ids). */
function cyberdat_news_posts( $topic, $count, $exclude = array() ) {
	$ids = array_slice( array_values( array_diff( array_column( cyberdat_news_rows( $topic ), 0 ), array_map( 'intval', $exclude ) ) ), 0, $count );
	if ( $ids ) { _prime_post_caches( $ids ); }
	return array_values( array_filter( array_map( 'get_post', $ids ) ) );
}
/** The topic of a story of News, '' for any other post. */
function cyberdat_news_topic_of( $id ) {
	static $of = null;
	$of ??= array_column( cyberdat_news_index(), 1, 0 );
	return $of[ (int) $id ] ?? '';
}

/** Address of a topic, view and page. */
function cyberdat_news_url( $topic = '', $show = '', $page = 1 ) {
	$entry = cyberdat_news_topics()[ $topic ] ?? array();
	$url = home_url( user_trailingslashit( 'news' . ( $entry ? '/' . $entry['slug'] : '' ) . ( $page > 1 ? '/page/' . $page : '' ) ) );
	return $show ? add_query_arg( 'show', $show, $url ) : $url;
}

/**
 * The addresses below /news/, added while WordPress reads its stored rules: installing or removing the theme files needs no
 * flush and leaves nothing in the database. Explicit root rules precede a category with the same slug.
 */
add_filter( 'option_rewrite_rules', static function ( $rules ) {
	if ( ! is_array( $rules ) || ! $rules ) { return $rules; }
	$slugs = implode( '|', array_filter( array_column( cyberdat_news_topics(), 'slug' ) ) );
	// The stories of the plugin cyberdat-ai-news; without it WordPress would not know the variable and show its front page.
	$ai = cyberdat_ai_news_active() ? array(
		'^news/ai/feed/?$' => 'index.php?post_type=ai_news&feed=rss2',
		'^news/ai/([^/]+)/embed/?$' => 'index.php?ai_news=$matches[1]&embed=true',
		'^news/ai/([^/]+)/?$' => 'index.php?ai_news=$matches[1]',
	) : array();
	return array(
		'^news/?$' => 'index.php?editorial_format=news',
		'^news/feed/?$' => 'index.php?editorial_format=news&feed=rss2', // Not the category News: an article of the worker is in another one.
		'^news/page/([0-9]{1,5})/?$' => 'index.php?editorial_format=news&paged=$matches[1]',
		'^news/(' . $slugs . ')/page/([0-9]{1,5})/?$' => 'index.php?editorial_format=news&cyberdat_news_topic=$matches[1]&paged=$matches[2]',
		'^news/(' . $slugs . ')/?$' => 'index.php?editorial_format=news&cyberdat_news_topic=$matches[1]',
	) + $ai + $rules;
} );
add_filter( 'query_vars', static function ( $vars ) { $vars[] = 'cyberdat_news_topic'; return $vars; } );

/** The list this request shows, null elsewhere: topic, show, page, pages, total, first (rows of the big story), rows, missing, move. */
function cyberdat_news_request( $set = false ) {
	static $request = null;
	if ( false !== $set ) { $request = $set; }
	return $request;
}

/** How many of $total stories stand at the top: one, and more only while enough are left for the list. */
function cyberdat_news_top( $total ) { return min( $total, max( 1, min( CYBERDAT_NEWS_TOP, $total - CYBERDAT_NEWS_KEEP ) ) ); }

/** The main query of /news/ gets the stories of the list. Its archive object stays the term "news", so titles and menus keep working. */
function cyberdat_news_main_query( $query ) {
	if ( is_admin() || ! $query->is_main_query() ) { return; }
	// AI News is an article like the others: in the feed of the site and wherever the newest posts are listed.
	if ( cyberdat_ai_news_active() && ! $query->is_comment_feed() && ! $query->get( 'post_type' ) && ( $query->is_home() || $query->is_feed() && ! $query->is_singular() && ! $query->is_archive() && ! $query->is_search() ) ) { $query->set( 'post_type', array( 'post', 'ai_news' ) ); }
	if ( ! $query->is_tax( 'editorial_format', 'news' ) ) { return; }
	if ( $query->is_feed() ) { // The feed of News has the stories of News. An article without a format is one of them.
		$query->set( 'editorial_format', '' );
		$query->set( 'post_type', array( 'post', 'ai_news' ) );
		$query->set( 'post__in', array_slice( array_column( cyberdat_news_rows(), 0 ), 0, 200 ) ?: array( 0 ) );
		return;
	}
	$slug  = (string) $query->get( 'cyberdat_news_topic' );
	$topic = '' === $slug ? '' : (string) array_search( $slug, array_map( static function ( $entry ) { return $entry['slug'] ?? ''; }, cyberdat_news_topics() ), true );
	$show  = 'cyber' === $topic && isset( $_GET['show'] ) && is_string( $_GET['show'] ) && isset( cyberdat_news_views()[ $_GET['show'] ] ) ? $_GET['show'] : ''; // Chosen from the fixed list.
	$rows  = cyberdat_news_rows( $topic, $show );
	$total = count( $rows );
	$big   = cyberdat_news_top( $total );
	$first = $big + CYBERDAT_NEWS_CARDS;
	$pages = 1 + (int) ceil( max( 0, $total - $first ) / CYBERDAT_NEWS_PAGE );
	$page  = max( 1, (int) $query->get( 'paged' ) );
	$slice = 1 === $page ? array_slice( $rows, 0, $first ) : array_slice( $rows, $first + ( $page - 2 ) * CYBERDAT_NEWS_PAGE, CYBERDAT_NEWS_PAGE );
	// A page number that an older division of the list had (posts_per_page, or nine on the first page) keeps working: it leads to the last page.
	$old   = max( (int) ceil( $total / max( 1, (int) get_option( 'posts_per_page' ) ) ), 1 + (int) ceil( max( 0, $total - 9 ) / CYBERDAT_NEWS_PAGE ) );
	$move  = $page > $pages && $page <= $old ? $pages : 0;
	cyberdat_news_request( array(
		'topic' => $topic, 'show' => $show, 'page' => $page, 'pages' => $pages, 'total' => $total, 'big' => $big, 'rows' => array_column( $slice, null, 0 ), 'move' => $move,
		'missing' => ( $page > 1 && ! $slice ) || ( '' !== $slug && ! $total && ( '' === $topic || '' !== $show || empty( cyberdat_news_topics()[ $topic ]['always'] ) ) ),
	) );
	$query->set( 'editorial_format', '' ); // The queried term is already known; the list below replaces its posts.
	$query->set( 'post_type', array( 'post', 'ai_news' ) );
	$query->set( 'post__in', array_column( $slice, 0 ) ?: array( 0 ) );
	$query->set( 'orderby', 'post__in' );
	$query->set( 'ignore_sticky_posts', true );
	$query->set( 'nopaging', true );
}
add_action( 'pre_get_posts', 'cyberdat_news_main_query' );
add_filter( 'the_posts', static function ( $posts, $query ) {
	if ( $query->is_main_query() && cyberdat_news_request() ) {
		$query->found_posts   = cyberdat_news_request()['total'];
		$query->max_num_pages = cyberdat_news_request()['pages'];
	}
	return $posts;
}, 10, 2 );

/** Where an address of the former section /ai-news/ is now, '' for any other path. $path: below the home address. */
function cyberdat_news_moved( $path ) {
	if ( ! preg_match( '~^/ai-news(?:/(.*))?$~s', $path, $m ) ) { return ''; }
	$rest = trim( $m[1] ?? '', '/' );
	// A story and the feed keep their name; the topic pages and page numbers of that section do not exist any more.
	return cyberdat_news_url( 'ai' ) . ( '' !== $rest && ! str_contains( $rest, '/' ) ? user_trailingslashit( $rest ) : '' );
}
add_action( 'template_redirect', static function () {
	$home = untrailingslashit( (string) wp_parse_url( home_url(), PHP_URL_PATH ) );
	$path = (string) wp_parse_url( $_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH ); // Only compared; the new address is escaped by the redirect.
	$to   = '' === $home || str_starts_with( $path, $home . '/' ) ? cyberdat_news_moved( substr( $path, strlen( $home ) ) ) : '';
	if ( $to && wp_safe_redirect( $to, 301 ) ) { exit; }
}, 1 );

/** An empty topic has no page, AI without stories leads to /news/ until there are some; an old page number moves; the topic address has one spelling. */
add_action( 'template_redirect', static function () {
	$news = cyberdat_news_request();
	if ( ! $news ) { return; }
	if ( 'ai' === $news['topic'] && ! $news['total'] ) {
		nocache_headers();
		wp_safe_redirect( cyberdat_news_url(), 302 );
		exit;
	}
	if ( $news['move'] ) {
		wp_safe_redirect( cyberdat_news_url( $news['topic'], $news['show'], $news['move'] ), 302 );
		exit;
	}
	if ( $news['missing'] ) {
		global $wp_query;
		$wp_query->set_404();
		$wp_query->posts      = array();
		$wp_query->post_count = 0;
		status_header( 404 );
		nocache_headers();
	}
}, 5 );
/** WordPress knows only the address of the term and would lead every topic back to /news/. */
add_filter( 'redirect_canonical', static function ( $to ) {
	$news = cyberdat_news_request();
	if ( ! $news || '' === $news['topic'] || is_404() ) { return $to; }
	$path = (string) wp_parse_url( $_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH ); // Only compared.
	$url  = cyberdat_news_url( $news['topic'], $news['show'], $news['page'] );
	return untrailingslashit( $path ) === untrailingslashit( (string) wp_parse_url( $url, PHP_URL_PATH ) ) && $path !== wp_parse_url( $url, PHP_URL_PATH ) ? $url : false;
} );

/** Title of News and its topics, and the canonical of a topic, for WordPress and Rank Math. A view is the same list, so its canonical is the topic. */
function cyberdat_news_heading() {
	$news = cyberdat_news_request();
	return $news && $news['topic'] ? cyberdat_news_topics()[ $news['topic'] ]['title'] : __( 'News', 'cyberdat' );
}
function cyberdat_news_is_topic() { return cyberdat_news_request() && '' !== cyberdat_news_request()['topic'] && ! is_404(); }
add_filter( 'document_title_parts', static function ( $parts ) {
	if ( cyberdat_news_request() && ! is_404() ) { $parts['title'] = cyberdat_news_heading(); }
	return $parts;
} );
add_filter( 'rank_math/frontend/title', static function ( $title ) {
	if ( ! cyberdat_news_request() || is_404() ) { return $title; }
	/* translators: %d: page number. */
	return cyberdat_news_heading() . ( cyberdat_news_request()['page'] > 1 ? ' - ' . sprintf( __( 'Page %d', 'cyberdat' ), cyberdat_news_request()['page'] ) : '' ) . ' - ' . get_bloginfo( 'name', 'display' );
}, 20 );
add_filter( 'rank_math/frontend/canonical', static function ( $url ) {
	return cyberdat_news_is_topic() && $url ? cyberdat_news_url( cyberdat_news_request()['topic'], '', cyberdat_news_request()['page'] ) : $url;
}, 20 );
add_action( 'wp_head', static function () {
	if ( cyberdat_news_is_topic() && ! defined( 'RANK_MATH_VERSION' ) ) { echo '<link rel="canonical" href="' . esc_url( cyberdat_news_url( cyberdat_news_request()['topic'], '', cyberdat_news_request()['page'] ) ) . '">' . "\n"; }
} );

add_filter( 'body_class', static function ( $classes ) { if ( cyberdat_news_request() && ! is_404() ) { $classes[] = 'cd-news'; } return $classes; } );
function cyberdat_news_assets() {
	if ( ! cyberdat_news_request() || is_404() ) { return; }
	cyberdat_design_style( 'cyberdat-news', '/assets/css/news.css', array( 'cyberdat-design' ) );
	cyberdat_design_script( 'cyberdat-local-time', '/assets/js/local-time.js' );
	if ( 1 !== cyberdat_news_request()['page'] ) { return; }
	cyberdat_live_feed_assets();
	cyberdat_design_script( 'cyberdat-news', '/assets/js/news.js' );
}
add_action( 'wp_enqueue_scripts', 'cyberdat_news_assets', 31 );
add_action( 'template_redirect', static function () {
	if ( ! cyberdat_news_request() ) { return; }
	remove_action( 'wp_head', 'print_emoji_detection_script', 7 );
	remove_action( 'wp_print_styles', 'print_emoji_styles' );
	remove_action( 'wp_enqueue_scripts', 'wp_enqueue_emoji_styles' );
}, 20 );

/** "Today 16:20 UTC", "Yesterday 18:30 UTC", then the date. The page may lie in a cache, so it says UTC; local-time.js puts it on the reader's clock. */
function cyberdat_news_time( $time, $now ) {
	$clock = gmdate( 'H:i', $time ) . ' UTC';
	if ( gmdate( 'Y-m-d', $now ) === gmdate( 'Y-m-d', $time ) ) { return sprintf( /* translators: %s: time of day. */ __( 'Today %s', 'cyberdat' ), $clock ); }
	if ( gmdate( 'Y-m-d', $now - DAY_IN_SECONDS ) === gmdate( 'Y-m-d', $time ) ) { return sprintf( /* translators: %s: time of day. */ __( 'Yesterday %s', 'cyberdat' ), $clock ); }
	return gmdate( gmdate( 'Y', $now ) === gmdate( 'Y', $time ) ? 'M j' : 'M j, Y', $time );
}
/** The same as an element. Escaped here. */
function cyberdat_news_clock( $post ) {
	$time = (int) strtotime( $post->post_date_gmt . ' UTC' );
	return '<time datetime="' . esc_attr( gmdate( 'Y-m-d\TH:i:s\Z', $time ) ) . '" data-local-time>' . esc_html( cyberdat_news_time( $time, time() ) ) . '</time>';
}

/** What the page says about a story; every word is stored with it. $row: its row of the index. Tone of the pulse: exploited, ai or cyber. */
function cyberdat_news_story( $post, $row ) {
	$topics = cyberdat_news_topics();
	$ai     = 'ai' === $row[1] && function_exists( 'cdan_item' ) ? cdan_item( $post ) : null;
	$labels = array();
	if ( $row[3] ) { $labels[] = array( __( 'Actively exploited', 'cyberdat' ), 'alert' ); }
	if ( $row[5] ) { $labels[] = array( __( 'No fix yet', 'cyberdat' ), 'alert' ); }
	if ( 'investigations' === $row[4] ) { $labels[] = array( __( 'Investigation', 'cyberdat' ), '' ); }
	if ( $ai ) { $labels[] = array( $ai['label'], '' ); }
	$product = $ai ? cyberdat_ai_news_product( $ai ) : cyberdat_story_product( $post->post_content );
	$about   = $ai ? '' : cyberdat_signal_cut( $product, 48 );
	if ( '' === $about && preg_match( '~<dd class="cdca-article-fact-investigation_by">(.*?)</dd>~s', $post->post_content, $m ) ) { $about = cyberdat_signal_cut( html_entity_decode( wp_strip_all_tags( $m[1] ), ENT_QUOTES, 'UTF-8' ), 48 ); }
	if ( '' === $about ) { $about = $ai ? ( $ai['topic']->name ?? '' ) : cyberdat_editorial_category( $post->ID ); }
	$minutes = preg_match( '~\b(\d{1,2}) min read</span>~', $post->post_content, $m ) ? (int) $m[1] : cyberdat_reading_minutes( $post );
	return array(
		'post' => $post, 'topic' => $row[1], 'chip' => $topics[ $row[1] ]['label'], 'chip_tone' => $topics[ $row[1] ]['tone'], 'labels' => $labels,
		'tone' => $row[3] ? 'exploited' : ( 'ai' === $row[1] ? 'ai' : 'cyber' ), 'title' => html_entity_decode( get_the_title( $post ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ), 'url' => get_permalink( $post ),
		/* translators: %d: minutes of reading. */
		'time' => cyberdat_news_clock( $post ), 'about' => $about, 'product' => $product, 'minutes' => sprintf( __( '%d min', 'cyberdat' ), max( 1, $minutes ) ),
	);
}

function cyberdat_news_chips( $story ) {
	echo '<span class="nl-chips"><span class="nl-chip is-' . esc_attr( $story['chip_tone'] ) . '">' . esc_html( $story['chip'] ) . '</span>';
	foreach ( $story['labels'] as list( $label, $tone ) ) { echo '<span class="nl-chip' . ( $tone ? ' is-' . esc_attr( $tone ) : '' ) . '">' . esc_html( $label ) . '</span>'; }
	echo '</span>';
}

/**
 * A decorative cover, never drawn larger than the picture is; '' without one. $sizes is the width the picture is drawn at, not that of
 * its box, which may cut it. $later: the address waits in data attributes until news.js needs it.
 */
function cyberdat_news_image( $post, $sizes, $size = 'medium_large', $first = false, $later = false ) {
	$id = get_post_thumbnail_id( $post );
	if ( ! $id ) { return ''; }
	$attributes = array( 'alt' => '', 'sizes' => $sizes, 'decoding' => 'async', 'loading' => $first ? 'eager' : 'lazy' ) + ( $first ? array( 'fetchpriority' => 'high' ) : array() );
	$html       = cyberdat_clean_picture( $post, $attributes );
	if ( '' === $html ) {
		$full = wp_get_attachment_image_src( $id, 'full' );
		if ( $full && $full[1] && $full[2] ) { $attributes['style'] = sprintf( 'max-width:%dpx;max-height:%dpx', $full[1], $full[2] ); }
		$html = str_replace( 'sizes="auto, ', 'sizes="', wp_get_attachment_image( $id, $size, false, $attributes ) ); // "auto" would be the box.
	} else {
		$html = str_replace( '<img ', '<img style="max-width:1600px;max-height:900px" ', $html );
	}
	return $later ? preg_replace( '/ (src|srcset)="/', ' data-$1="', $html ) : $html;
}

/** The logo of the cover the article was approved with, '' without one. It stands beside the picture, which has none. */
function cyberdat_news_logo( $post ) {
	$logo = function_exists( 'cdca_publication_logo' ) ? cdca_publication_logo( get_post( $post )->ID ?? 0 ) : null;
	return $logo ? sprintf( '<img class="nl-logo" src="%s" width="%d" height="%d" alt="" decoding="async" loading="lazy">', esc_url( $logo['url'] ), $logo['width'], $logo['height'] ) : '';
}

/** Tabs: a link per topic with stories. */
function cyberdat_news_tabs() {
	$news = cyberdat_news_request();
	$tabs = array( '' => array( __( 'All news', 'cyberdat' ), cyberdat_news_url(), 'cyber' ) );
	foreach ( cyberdat_news_topics() as $key => $topic ) {
		$url = cyberdat_news_url( $key );
		if ( $url && ( cyberdat_news_rows( $key ) || ! empty( $topic['always'] ) ) ) { $tabs[ $key ] = array( $topic['label'], $url, $topic['tone'] ); }
	}
	echo '<nav class="nl-tabs" aria-label="' . esc_attr__( 'News topics', 'cyberdat' ) . '"><ul>';
	foreach ( $tabs as $key => list( $label, $url, $tone ) ) { printf( '<li><a class="is-%s" href="%s"%s>%s</a></li>', esc_attr( $tone ), esc_url( $url ), $key === $news['topic'] ? ( 1 === $news['page'] && '' === $news['show'] ? ' aria-current="page"' : ' aria-current="true"' ) : '', esc_html( $label ) ); }
	echo '</ul></nav>';
}

/** Buttons of the Cybersecurity page: only views that have stories, and none when there is nothing to choose. */
function cyberdat_news_view_links() {
	$news  = cyberdat_news_request();
	$views = 'cyber' === $news['topic'] ? array_filter( cyberdat_news_views(), static function ( $show ) { return (bool) cyberdat_news_rows( 'cyber', $show ); }, ARRAY_FILTER_USE_KEY ) : array();
	if ( ! $views ) { return; }
	echo '<nav class="nl-views" aria-label="' . esc_attr__( 'Cybersecurity stories', 'cyberdat' ) . '"><ul>';
	foreach ( array( '' => __( 'All', 'cyberdat' ) ) + $views as $show => $label ) { printf( '<li><a href="%s"%s>%s</a></li>', esc_url( cyberdat_news_url( 'cyber', $show ) ), $show === $news['show'] ? ' aria-current="true"' : '', esc_html( $label ) ); }
	echo '</ul></nav>';
}

/** The doors to the topics: [topic entry, address, picture of a story that is not on the page yet, else of its newest]. */
function cyberdat_news_doors( $shown ) {
	$doors = array();
	foreach ( cyberdat_news_topics() as $key => $topic ) {
		$rows = cyberdat_news_rows( $key );
		$url  = $rows ? cyberdat_news_url( $key ) : '';
		if ( ! $url ) { continue; }
		$ids     = array_column( $rows, 0 );
		$image   = '';
		foreach ( array_slice( array_merge( array_diff( $ids, $shown ), array_reverse( array_intersect( $ids, $shown ) ) ), 0, 12 ) as $id ) {
			$image = cyberdat_news_image( $id, '(min-width: 40.01rem) 600px, 92vw' );
			if ( $image ) { break; }
		}
		$doors[] = $topic + array( 'url' => $url, 'image' => $image );
	}
	return count( $doors ) > 1 ? $doors : array();
}
