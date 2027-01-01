<?php
/**
 * The form on /contact/. One message becomes one plain text letter to the mailbox of the site. Nothing of it is stored or logged,
 * the visitor gets no cookie and no copy. Works without JavaScript: the answer to the POST is the page itself.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_CONTACT_TO          = 'info@cyberdat.eu';
const CYBERDAT_CONTACT_SUBJECT     = 'Message from the CyberDat contact form';
const CYBERDAT_CONTACT_PER_VISITOR = 3;  // Letters of one address in ten minutes.
const CYBERDAT_CONTACT_PER_HOUR    = 30; // Letters of the whole site.
const CYBERDAT_CONTACT_MIN         = 20;
const CYBERDAT_CONTACT_MAX         = 5000;
const CYBERDAT_CONTACT_SECONDS     = 3;  // Nobody writes a message faster.

/** The time the form was shown, signed. */
function cyberdat_contact_stamp( $time ) {
	return $time . '.' . substr( hash_hmac( 'sha256', 'contact|' . $time, wp_salt( 'nonce' ) ), 0, 32 );
}

/** Seconds since the form was shown, null for a stamp that is not ours or older than a day. */
function cyberdat_contact_age( $stamp ) {
	if ( ! preg_match( '/^(\d{10})\.[0-9a-f]{32}$/D', $stamp, $m ) || ! hash_equals( cyberdat_contact_stamp( $m[1] ), $stamp ) ) { return null; }
	$age = time() - (int) $m[1];
	return $age >= 0 && $age <= DAY_IN_SECONDS ? $age : null;
}

/** One field of the form as clean UTF-8 text; line breaks only where they are allowed. */
function cyberdat_contact_field( $post, $key, $lines = false ) {
	$text = is_string( $post[ $key ] ?? null ) ? wp_check_invalid_utf8( $post[ $key ], true ) : '';
	$text = str_replace( array( "\r\n", "\r" ), "\n", $text );
	return trim( preg_replace( $lines ? '/[\x00-\x08\x0B-\x1F\x7F]+/' : '/[\x00-\x1F\x7F]+/', ' ', $text ) );
}

/** Counts one letter, or says no. The address is kept only as a keyed hash, until its ten minutes are over (cyberdat_forget_visitors). */
function cyberdat_contact_allowed( $now ) {
	global $wpdb;
	$lock = 'cyberdat_contact_' . substr( md5( DB_NAME . $wpdb->prefix ), 0, 12 );
	if ( '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 5)', $lock ) ) ) { return false; }
	try {
		wp_cache_delete( 'cyberdat_contact_hour', 'options' );
		$hour = get_option( 'cyberdat_contact_hour' );
		$hour = is_array( $hour ) && $hour[0] > $now ? $hour : array( $now + HOUR_IN_SECONDS, 0 );
		if ( $hour[1] >= CYBERDAT_CONTACT_PER_HOUR ) { return false; }
		// Behind a proxy every visitor has its private address: then only the limit of the whole site counts.
		$ip = filter_var( $_SERVER['REMOTE_ADDR'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
		if ( $ip ) {
			$key = 'cyberdat_contact_v_' . substr( hash_hmac( 'sha256', $ip, wp_salt( 'nonce' ) ), 0, 20 );
			wp_cache_delete( $key, 'transient' );
			$own = get_transient( $key );
			$own = is_array( $own ) && $own[0] > $now ? $own : array( $now + 600, 0 );
			if ( $own[1] >= CYBERDAT_CONTACT_PER_VISITOR ) { return false; }
			set_transient( $key, array( $own[0], $own[1] + 1 ), max( 1, $own[0] - $now ) );
			cyberdat_forget_at( $own[0] );
		}
		update_option( 'cyberdat_contact_hour', array( $hour[0], $hour[1] + 1 ), false );
		return true;
	} finally {
		$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
	}
}

/** The mail server of wp-config.php: array of the four values, array() when none is set, null when only some are. */
function cyberdat_contact_smtp() {
	$set = array();
	foreach ( array( 'HOST', 'PORT', 'USER', 'PASS' ) as $name ) {
		$value = defined( 'CYBERDAT_SMTP_' . $name ) ? constant( 'CYBERDAT_SMTP_' . $name ) : '';
		if ( is_scalar( $value ) && '' !== (string) $value ) { $set[ $name ] = (string) $value; }
	}
	return ! $set || 4 === count( $set ) ? $set : null;
}

/** Encrypted or not at all: TLS from the first byte on port 465, STARTTLS on the others, the certificate checked in both cases. */
function cyberdat_contact_use_smtp( $mailer, $smtp ) {
	$mailer->isSMTP();
	$mailer->Host        = $smtp['HOST'];
	$mailer->Port        = (int) $smtp['PORT'];
	$mailer->SMTPAuth    = true;
	$mailer->Username    = $smtp['USER'];
	$mailer->Password    = $smtp['PASS'];
	$mailer->SMTPSecure  = 465 === (int) $smtp['PORT'] ? 'ssl' : 'tls';
	$mailer->SMTPOptions = array( 'ssl' => array( 'verify_peer' => true, 'verify_peer_name' => true, 'allow_self_signed' => false ) );
	$mailer->SMTPDebug   = 0;
	$mailer->Timeout     = 15;
}

/** True only when wp_mail() handed the letter over. */
function cyberdat_contact_send( $values ) {
	$smtp = cyberdat_contact_smtp();
	if ( null === $smtp ) { return false; }
	$use = static function ( $mailer ) use ( $smtp ) { if ( $smtp ) { cyberdat_contact_use_smtp( $mailer, $smtp ); } };
	add_action( 'phpmailer_init', $use, 99 );
	$body = 'Name: ' . ( '' !== $values['name'] ? $values['name'] : '-' ) . "\nEmail: " . $values['email'] . "\n\n" . $values['message'] . "\n";
	$sent = wp_mail( CYBERDAT_CONTACT_TO, CYBERDAT_CONTACT_SUBJECT, $body, array( 'Content-Type: text/plain; charset=UTF-8', 'From: CyberDat <' . CYBERDAT_CONTACT_TO . '>', 'Reply-To: ' . $values['email'] ) );
	remove_action( 'phpmailer_init', $use, 99 );
	return true === $sent;
}

/** What the page shows: status ('', check, wait, old, failed, sent), values, errors by field, stamp. */
function cyberdat_contact_answer( $post ) {
	$values = array( 'name' => cyberdat_contact_field( $post, 'cd_name' ), 'email' => cyberdat_contact_field( $post, 'cd_email' ), 'message' => cyberdat_contact_field( $post, 'cd_message', true ) );
	$stamp  = cyberdat_contact_field( $post, 'cd_time' );
	$age    = cyberdat_contact_age( $stamp );
	$out    = array( 'status' => 'failed', 'values' => $values, 'errors' => array(), 'stamp' => null === $age ? cyberdat_contact_stamp( time() ) : $stamp );
	if ( mb_strlen( $values['name'] ) > 100 ) { $out['errors']['name'] = 'Use at most 100 characters.'; }
	if ( strlen( $values['email'] ) > 254 || ! is_email( $values['email'] ) ) { $out['errors']['email'] = 'Enter a valid email address.'; }
	$length = mb_strlen( $values['message'] );
	if ( $length < CYBERDAT_CONTACT_MIN || $length > CYBERDAT_CONTACT_MAX ) { $out['errors']['message'] = 'Write between 20 and 5,000 characters.'; }
	if ( $out['errors'] ) { $out['status'] = 'check'; return $out; }
	if ( '' !== cyberdat_contact_field( $post, 'cd_website' ) ) { return $out; } // Only a program fills a field nobody sees.
	if ( null === $age ) { $out['status'] = 'old'; return $out; }
	if ( $age < CYBERDAT_CONTACT_SECONDS ) { $out['status'] = 'wait'; return $out; }
	if ( cyberdat_contact_allowed( time() ) && cyberdat_contact_send( $values ) ) { $out['status'] = 'sent'; }
	return $out;
}

/** The state of this request. Called before the page is drawn, so a letter goes out once. */
function cyberdat_contact_state() {
	static $state = null;
	if ( null === $state ) {
		$state = 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) && isset( $_POST['cd_message'] )
			? cyberdat_contact_answer( wp_unslash( $_POST ) ) // phpcs:ignore WordPress.Security.NonceVerification -- signed time instead: a nonce of a visitor is the same for all visitors.
			: array( 'status' => '', 'values' => array( 'name' => '', 'email' => '', 'message' => '' ), 'errors' => array(), 'stamp' => cyberdat_contact_stamp( time() ) );
	}
	return $state;
}

add_action( 'wp', static function () {
	if ( 'contact' !== cyberdat_legal_current() ) { return; }
	if ( ! headers_sent() ) { header( 'Cache-Control: no-store' ); }
	cyberdat_contact_state();
} );
