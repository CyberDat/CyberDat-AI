<?php
/** Contact: the text and the form (inc/contact.php). A field name must not be one WordPress reads itself, such as "name". */
defined( 'ABSPATH' ) || exit;
$form   = cyberdat_contact_state();
$values = $form['values'];
$status = array(
	'check'  => 'Please check the form. Your message was not sent.',
	'wait'   => 'Please wait a few seconds and send the message again.',
	'old'    => 'This page was open for too long. Please send the message again.',
	'failed' => 'Your message was not sent. Please write to info@cyberdat.eu.',
	'sent'   => 'Your message was sent.',
)[ $form['status'] ] ?? '';
$attributes = static function ( $field ) use ( $form ) { return isset( $form['errors'][ $field ] ) ? ' aria-invalid="true" aria-describedby="cd-' . $field . '-error"' : ''; };
$error      = static function ( $field ) use ( $form ) { if ( isset( $form['errors'][ $field ] ) ) { echo '<p class="cd-form-error" id="cd-' . esc_attr( $field ) . '-error">' . esc_html( $form['errors'][ $field ] ) . '</p>'; } };
// phpcs:disable WordPress.Security.EscapeOutput -- $attributes holds fixed words only.
?>
<p>Found a mistake, have a question or a tip? Write to us. We read every message.</p>
<p>Privacy: <?php echo cyberdat_legal_link( 'privacy-policy', 'how we handle your message' ); ?></p>
<?php if ( $status ) : ?><p class="cd-form-status is-<?php echo esc_attr( $form['status'] ); ?>" id="contact-status" role="<?php echo 'sent' === $form['status'] ? 'status' : 'alert'; ?>" tabindex="-1" autofocus><?php echo esc_html( $status ); ?></p><?php endif; ?>
<?php if ( 'sent' !== $form['status'] ) : ?>
<form class="cd-form" method="post" action="<?php echo esc_url( get_permalink() ); ?>#contact-status">
	<p><label for="cd-name">Name (optional)</label><input type="text" id="cd-name" name="cd_name" maxlength="100" autocomplete="name" value="<?php echo esc_attr( $values['name'] ); ?>"<?php echo $attributes( 'name' ); ?>></p>
	<?php $error( 'name' ); ?>
	<p><label for="cd-email">Email</label><input type="email" id="cd-email" name="cd_email" maxlength="254" autocomplete="email" required value="<?php echo esc_attr( $values['email'] ); ?>"<?php echo $attributes( 'email' ); ?>></p>
	<?php $error( 'email' ); ?>
	<p><label for="cd-message">Message</label><textarea id="cd-message" name="cd_message" rows="10" minlength="20" maxlength="5000" required<?php echo $attributes( 'message' ); ?>><?php echo "\n" . esc_textarea( $values['message'] ); ?></textarea></p>
	<?php $error( 'message' ); ?>
	<p class="screen-reader-text" aria-hidden="true"><label for="cd-website">Leave this field empty</label><input type="text" id="cd-website" name="cd_website" tabindex="-1" autocomplete="off"></p>
	<input type="hidden" name="cd_time" value="<?php echo esc_attr( $form['stamp'] ); ?>">
	<p><button type="submit">Send message</button></p>
</form>
<?php endif; ?>
<p>You can also write to <a href="mailto:info@cyberdat.eu">info@cyberdat.eu</a>.</p>
