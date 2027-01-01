<?php
/** Impressum. Name and address come from Settings > Legal pages and are read only here. */
defined( 'ABSPATH' ) || exit;
$data    = cyberdat_legal_data();
$missing = cyberdat_impressum_missing();
$mail    = CYBERDAT_CONTACT_TO;
$contact = cyberdat_legal_url( 'contact' );
?>
<?php if ( $missing ) : ?><p class="cd-form-status" role="status">Only you can see this page. Visitors get “Page not found” until these details are entered under <a href="<?php echo esc_url( admin_url( 'options-general.php?page=cyberdat-legal' ) ); ?>">Settings, Legal pages</a>: <?php echo esc_html( implode( ', ', $missing ) ); ?>.</p><?php endif; ?>
<p><strong>Information according to § 5 DDG</strong><br>
<?php echo implode( "<br>\n", array_map( 'esc_html', array_filter( array( $data['name'], 'CyberDat', $data['co'], $data['street'], '' === $data['city'] ? '' : $data['city'] . ', Germany' ), 'strlen' ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput ?></p>
<p><strong>Contact</strong><br>
Email: <a href="mailto:<?php echo esc_attr( $mail ); ?>"><?php echo esc_html( $mail ); ?></a><?php if ( $contact ) : ?><br>
Contact form: <a href="<?php echo esc_url( $contact ); ?>"><?php echo esc_html( preg_replace( '~^https?://~', '', $contact ) ); ?></a><?php endif; ?></p>
<p><strong>Responsible for the editorial content according to § 18 (2) MStV</strong><br>
<?php echo esc_html( $data['name'] ); ?>, address as above</p>
<?php if ( '' !== $data['vat'] ) : ?><p><strong>VAT identification number</strong><br>
<?php echo esc_html( $data['vat'] ); ?></p><?php endif; ?>
