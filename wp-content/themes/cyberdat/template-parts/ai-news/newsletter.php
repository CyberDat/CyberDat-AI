<?php
/** Sign-up for the daily brief. Shown only when a mailing exists (filter cyberdat_ai_news_newsletter_url). */
defined( 'ABSPATH' ) || exit;
$url = cyberdat_ai_news_newsletter_url();
if ( ! $url ) { return; }
?>
<section class="ai-newsletter" aria-labelledby="ai-newsletter">
	<div><h2 id="ai-newsletter"><?php esc_html_e( 'The day in AI, in five minutes', 'cyberdat' ); ?></h2><p><?php esc_html_e( 'AI Daily Brief: one email each morning, verified stories only.', 'cyberdat' ); ?></p></div>
	<form action="<?php echo esc_url( $url ); ?>" method="post"><label for="ai-email"><?php esc_html_e( 'Email address', 'cyberdat' ); ?></label><div><input id="ai-email" type="email" name="email" autocomplete="email" required><button type="submit"><?php esc_html_e( 'Subscribe', 'cyberdat' ); ?></button></div></form>
</section>
