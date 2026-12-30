<?php
/**
 * CVSS Calculator — interactive workspace markup.
 * Every metric is server-rendered as radio buttons with its explanation (inc/cvss-metrics.json); the score is
 * calculated in the browser by assets/js/cvss-calculator/*.js. Only a CVE number is ever sent, to this site.
 */
defined( 'ABSPATH' ) || exit;
$cyberdat_cv_group = static function ( $version, $group ) {
	foreach ( $group['parts'] as $part ) :
		?>
		<?php if ( '' !== $part['name'] ) : ?><h4 class="cd-cv-part"><?php echo esc_html( $part['name'] ); ?></h4><?php endif; ?>
		<?php foreach ( $part['metrics'] as $metric ) :
			$id    = 'cd-cv-' . str_replace( '.', '', $version ) . '-' . $metric['key'];
			$start = isset( $metric['values']['X'] ) ? 'X' : ( preg_match( '/^(?:[CIA]|[VS][CIA])$/', $metric['key'] ) ? 'N' : array_key_first( $metric['values'] ) );
			?>
			<fieldset class="cd-cv-metric" data-cv-metric="<?php echo esc_attr( $metric['key'] ); ?>">
				<legend><?php echo esc_html( $metric['name'] ); ?> <abbr><?php echo esc_html( $metric['key'] ); ?></abbr></legend>
				<p class="cd-cv-ask"><?php echo esc_html( $metric['ask'] ); ?></p>
				<div class="cd-cv-options">
					<?php foreach ( $metric['values'] as $value => $told ) : ?>
						<label class="cd-cv-option"><input type="radio" name="<?php echo esc_attr( $id ); ?>" value="<?php echo esc_attr( $value ); ?>" aria-describedby="<?php echo esc_attr( $id ); ?>-now"<?php checked( $value, $start ); ?>><span><?php echo esc_html( $told[0] ); ?></span></label>
					<?php endforeach; ?>
				</div>
				<p class="cd-cv-now" id="<?php echo esc_attr( $id ); ?>-now" data-cv-now></p>
				<details class="cd-cv-all"><summary><?php esc_html_e( 'What each value means', 'cyberdat' ); ?></summary><dl>
					<?php foreach ( $metric['values'] as $value => $told ) : ?>
						<div data-cv-value="<?php echo esc_attr( $value ); ?>"><dt><?php echo esc_html( $told[0] . ' (' . $value . ')' ); ?></dt><dd><span><?php echo esc_html( $told[1] ); ?></span> <span class="cd-cv-example"><?php echo esc_html( 'Example: ' . $told[2] ); ?></span></dd></div>
					<?php endforeach; ?>
				</dl></details>
			</fieldset>
		<?php endforeach; ?>
	<?php endforeach;
};
?>
<div class="cd-la cd-cv" data-cvss data-lookup="<?php echo esc_url( rest_url( 'cyberdat/v1/cvss' ) ); ?>">
	<noscript><p class="cd-la-callout cd-la-callout--warning"><?php esc_html_e( 'The calculator needs JavaScript, because the score is calculated in your browser. The explanations below work without it.', 'cyberdat' ); ?></p></noscript>
	<p class="cd-la-callout cd-la-callout--error" data-cv-unsupported hidden><?php esc_html_e( 'The calculator could not start in this browser. Try a current version of Edge, Chrome, Firefox or Safari.', 'cyberdat' ); ?></p>

	<div class="cd-la-app" data-cv-app hidden>
		<p class="cd-la-callout cd-la-callout--privacy"><strong><?php esc_html_e( 'Calculated in your browser.', 'cyberdat' ); ?></strong> <?php esc_html_e( 'The vector and the score stay in this tab. Only when you search for a CVE, its number is sent to our server, and nothing else you enter.', 'cyberdat' ); ?></p>

		<section class="cd-la-panel cd-cv-start" aria-labelledby="cd-cv-start">
			<h2 id="cd-cv-start"><?php esc_html_e( 'Start with a CVE or a vector', 'cyberdat' ); ?></h2>
			<div class="cd-cv-starts">
				<form data-cv-cve-form novalidate>
					<label class="cd-la-label" for="cd-cv-cve"><?php esc_html_e( 'CVE number', 'cyberdat' ); ?></label>
					<div class="cd-cv-line"><input id="cd-cv-cve" class="cd-la-text notranslate" translate="no" type="text" maxlength="40" placeholder="CVE-2021-44228" spellcheck="false" autocomplete="off" autocapitalize="characters" aria-describedby="cd-cv-cve-help cd-cv-cve-status" data-cv-cve><button type="submit" class="cd-la-button cd-la-button--primary"><?php esc_html_e( 'Find scores', 'cyberdat' ); ?></button></div>
					<p id="cd-cv-cve-help" class="cd-la-help"><?php esc_html_e( 'Shows every published score with its version and source.', 'cyberdat' ); ?></p>
				</form>
				<form data-cv-paste-form novalidate>
					<label class="cd-la-label" for="cd-cv-paste"><?php esc_html_e( 'Or paste a vector', 'cyberdat' ); ?></label>
					<div class="cd-cv-line"><input id="cd-cv-paste" class="cd-la-text notranslate" translate="no" type="text" maxlength="1200" placeholder="CVSS:4.0/AV:N/AC:L/…" spellcheck="false" autocomplete="off" autocapitalize="off" aria-describedby="cd-cv-paste-help" data-cv-paste><button type="submit" class="cd-la-button cd-la-button--secondary"><?php esc_html_e( 'Use vector', 'cyberdat' ); ?></button></div>
					<p id="cd-cv-paste-help" class="cd-la-help"><?php esc_html_e( 'Version 3.1 or 4.0. If something is wrong, you see where.', 'cyberdat' ); ?></p>
				</form>
			</div>
			<div class="cd-la-callout cd-la-callout--error notranslate" translate="no" role="alert" data-cv-error hidden></div>
			<p id="cd-cv-cve-status" class="cd-la-status" role="status" aria-live="polite" data-cv-cve-status></p>
			<div class="cd-cv-found notranslate" translate="no" data-cv-found hidden></div>
		</section>

		<section class="cd-la-panel cd-cv-calc" aria-labelledby="cd-cv-calc" data-cv-calc>
			<h2 id="cd-cv-calc" tabindex="-1"><?php esc_html_e( 'Calculate the score', 'cyberdat' ); ?></h2>
			<fieldset class="cd-cv-version"><legend><?php esc_html_e( 'CVSS version', 'cyberdat' ); ?></legend><div class="cd-cv-options">
				<?php foreach ( array( '3.1', '4.0' ) as $version ) : ?>
					<label class="cd-cv-option"><input type="radio" name="cd-cv-version" value="<?php echo esc_attr( $version ); ?>"<?php checked( '3.1', $version ); ?>><span><?php echo esc_html( 'CVSS ' . $version ); ?></span></label>
				<?php endforeach; ?>
			</div></fieldset>

			<div class="cd-cv-score" data-cv-score data-severity="None">
				<p class="cd-cv-number"><output class="notranslate" translate="no" data-cv-number>0.0</output> <span><b data-cv-severity>None</b><small data-cv-name></small></span></p>
				<div class="cd-cv-side"><p class="cd-cv-meaning" data-cv-meaning></p><p class="cd-cv-more" data-cv-more hidden></p></div>
			</div>
			<p class="screen-reader-text" role="status" aria-live="polite" data-cv-live></p>
			<label class="cd-la-label" for="cd-cv-vector"><?php esc_html_e( 'Vector', 'cyberdat' ); ?></label>
			<input id="cd-cv-vector" class="cd-la-text cd-cv-vector notranslate" translate="no" type="text" readonly data-cv-vector>
			<div class="cd-la-row cd-la-row--compact">
				<button type="button" class="cd-la-button cd-la-button--secondary" data-cv-copy="vector"><?php esc_html_e( 'Copy vector', 'cyberdat' ); ?></button>
				<button type="button" class="cd-la-button cd-la-button--secondary" data-cv-copy="link"><?php esc_html_e( 'Copy link', 'cyberdat' ); ?></button>
				<button type="button" class="cd-la-button cd-la-button--ghost" data-cv-reset><?php esc_html_e( 'Start again', 'cyberdat' ); ?></button>
			</div>
			<p class="cd-la-status" role="status" aria-live="polite" data-cv-status></p>

			<?php foreach ( cyberdat_cvss_metrics() as $version => $groups ) : ?>
				<div class="cd-cv-form" data-cv-form="<?php echo esc_attr( $version ); ?>"<?php echo '3.1' === (string) $version ? '' : ' hidden'; ?>>
					<?php foreach ( $groups as $group ) : ?>
						<?php if ( $group['open'] ) : ?>
							<div class="cd-cv-group" data-cv-group="<?php echo esc_attr( $group['key'] ); ?>"><h3><?php echo esc_html( $group['name'] ); ?></h3><p class="cd-la-help"><?php echo esc_html( $group['note'] ); ?></p><?php $cyberdat_cv_group( (string) $version, $group ); ?></div>
						<?php else : ?>
							<details class="cd-cv-group" data-cv-group="<?php echo esc_attr( $group['key'] ); ?>"><summary><h3><?php echo esc_html( $group['name'] ); ?></h3> <span class="cd-cv-set" data-cv-set></span></summary><p class="cd-la-help"><?php echo esc_html( $group['note'] ); ?></p><?php $cyberdat_cv_group( (string) $version, $group ); ?></details>
						<?php endif; ?>
					<?php endforeach; ?>
				</div>
			<?php endforeach; ?>
		</section>
	</div>

	<div class="cd-la-info cd-cv-info">
		<section aria-labelledby="cd-cv-what">
			<h2 id="cd-cv-what"><?php esc_html_e( 'What is a CVSS score?', 'cyberdat' ); ?></h2>
			<p><?php esc_html_e( 'A CVSS score is a number from 0.0 to 10.0 that says how severe a vulnerability is. CVSS stands for Common Vulnerability Scoring System. It is a public standard, owned by FIRST, an organization of security teams. The score is not a guess: somebody answers a fixed list of questions about the flaw, for example whether the attack works over the network and whether the attacker needs an account. The answers form the vector, a short text such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, and a formula turns it into the score.', 'cyberdat' ); ?></p>
			<p><?php esc_html_e( 'Different organizations can answer the questions differently. That is why one CVE may have several scores: one from the vendor, one from NVD, one from CISA. The vector shows where they disagree.', 'cyberdat' ); ?></p>
		</section>
		<section aria-labelledby="cd-cv-levels">
			<h2 id="cd-cv-levels"><?php esc_html_e( 'CVSS severity levels', 'cyberdat' ); ?></h2>
			<div class="cd-la-table-wrap"><table class="cd-la-table cd-cv-levels"><caption><?php esc_html_e( 'The levels are the same in CVSS 3.1 and 4.0.', 'cyberdat' ); ?></caption><thead><tr><th scope="col"><?php esc_html_e( 'Level', 'cyberdat' ); ?></th><th scope="col"><?php esc_html_e( 'CVSS score', 'cyberdat' ); ?></th></tr></thead><tbody>
				<?php foreach ( array( 'None' => '0.0', 'Low' => '0.1 – 3.9', 'Medium' => '4.0 – 6.9', 'High' => '7.0 – 8.9', 'Critical' => '9.0 – 10.0' ) as $level => $range ) : ?>
					<tr data-severity="<?php echo esc_attr( $level ); ?>"><th scope="row"><?php echo esc_html( $level ); ?></th><td><?php echo esc_html( $range ); ?></td></tr>
				<?php endforeach; ?>
			</tbody></table></div>
		</section>
		<section aria-labelledby="cd-cv-versions">
			<h2 id="cd-cv-versions"><?php esc_html_e( 'CVSS 4.0 and CVSS 3.1: what is different?', 'cyberdat' ); ?></h2>
			<ul>
				<li><?php esc_html_e( 'Scope is gone. Version 4.0 asks about the damage twice instead: once for the vulnerable system, once for other systems behind it.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'Attack Requirements is new. It separates “the target has to be in a certain state” from “the attacker has to get around a protection”.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'User Interaction has three values: none, passive and active.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'The temporal metrics became one threat metric, Exploit Maturity. If nobody fills it in, version 4.0 assumes the worst case.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'The name says what went into the score: CVSS-B is base only, CVSS-BT adds the threat, CVSS-BE your environment, CVSS-BTE both.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'Supplemental metrics are new, such as Safety or Recovery. They inform people and never change the score.', 'cyberdat' ); ?></li>
			</ul>
			<p><?php esc_html_e( 'The same flaw can get different scores in 3.1 and 4.0. Always name the version together with the score, and do not compare a 3.1 score with a 4.0 score.', 'cyberdat' ); ?></p>
		</section>
		<section aria-labelledby="cd-cv-not">
			<h2 id="cd-cv-not"><?php esc_html_e( 'What a CVSS score does not tell you', 'cyberdat' ); ?></h2>
			<ul>
				<li><?php esc_html_e( 'It is not your risk. A flaw with 9.8 in a product you do not use is no problem for you; one with 6.5 on your most important server can be.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'A base score does not say whether anyone attacks the flaw. The KEV catalog of CISA lists flaws with confirmed attacks, and EPSS estimates how likely attacks are.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'It does not say whether you run a vulnerable version. The advisory of the vendor does.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'It rates one flaw at a time. Attackers can combine several flaws with low scores.', 'cyberdat' ); ?></li>
			</ul>
		</section>
		<section aria-labelledby="cd-cv-privacy">
			<h2 id="cd-cv-privacy"><?php esc_html_e( 'Privacy', 'cyberdat' ); ?></h2>
			<ul>
				<li><?php esc_html_e( 'Everything you select or paste as a vector is calculated in this browser tab and is not sent anywhere.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'If you search for a CVE, only its number goes to our server. If we do not have the scores, our server asks the CVE Program and NVD, keeps the public answer for up to a day and limits the number of requests. For this limit it keeps a scrambled form of your network address for ten minutes, not together with the CVE number.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'The current vector is written into the address bar after the # sign, so that you can share the page. Browsers do not send this part to the server.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'The Content Security Policy of this page allows scripts to talk to this site only.', 'cyberdat' ); ?></li>
			</ul>
		</section>
		<section aria-labelledby="cd-cv-limits">
			<h2 id="cd-cv-limits"><?php esc_html_e( 'Limitations', 'cyberdat' ); ?></h2>
			<ul>
				<li><?php esc_html_e( 'The calculator covers versions 3.1 and 4.0. Scores of version 3.0 and 2.0 are shown as their source published them and cannot be recalculated here.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'If a CVE has several scores, all are shown. The page does not choose one for you and does not say which is right.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'New CVEs often have no score yet, and some never get one.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'The explanations are short. The specification of FIRST decides in case of doubt.', 'cyberdat' ); ?></li>
			</ul>
		</section>
		<section aria-labelledby="cd-cv-sources">
			<h2 id="cd-cv-sources"><?php esc_html_e( 'Sources and credits', 'cyberdat' ); ?></h2>
			<ul>
				<li><?php esc_html_e( 'CVSS is owned by FIRST.Org, Inc. (FIRST) and used by permission. FIRST is a US-based non-profit organization whose mission is to help computer security incident response teams across the world. This page is not a product of FIRST and is not endorsed by it.', 'cyberdat' ); ?></li>
				<li><?php printf( esc_html__( 'CVSS 4.0 is scored by the unmodified code of cvss-v4-calculator, copyright 2023 FIRST.ORG, Inc., Red Hat, and contributors, BSD 2-Clause License, version of %1$s (commit %2$s). The license is published with this tool as LICENSE-cvss40-BSD-2-Clause.txt.', 'cyberdat' ), esc_html( CYBERDAT_CVSS_V4_DATE ), esc_html( substr( CYBERDAT_CVSS_V4_COMMIT, 0, 7 ) ) ); ?></li>
				<li><?php esc_html_e( 'CVSS 3.1 is scored by the unmodified code of the FIRST calculator, copyright 2019 FIRST.ORG, Inc., BSD 3-Clause License. The license text is at the top of cvsscalc31.js.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'Published scores come from the CVE Program and from NVD (NIST). This product uses the NVD API but is not endorsed or certified by the NVD.', 'cyberdat' ); ?></li>
				<li><?php esc_html_e( 'The explanations and examples are written by CyberDat after the specifications CVSS 3.1 and CVSS 4.0 of FIRST.', 'cyberdat' ); ?></li>
			</ul>
			<p class="cd-la-meta"><?php printf( esc_html__( 'Engine %1$s · cvss-v4-calculator %2$s · cvsscalc31 of FIRST', 'cyberdat' ), esc_html( CYBERDAT_CVSS_ENGINE ), esc_html( substr( CYBERDAT_CVSS_V4_COMMIT, 0, 7 ) ) ); ?></p>
		</section>
	</div>
</div>
