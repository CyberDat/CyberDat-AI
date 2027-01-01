<?php
/** Privacy Policy. Two names come from Settings > Legal pages; a sentence whose name is not entered is left out. */
defined( 'ABSPATH' ) || exit;
$data = cyberdat_legal_data();
?>
<?php if ( '' === $data['mail'] && current_user_can( 'manage_options' ) ) : ?><p class="cd-form-status" role="status">Only you can see this note. The company that runs the mailbox is not entered under <a href="<?php echo esc_url( admin_url( 'options-general.php?page=cyberdat-legal' ) ); ?>">Settings, Legal pages</a>, so two sentences under “Who else handles the data” are missing.</p><?php endif; ?>
<p><strong>In short.</strong> You can read CyberDat without an account. We set no cookies for readers, show no consent banner, use no analytics or advertising trackers, and load nothing from other companies' servers. Our web server writes a technical log, as every web server does.</p>

<h2>Who is responsible</h2>
<p>The controller is the person named in the <?php echo cyberdat_legal_link( 'impressum', 'Impressum' ); // phpcs:ignore WordPress.Security.EscapeOutput ?>. For privacy questions, write to <a href="mailto:info@cyberdat.eu">info@cyberdat.eu</a>.</p>

<h2>When you open a page</h2>
<p>Your browser sends our server your IP address, the page you ask for, the date and time, the page you came from, and the name of your browser and system. We need this to deliver the page, find faults and stop attacks. The legal basis is our legitimate interest in a working and secure website (Art. 6(1)(f) GDPR). These entries are deleted after 7 days. Entries that document an attack are kept until it has been dealt with.</p>

<h2>Cookies and storage in your browser</h2>
<p>Readers get no cookies, and we store nothing else in your browser. Only the editors of CyberDat get cookies, when they log in.</p>

<h2>Our tools</h2>
<p>What you paste or open in a tool is checked in your own browser and is not sent to us. There is one exception. If you look up a CVE number in the CVSS Calculator, the number goes to our server. Our server then asks the CVE Program and the US National Vulnerability Database. They see the address of our server, not yours. To stop abuse, we keep a scrambled form of your IP address for up to ten minutes (Art. 6(1)(f) GDPR).</p>

<h2>Search</h2>
<p>The words you search for are part of the page address, so they appear in the technical log described above.</p>

<h2>If you write to us</h2>
<p>You can write to us by email or through our contact form. We use your email address and your message only to answer you (Art. 6(1)(f) GDPR, or Art. 6(1)(b) if it is about a contract). The form sends your message to our mailbox and keeps no copy on the website. To stop spam, it keeps a scrambled form of your IP address for up to ten minutes. We delete the exchange when it is finished, unless the law requires us to keep it.</p>

<h2>Who else handles the data</h2>
<p>Our website runs on a server of netcup GmbH, Emmy-Noether-Straße 10, 76131 Karlsruhe, Germany. The server is in Germany.<?php if ( '' !== $data['mail'] ) : ?> Our email is handled by <?php echo esc_html( $data['mail'] ); ?>. Both work for us under a data processing agreement (Art. 28 GDPR).<?php endif; ?><?php if ( '' !== $data['letters'] ) : ?> Letters to the address in the Impressum are received and scanned by <?php echo esc_html( $data['letters'] ); ?>.<?php endif; ?> We do not sell data or pass it on for advertising.</p>

<h2>Links and our channels</h2>
<p>Our articles link to other websites, and we have channels on services such as Telegram and WhatsApp. When you go there, the privacy rules of that service apply. Our pages contain plain links only, so those services learn nothing until you click.</p>

<h2>Your rights</h2>
<p>You can ask us which data we hold about you, have it corrected or deleted, have its use restricted, and receive it in a common format. <strong>You can object at any time to any use that is based on our legitimate interest.</strong> You can also complain to a data protection authority, for example the one where you live. Ours is the State Commissioner for Data Protection and Freedom of Information of Rhineland-Palatinate (Der Landesbeauftragte für den Datenschutz und die Informationsfreiheit Rheinland-Pfalz), Hintere Bleiche 34, 55116 Mainz, Germany, <a href="https://www.datenschutz.rlp.de">https://www.datenschutz.rlp.de</a>.</p>
<p>You do not have to give us any data, but without an IP address our server cannot send you a page. We make no automated decisions about you.</p>
<?php cyberdat_legal_changed(); ?>
