<?php
/** Sources and licences. A layer of the threat map is named only while it is switched on. The CVE licence is the text of cve.org, word for word (2027-01-01). */
defined( 'ABSPATH' ) || exit;
$layers = array_filter( CDTM::layers(), array( 'CDTM', 'configured' ) );
$link   = static function ( $url ) { return '<a href="' . esc_url( $url ) . '">' . esc_html( $url ) . '</a>'; };
// phpcs:disable WordPress.Security.EscapeOutput -- links are escaped in $link.
?>
<p>CyberDat uses public data and free software. Thank you to everyone who makes it available. None of the organisations below has checked or endorses CyberDat.</p>

<h2>Vulnerability data</h2>
<ul>
<li><strong>CVE® records:</strong> copyright The MITRE Corporation, used under the CVE Terms of Use (<?php echo $link( 'https://www.cve.org/Legal/TermsOfUse' ); ?>). CVE is a registered trademark of The MITRE Corporation.
<details>
<summary>CVE Terms of Use</summary>
<p><strong>License</strong></p>
<p><strong>Submissions:</strong> For all materials you submit to the Common Vulnerabilities and Exposures (CVE<sup>™</sup>), you hereby grant to The MITRE Corporation (MITRE) and all CVE Numbering Authorities (CNAs) a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute such materials and derivative works. Unless required by applicable law or agreed to in writing, you provide such materials on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied, including, without limitation, any warranties or conditions of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A PARTICULAR PURPOSE.</p>
<p><strong>CVE Usage:</strong> MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE<sup>™</sup>). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.</p>
<p><strong>Disclaimers</strong></p>
<p>ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN PROVIDED BY MITRE ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.</p>
</details></li>
<li><strong>National Vulnerability Database:</strong> This product uses the NVD API but is not endorsed or certified by the NVD.</li>
<li><strong>CISA Known Exploited Vulnerabilities Catalog:</strong> public domain (CC0).</li>
<li><strong>CVSS:</strong> owned by FIRST.Org, Inc. and used by permission. The calculator uses the code published by FIRST, Red Hat and contributors (BSD licences).</li>
</ul>

<h2>Threat map</h2>
<ul>
<?php if ( isset( $layers['ransomware'] ) ) : ?><li><strong>Source: Ransomware.live</strong> (<?php echo $link( 'https://www.ransomware.live' ); ?>) for reported ransomware victims.</li>
<?php endif; ?>
<?php if ( isset( $layers['radar'] ) ) : ?><li><strong>Data: Cloudflare Radar</strong> (<?php echo $link( 'https://radar.cloudflare.com' ); ?>), licensed under CC BY-NC 4.0 (<?php echo $link( 'https://creativecommons.org/licenses/by-nc/4.0/' ); ?>), for DDoS targets.</li>
<?php endif; ?>
<li><strong>abuse.ch Feodo Tracker</strong> for botnet servers (CC0).</li>
<li><strong>Map:</strong> Natural Earth (public domain) through world-atlas (ISC licence). Borders follow UN-recognised boundaries.</li>
</ul>

<h2>Tools</h2>
<ul>
<li><strong>MITRE ATLAS™:</strong> copyright MITRE, Apache License 2.0.</li>
<li><strong>MITRE ATT&amp;CK®:</strong> © The MITRE Corporation, reproduced and distributed with its permission.</li>
<li><strong>LOLBAS:</strong> GPL version 3. The changed data and the source code are available on the page of the LotL Command Analyzer.</li>
<li><strong>Public Suffix List:</strong> Mozilla Public License 2.0.</li>
<li><strong>OWASP:</strong> Top 10 for LLM Applications 2026 and Top 10 for Agentic Applications 2026, copyright OWASP Foundation, licensed under CC BY-SA 4.0 (<?php echo $link( 'https://creativecommons.org/licenses/by-sa/4.0/' ); ?>).</li>
<li><strong>Unicode data:</strong> copyright Unicode, Inc., Unicode License V3, used by the software that checks our articles.</li>
</ul>

<h2>Pictures, flags and fonts</h2>
<ul>
<li><strong>Flags:</strong> flag-icons, copyright Panayiotis Lipiridis, MIT licence.</li>
<li><strong>Product logos:</strong> drawings from SVG Logos and Simple Icons (CC0) and Lobe Icons (MIT licence). The logos themselves belong to their owners.</li>
<li><strong>Fonts:</strong> Inter, Space Grotesk and JetBrains Mono, SIL Open Font License, loaded from our own server. Our article pictures also use DejaVu Sans Mono, Bitstream Vera licence.</li>
</ul>
<p>The full licence texts are published with the files of each tool and of the website.</p>
<?php cyberdat_legal_changed(); ?>
