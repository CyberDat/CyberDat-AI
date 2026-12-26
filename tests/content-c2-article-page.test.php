<?php
/** The article page (owner 26.12): label, "In 30 seconds", cards or the red box, version table, checks, key facts; a part without data is not there. Synthetic. */
define('ABSPATH',__DIR__);$p=dirname(__DIR__).'/wp-content/plugins/cyberdat-content/includes/';require $p.'c2/error.php';require $p.'c2/unicode.php';require $p.'article-render.php';
$n=0;$ok=static function(string $label,bool $x)use(&$n){++$n;if(!$x){fwrite(STDERR,"FAIL $label\n");exit(1);}};
$frag=static fn($id,$text,$locator='x')=>['id'=>$id,'kind'=>'official_excerpt','locator'=>$locator,'text'=>$text];
$snap=['scope'=>['target'=>['vendor'=>'Acme','product'=>'Gateway','cve'=>'CVE-2026-1001']],'story_support'=>['product'=>'Gateway','attack_types'=>['auth_bypass','unclassified'],'facts'=>['cve'=>'CVE-2026-1001','kev_date'=>'2026-12-01','cwe'=>['CWE-287'],'cvss'=>'9.8','fixed_versions'=>['6.9.2','6.10.1'],'affected_table'=>[['component'=>'Gateway','vulnerable'=>'before 6.9.2','fixed'=>'6.9.2'],['component'=>'Gateway 6.10','vulnerable'=>'6.10.0','fixed'=>'6.10.1']]]],
 'sources'=>[['id'=>'S1','role'=>'cisa_kev','title'=>'Acme Gateway','url'=>'https://www.cisa.gov/kev','fragments'=>[$frag('E1','CVE-2026-1001')]],['id'=>'S2','role'=>'vendor_advisory','title'=>'Advisory','url'=>'https://acme.example/a','fragments'=>[$frag('E2','x')]]]];
$t=static fn($text,$kind='fact')=>['kind'=>$kind,'text'=>$text];
$doc=['schema'=>'cyberdat-content-document/6','hook'=>'Acme Gateway flaw could let attackers in [1]','cover_line'=>'Attackers could get in [1]','covered_cves'=>['CVE-2026-1001'],'sources'=>[['number'=>1,'source_id'=>'S1','fragment_ids'=>['E1']],['number'=>2,'source_id'=>'S2','fragment_ids'=>['E2']]],
 'what_it_is'=>[$t('A gateway.','explainer')],'what_happened'=>[$t('It has a flaw. [1]')],'how_attack_works'=>[$t('It should ask who you are. It does not.','explainer')],'what_this_means'=>[$t('Imagine you run it.','scene')],
 'what_to_do'=>[$t("Update Acme Gateway to the release for your version.\n{{affected_table}} [2]"),$t("If you cannot update yet, Acme gives this workaround: “Turn it off:”\n    config gateway\n    set status off [2]"),$t('US federal agencies have until 9 December 2026 to fix CVE-2026-1001. [1]')],'unknowns'=>[]];
$page=static fn(array $change=[],?array $with=null,array $options=[])=>cdca_article_render(array_merge($doc,$change),$with??$snap,$options);
$cards=[['title'=>'Attacker sends a token','kind'=>'explainer','text'=>'An attacker sends a token.'],['title'=>'Gateway skips the check','kind'=>'explainer','text'=>'The gateway does not check it.'],['title'=>'Attacker could get in','kind'=>'explainer','text'=>'The attacker could get in.']];

$h=$page(['how_attack_works'=>$cards,'flaw_line'=>'The gateway does not check a token.'],null,['editor_approved'=>true,'date'=>'7 Dec 2026']);
$ok('label-and-byline',str_contains($h,'is-exploited">Actively exploited')&&str_contains($h,'min read')&&str_contains($h,'CyberDat Editorial · Reviewed by a human editor · 7 Dec 2026'));
$ok('first-line',str_contains($h,'<p class="cdca-article-dek">CISA confirms attacks on CVE-2026-1001. Fixed versions are out.</p>'));
$ok('cards',substr_count($h,'cdca-article-step-label')===3&&str_contains($h,'<li><span class="cdca-article-step-label">Step 3</span><h3>Attacker could get in</h3><p>The attacker could get in.</p></li></ol>')&&!str_contains($h,'What the attacker gets'));
$ok('thirty-seconds',str_contains($h,'<h2>In 30 seconds</h2><ul><li>The gateway does not check a token.</li><li>The attacker could get in.</li><li>Update to 6.9.2 or 6.10.1.</li></ul>'));
$ok('text-behind-the-cards',str_contains($page(['how_attack_works'=>[...$cards,$t('Only when the portal is on.','explainer')]]),'</ol><div class="cdca-story-paragraph"><p>Only when the portal is on.</p></div></section>'));
$h=$page(['attack_result'=>'The attacker could read the mail.']);
$ok('red-box',!str_contains($h,'cdca-article-steps')&&str_contains($h,'It does not.</p></div><div class="cdca-article-gain"><h3>What the attacker gets</h3><p>The attacker could read the mail.</p></div></section>'));
$h=$page();$ok('paragraph-alone',!str_contains($h,'cdca-article-steps')&&!str_contains($h,'cdca-article-gain')&&str_contains($h,'It should ask who you are.'));
$ok('thirty-seconds-of-an-old-article',substr_count(explode('</section>',explode('In 30 seconds',$h)[1])[0],'<li>')===3&&str_contains($h,'<li>Attackers could get in.</li>'));

$ok('versions-in-their-own-part',str_contains($h,'<h2>Who is affected</h2><div class="cdca-article-table-wrap" ')&&substr_count($h,'<table')===1&&str_contains($h,'class="cdca-article-vulnerable">before 6.9.2')&&str_contains($h,'class="cdca-article-fixed">6.10.1')&&!str_contains($h,'affected_table')&&strpos($h,'Who is affected')<strpos($h,'<h2>What to do</h2>'));
$ok('source-of-the-versions',preg_match('~cdca-article-note">Source: Acme<sup~',$h)===1);
$ok('checks-and-remarks',substr_count($h,'cdca-article-checkbox')===2&&preg_match('~cdca-article-remarks">.*US federal agencies~s',$h)===1);
$ok('commands-alone',str_contains($h,"<pre class=\"cdca-story-code\" tabindex=\"0\">config gateway\nset status off</pre>")&&preg_match('~Turn it off:”<sup~',$h)===1);
$ok('mark-close-to-the-word',str_contains($h,'It has a flaw.<sup'));
$ok('key-facts',str_contains($h,'<dt>Status</dt><dd class="cdca-article-fact-status">Exploited in the wild · CISA KEV')&&str_contains($h,'<dt>Product</dt><dd class="cdca-article-fact-product">Gateway (Acme)')&&str_contains($h,'<dt>Impact</dt><dd class="cdca-article-fact-impact">Login bypass</dd>')&&str_contains($h,'fixed_in">6.9.2 · 6.10.1')&&str_contains($h,'<dt>Weakness</dt>')&&!str_contains($h,'CVSS'));
$ok('sources-say-what-they-are',str_contains($h,' — CISA, added 1 December 2026')&&str_contains($h,' — Acme, security advisory'));

// nothing known: no box, no frame, no heading
$bare=$snap;$bare['story_support']=['product'=>'Gateway','attack_types'=>['unclassified'],'facts'=>['cve'=>'CVE-2026-1001','kev_date'=>null,'cwe'=>[],'cvss'=>null,'fixed_versions'=>[],'affected_table'=>[]]];$bare['sources'][0]['role']='nvd';
$h=$page(['what_to_do'=>[$t('Acme names no release with the fix. Ask Acme whether there is an update for your version. [2]')],'how_attack_works'=>$doc['how_attack_works']],$bare);
$ok('no-empty-parts',!preg_match('~<(dd|li|section|aside|ul|ol|dl|p|td)[^>]*></\1>~',$h)&&!str_contains($h,'Who is affected')&&!str_contains($h,'About ')&&!str_contains($h,'<dt>Impact')&&!str_contains($h,'<dt>Fixed in')&&!str_contains($h,'<dt>Weakness')&&!str_contains($h,'<dt>Status')&&!str_contains($h,"What we don")&&!str_contains($h,'cdca-article-remarks'));
$ok('no-attacks-claimed',!str_contains($h,'CISA confirms')&&!str_contains($h,'is-exploited')&&str_contains($h,'The official texts name no fixed version.'));
$with=$snap;$with['sources'][]=['id'=>'S3','role'=>'cyberdat_context','title'=>'c','url'=>'https://x.example/','fragments'=>[$frag('E9','A console for hosts.')],'context_provenance'=>['field_map'=>['E9'=>'about']]];
$ok('about-the-product',str_contains($page([],$with),'<section class="cdca-article-about"><h2>About Gateway</h2><p>A console for hosts.</p></section>'));
$ok('open-question',str_contains($page(['unknowns'=>[$t('The sources do not say who is behind it. [1]')]]),'cdca-article-unknowns"><h2>What we don&#039;t know</h2>'));
$ok('nothing-active',!str_contains($page(['how_attack_works'=>[['title'=>'<b>x</b>']+$cards[0],$cards[1],$cards[2]],'attack_result'=>'x','flaw_line'=>'<script>1</script>']),'<script>')&&!str_contains($page(['how_attack_works'=>[['title'=>'<b>x</b>']+$cards[0],$cards[1],$cards[2]]]),'<b>x'));

// an investigation: the same page, no CVE and no versions
$inv=['schema'=>'cyberdat-content-document/7','investigation'=>['publisher'=>'Acme Labs','title'=>'R','url'=>'https://labs.example/r','published_at'=>'2026-12-04T08:00:00Z','attack'=>['id'=>'A1','name'=>'X','who'=>'Y','whom'=>'Z'],'left_out'=>[]],'in_short'=>['Attackers sent a fake invoice [1]','They stole passwords [1]'],
 'sources'=>[['number'=>1,'source_id'=>'S1','fragment_ids'=>['E1']]],'what_happened'=>[$t('Acme Labs says so. [1]')],'how_attack_works'=>array_map(static fn($c)=>['kind'=>'fact','text'=>$c['text'].' [1]']+$c,$cards),'what_to_do'=>[$t('Change the passwords. Check the logs. [1]')]];
$is=['scope'=>['target'=>[]],'sources'=>[['id'=>'S1','role'=>'vendor_investigation','title'=>'R','url'=>'https://labs.example/r','fragments'=>[$frag('E1','x')]]]];unset($doc['covered_cves']);
$h=$page($inv,$is,['editor_approved'=>true]);
$ok('investigation',str_contains($h,'Attack investigation')&&substr_count($h,'cdca-article-step-label')===3&&substr_count($h,'cdca-article-checkbox')===2&&str_contains($h,'<li>Attackers sent a fake invoice.</li><li>They stole passwords.</li><li>Change the passwords.</li>')&&!str_contains($h,'<table')&&!str_contains($h,'<dt>CVE')&&str_contains($h,'<dt>Investigation by</dt>')&&str_contains($h,'<dd class="cdca-article-fact-published">4 December 2026'));
$ok('investigation-without-advice',!str_contains($page(['what_to_do'=>[$t('The report gives no advice. [1]','notice')]]+$inv,$is),'cdca-article-checkbox'));
echo json_encode(['status'=>'PASS','checks'=>$n]),"\n";
