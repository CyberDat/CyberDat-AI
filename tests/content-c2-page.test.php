<?php
/** Document 8 through the server and onto the page: accepted by its schema and its job, every text in its own place, marks for the editor only. Synthetic. */
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('CDCA_C2_ISOLATED_TEST',true);$p=dirname(__DIR__).'/wp-content/plugins/cyberdat-content/includes/';
foreach(['error','json','unicode','schema','facts','config','snapshot','vendor','vendor-http','article-context','context31','article31','input31','image','story','story-input','input','result'] as $m){require_once $p.'c2/'.$m.'.php';}require_once $p.'cover/policy.php';require_once $p.'cover/panels.php';require_once $p.'article-render.php';
set_error_handler(static function($no,$text,$file,$line){throw new ErrorException($text,0,$no,$file,$line);});
$n=0;$ok=static function(string $label,bool $x)use(&$n){++$n;if(!$x){fwrite(STDERR,"FAIL $label\n");exit(1);}};
$C=dirname(__DIR__).'/schemas/content-agent-c2/v2.5/';$read=static fn(string $f)=>json_decode(file_get_contents($f));$E=$read($C.'example.page.json');$G=$read($C.'example.group.json')->input;$I=$read(__DIR__.'/fixtures/content-c2-investigation/example.json')->input;
$schema=CDCA_C2_Schema::group();$facts=new CDCA_C2_Facts($schema->caps());
$judge=static function(stdClass $r,stdClass $input,?callable $change=null)use($schema,$facts): string {$r=unserialize(serialize($r));$r->input_sha256=CDCA_C2_JSON::hash($input);$r->evidence_sha256=$input->evidence_sha256;if($change){$change($r);}
 try{$c=CDCA_C2_Result::validate($r,$input,CDCA_C2_JSON::hash($input),$schema,$facts,strtotime($r->provenance->completed_at),['a-secret-of-the-server']);return $c->policy.($c->facts_valid?'':' ?');}catch(CDCA_C2_Error $e){return $e->getMessage();}};
$ok('accepted',$judge($E->group,$G)==='c2-page/1'&&$judge($E->investigation,$I)==='c2-page/1');
$ok('of-another-job',$judge($E->group,$I,static function($r)use($E){$r->provenance=$E->investigation->provenance;})==='TARGET_MISMATCH'&&$judge($E->group,$G,static function($r){$r->input_sha256=str_repeat('0',64);})==='INPUT_CHANGED');
$ok('an-extra-field',$judge($E->group,$G,static function($r){$r->document->html='x';})==='INVALID_SCHEMA'&&$judge($E->group,$G,static function($r){$r->document->marks[0]->code='FINE';})==='INVALID_SCHEMA');
$ok('a-secret',$judge($E->group,$G,static function($r){$r->document->unknowns='It is a-secret-of-the-server.';})==='CREDENTIAL_LIKE_TEXT');
$ok('a-script',$judge($E->group,$G,static function($r){$r->document->headline='<script>1</script>';})==='ACTIVE_CONTENT'&&$judge($E->group,$G,static function($r){$r->document->unknowns='https://example.org/';})==='ACTIVE_CONTENT');
$ok('a-wrong-number-is-a-mark',$judge($E->group,$G,static function($r){$r->document->what_happened[0]='It hit 77 firms.';})==='c2-page/1');
$ok('old-provenance',$judge($E->group,$G,static function($r){$r->provenance->calls[0]->stage=$r->provenance->calls[0]->role='plan';})==='INVALID_SCHEMA');

$a=static fn($v)=>json_decode(json_encode($v),true);$doc=$a($E->group->document);$snap=$a($G->evidence_snapshot);$page=static fn(array $change=[],array $options=[])=>cdca_article_render(array_merge($doc,$change),$snap,$options);
$h=$page([],['editor_approved'=>true,'date'=>'26 Dec 2026']);
$ok('label-and-byline',str_contains($h,'is-exploited">Actively exploited')&&str_contains($h,'min read')&&str_contains($h,'Reviewed by a human editor · 26 Dec 2026'));
$ok('first-line',str_contains($h,'<h1>'.$doc['headline'].'</h1><p class="cdca-article-dek">'.$doc['subheadline'].' CISA confirms attacks on CVE-2026-12345. Fixed versions are out.</p>'));
$ok('thirty-seconds',str_contains($h,'<h2>In 30 seconds</h2><ul><li>'.implode('</li><li>',$doc['in_short']).'</li></ul>'));
$ok('cards',substr_count($h,'cdca-article-step-label')===3&&str_contains($h,'<li><span class="cdca-article-step-label">Step 3</span><h3>'.$doc['steps'][2]['title'].'</h3><p>'.$doc['steps'][2]['text'].'</p></li></ol></section>')&&!str_contains($h,'cdca-article-gain'));
$ok('nothing-between-the-cards-and-the-next-part',preg_match('~</ol></section><section><h2>What this means</h2>~',$h)===1);
$order=['In 30 seconds','What it is','What happened','How the attack works','What this means','Who is affected','What to do','What we don&#039;t know','Sources'];$at=array_map(static fn($t)=>strpos($h,'>'.$t.'</h2>'),$order);$sorted=$at;sort($sorted);$ok('order-of-the-parts',!in_array(false,$at,true)&&$at===$sorted);
$ok('versions-from-the-facts',substr_count($h,'cdca-article-fixed">')===count($snap['story_support']['facts']['affected_table'])&&str_contains($h,'cdca-article-note">Source: '));
$ok('a-version-without-a-fix',str_contains($h,'<td class="cdca-article-component">Xen Orchestra (old)</td><td class="cdca-article-vulnerable">5.0 through 5.9</td><td class="cdca-article-none">No fix named</td>'));
$ok('conditions-below-the-table',preg_match('~</table></div><p class="cdca-article-note">Source: [^<]+</p><p class="cdca-article-note">What decides whether you are affected\. Vates: “An exposed console~u',$h)===1);
$x=$snap;$x['story_support']['facts']['affected_table']=$x['story_support']['facts']['fixed_versions']=[];$z=cdca_article_render(['extra_rows'=>[]]+$doc,$x,['editor_approved'=>true]);$ok('conditions-alone',str_contains($z,'<h2>Who is affected</h2><p class="cdca-article-note">What decides')&&!str_contains($z,'<table')&&!str_contains($z,'Fixed versions are out'));
$z=cdca_article_render(['extra_rows'=>[['component'=>'A','vulnerable'=>'1.0','fixed'=>'1.1'],['component'=>'B','vulnerable'=>'2','fixed'=>'see b.example/x']]]+$doc,$x,['editor_approved'=>true]);$ok('table-of-the-worker',substr_count($z,'cdca-article-fixed">')===2&&str_contains($z,'Fixed versions are out.')&&str_contains($z,'<dd class="cdca-article-fact-fixed_in">1.1</dd>'));
$ok('checks',substr_count($h,'cdca-article-checkbox')===2&&preg_match('~<ul class="cdca-article-todo"><li><span[^>]*></span><div><p>Update Vates Xen Orchestra to~',$h)===1);
// One line is one branch with one fix: the row that packs three fixes gives way to the rows that take it apart, and only then.
$x['story_support']['facts']['affected_table']=[['component'=>'quill (Go)','vulnerable'=>'v2.9.3','fixed'=>'2.11.3, 2.10.12, 2.9.17']];$x['story_support']['facts']['fixed_versions']=['2.11.3, 2.10.12, 2.9.17'];$branch=static fn(string $b,string $f)=>['component'=>'Quill '.$b.'.x','vulnerable'=>'before '.$f,'fixed'=>$f];$three=[$branch('2.11','2.11.3'),$branch('2.10','2.10.12'),$branch('2.9','2.9.17')];
$z=cdca_article_render(['extra_rows'=>$three]+$doc,$x,['editor_approved'=>true]);$ok('packed-row-taken-apart',!str_contains($z,'quill (Go)')&&substr_count($z,'cdca-article-fixed">')===3&&str_contains($z,'fixed_in">2.11.3, 2.10.12, 2.9.17</dd>'));
$z=cdca_article_render(['extra_rows'=>[$three[0]]]+$doc,$x,['editor_approved'=>true]);$ok('packed-row-stays-when-a-fix-would-be-lost',str_contains($z,'quill (Go)'));$z=cdca_article_render(['extra_rows'=>[]]+$doc,$x,['editor_approved'=>true]);$ok('packed-row-of-an-older-version-stays',str_contains($z,'quill (Go)'));
$many=[];foreach(['3.1','3.2','3.3','3.4','3.5'] as $b){$many[]=$branch($b,$b.'.9');}$x['story_support']['facts']['affected_table']=$x['story_support']['facts']['fixed_versions']=[];$z=cdca_article_render(['extra_rows'=>$many]+$doc,$x,['editor_approved'=>true]);$ok('more-than-four-fixes-are-in-the-table',str_contains($z,'fixed_in">See the table</dd>'));
$z=cdca_article_render(['extra_rows'=>array_slice($many,0,4)]+$doc,$x,['editor_approved'=>true]);$ok('four-fixes-are-named',str_contains($z,'fixed_in">3.1.9 · 3.2.9 · 3.3.9 · 3.4.9</dd>'));
$z=cdca_article_render(['conditions'=>['Only a server behind a reverse proxy is at risk.']]+$doc,$snap,['editor_approved'=>true]);$ok('own-condition-stands-alone',str_contains($z,'<p class="cdca-article-note">Only a server behind a reverse proxy is at risk.</p>')&&!str_contains($z,'What decides'));
$ok('key-facts',str_contains($h,'<dt>Impact</dt><dd class="cdca-article-fact-impact">Control of managed hosts</dd>')&&str_contains($h,'<dt>CVE</dt>')&&str_contains($h,'<dt>Status</dt>')&&str_contains($h,'<dt>Fixed in</dt>')&&str_contains($h,'<dt>Weakness</dt>'));
$ok('sources-without-words-of-ours',substr_count(explode('<h2>Sources</h2>',$h)[1],'<li>')===count($snap['sources'])&&!stripos($h,'approved product context'));
$ok('marks-are-for-the-editor',!str_contains($h,'cdca-article-marks')&&!str_contains($h,'cdca-term-warning')&&!str_contains($h,'мало фактов')&&!str_contains($h,'not sure'));
foreach([['editor_approved'=>true],['reviewed'=>true]] as $o){$ok('no-mark-for-a-reader',!str_contains($page(['what_happened'=>['It hit 77 firms.']],$o),'cdca-article-marks'));}
$h=$page(['what_happened'=>['It hit 77 firms.']]);
$ok('the-editor-sees-the-marks',str_contains($h,'Для редактора, читателям не видно')&&str_contains($h,'Сверьте с источником: The attacker needs no account.')&&str_contains($h,'Коротко: в источниках мало фактов')&&str_contains($h,'Числа нет в источнике: It hit 77 firms. (77)')&&substr_count($h,'<mark class="cdca-term-warning"')===2);
$box=['steps'=>[],'attack'=>'The console does not ask who is there.','attacker_gets'=>'The attacker could control every host.'];$h=$page($box,['editor_approved'=>true]);
$ok('red-box',!str_contains($h,'cdca-article-steps')&&str_contains($h,'who is there.</p></div><div class="cdca-article-gain"><h3>What the attacker gets</h3><p>The attacker could control every host.</p></div></section>'));
$bare=$snap;$bare['story_support']=['product'=>'Gateway','attack_types'=>[],'facts'=>['cve'=>'CVE-2026-12345','cwe'=>[],'fixed_versions'=>[],'affected_table'=>[]]];foreach($bare['sources'] as &$s){$s['role']='nvd';}unset($s);
$h=cdca_article_render(array_merge($doc,['steps'=>[],'subheadline'=>'','what_it_is'=>'','unknowns'=>'','what_to_do'=>[],'update'=>'','conditions'=>[],'extra_rows'=>[],'in_short'=>[],'impact'=>'']),$bare,['editor_approved'=>true]);
$ok('no-empty-parts',!preg_match('~<(dd|li|section|aside|ul|ol|dl|p|td|h[123])[^>]*></\1>~',$h)&&!str_contains($h,'How the attack works')&&!str_contains($h,'Who is affected')&&!str_contains($h,'What to do')&&!str_contains($h,'In 30 seconds')&&!str_contains($h,'What it is')&&!str_contains($h,'cdca-article-dek')&&!str_contains($h,'<dt>Impact')&&!str_contains($h,"don&#039;t know"));
$ok('nothing-active',!str_contains($page(['headline'=>'<b>x</b>','steps'=>[['title'=>'<i>y</i>']+$doc['steps'][0],$doc['steps'][1],$doc['steps'][2]],'marks'=>[['code'=>'UNSURE','place'=>'','text'=>'<u>z</u>','why'=>'<u>w</u>']]]),'<b>x')&&!preg_match('~<[iu]>~',$page(['marks'=>[['code'=>'UNSURE','place'=>'','text'=>'<u>z</u>','why'=>'<u>w</u>']]])));

$inv=$a($E->investigation->document);$is=$a($I->evidence_snapshot);$h=cdca_article_render($inv,$is,['editor_approved'=>true]);
$ok('investigation',str_contains($h,'is-exploited">Attack investigation')&&str_contains($h,'Investigation by '.$is['sources'][0]['publisher']['name'])&&str_contains($h,'Read the original report')&&str_contains($h,'cdca-article-gain')&&!str_contains($h,'<table')&&!str_contains($h,'<dt>CVE')&&!str_contains($h,'<dt>Impact')&&str_contains($h,'<dt>Investigation by</dt>')&&substr_count($h,'cdca-article-checkbox')===2);
$ok('a-source-without-advice',preg_match('~<h2>What to do</h2><ul class="cdca-article-todo"><li><span[^>]*></span><div><p>Fernwood Labs gives no advice in this report\.</p></div></li></ul></section>~',cdca_article_render(['what_to_do'=>[],'update'=>'Fernwood Labs gives no advice in this report.']+$inv,$is,['editor_approved'=>true]))===1);
$ok('title',cdca_story_title($doc,$snap)===$doc['headline']&&cdca_story_title($inv,$is)===$inv['headline']);

// the picture: product, state and one line that fits
$f=CDCA_Cover_Policy::facts($doc,$snap);$v=cdca_story_cover_document($doc,$snap);$ok('cover-facts',$f['product']===$snap['story_support']['product']&&$f['chips'][0]['kind']==='kev'&&array_filter($f['chips'],static fn($c)=>$c['kind']==='fix'));
$ok('cover-line',CDCA_Cover_Policy::documentLine($v,$f['product'],$snap)===$doc['headline']&&CDCA_Cover_Policy::documentLine(cdca_story_cover_document(['headline'=>str_repeat('long ',20)]+$doc,$snap),$f['product'],$snap)===$f['product'].': control of managed hosts');
$ok('cover-panels',is_array(CDCA_Cover_Panels::collect($v,$snap,'cyber',$f))&&is_array(CDCA_Cover_Panels::collect(cdca_story_cover_document($inv,$is),$is,'cyber')));
$ok('cover-of-an-investigation',CDCA_Cover_Policy::facts($inv,$is)['product']==='Investigation by '.$is['sources'][0]['publisher']['name']&&CDCA_Cover_Policy::documentLine(cdca_story_cover_document($inv,$is),'',$is)!=='');
echo json_encode(['status'=>'PASS','checks'=>$n]),"\n";
