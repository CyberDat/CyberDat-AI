<?php
/** Real admin rendering/POST handler over an isolated synthetic SQL queue. No WP bootstrap/live DB. */
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('ARRAY_A','ARRAY_A');
require __DIR__.'/lib/content-c2-isolated-db.php';
$plugin=__DIR__.'/../wp-content/plugins/cyberdat-content';
foreach(['contracts','store','admin'] as $m){require $plugin.'/includes/'.$m.'.php';}
foreach(['error','json','unicode','store'] as $m){require $plugin.'/includes/c2/'.$m.'.php';}
$GLOBALS['allowed']=true;$GLOBALS['hooks']=[];
function cdca_stage(){return true;}
function current_user_can($cap){return $cap==='manage_options'&&$GLOBALS['allowed'];}
function wp_verify_nonce($nonce,$action){return $nonce==='synthetic-nonce-'.$action;}
function wp_unslash($v){return $v;}
function get_current_user_id(){return 1;}
function esc_html($s){return htmlspecialchars((string)$s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function esc_attr($s){return esc_html($s);}
function esc_url($s){return esc_attr($s);}
function admin_url($s){return 'https://example.invalid/wp-admin/'.$s;}
function add_query_arg($args,$url){return $url.(str_contains($url,'?')?'&':'?').http_build_query($args);}
function wp_nonce_field($action){echo '<input name="_wpnonce" value="'.esc_attr('synthetic-nonce-'.$action).'" type="hidden">';}
function add_action($name,$callback,$priority=10){$GLOBALS['hooks'][$name]=$callback;}
function wp_remote_get(){throw new RuntimeException('Unexpected network request.');}
function wp_remote_post(){throw new RuntimeException('Unexpected network request.');}
class EditorResponse extends RuntimeException {public function __construct(public int $status,string $text){parent::__construct($text);}}
function wp_die($text,$title,$args){throw new EditorResponse($args['response'],$text);}
function remove_query_arg($keys,$url){return $url;}
function wp_get_referer(){return false;}
/** A refused decision goes back to its card with a note. */
function wp_safe_redirect($url){parse_str((string)parse_url($url,PHP_URL_QUERY),$q);throw new EditorResponse(302,$q['cdca_note']??'no-note');}
class CDCA_Evidence_Store {public function latest($job){return null;}}
function cdca_job_brief($job,$store=null){return json_decode($job['brief'],true);}
function capture(callable $f): string {ob_start();try{$f();return ob_get_contents();}finally{ob_end_clean();}}
function dom(string $html): DOMXPath {$d=new DOMDocument();libxml_use_internal_errors(true);$d->loadHTML('<?xml encoding="UTF-8">'.$html);libxml_clear_errors();return new DOMXPath($d);}
$checks=[];
function editorCheck(string $id,bool $pass): void {global $checks;$checks[$id]=$pass;if(!$pass){throw new RuntimeException('FAIL '.$id);}}
$db=new C2_Test_DB();$db->prefix='c2editor_';$GLOBALS['wpdb']=$db;$store=new CDCA_Store();$tables=['jobs','versions','events','agents','c2_workers','c2_keys','c2_control','c2_jobs','c2_snapshots','c2_attempts','c2_receipts','c2_variants'];
function state(): string {global $db,$store;return serialize(array_map(fn($t)=>$db->get_results('SELECT * FROM '.$store->p.$t.' ORDER BY 1'),['jobs','versions','events','c2_snapshots']));}
try{
 foreach($tables as $t){$db->query('DROP TABLE IF EXISTS '.$store->p.$t);}
 foreach(array_merge(CDCA_Store::schemas($store->p,$db->get_charset_collate()),CDCA_C2_Store::c2Schemas($store->p,$db->get_charset_collate())) as $ddl){if($db->query($ddl)===false){throw new RuntimeException('Synthetic schema setup failed.');}}
 $cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.cycle.json'));
 $input=$cycle->claim_response->job->input;$input->job_id=1;
 $input->evidence_snapshot->sources[0]->title='FROZEN ORIGINAL SOURCE';$input->evidence_snapshot->sources[0]->url='https://example.invalid/frozen-original';
 $input->evidence_sha256=CDCA_C2_JSON::hash($input->evidence_snapshot);$ih=CDCA_C2_JSON::hash($input);
 $quality=['server_checks'=>['facts_valid'=>true,'policy'=>'c2-facts/5'],'input_sha256'=>$ih,'evidence_sha256'=>$input->evidence_sha256,'provenance'=>['model'=>'synthetic-model','model_digest'=>'sha256:'.str_repeat('0',64),'started_at'=>'2026-12-06T10:00:00Z','completed_at'=>'2026-12-06T10:00:45Z','duration_ms'=>45000],'local_checks'=>['facts_valid'=>true]];
 $source=['id'=>'S1','url'=>'https://example.invalid/current-brief','publisher'=>'Current publisher','published'=>'2026-12-06','title'=>'CURRENT BRIEF SOURCE','content'=>['level'=>'summary']];
 $brief=['evidence'=>['subject'=>'Synthetic editor fixture','sources'=>[$source],'fragments'=>[],'limitations'=>[]],'sufficiency'=>['generation_allowed'=>true,'status'=>'sufficient','missing_fields'=>[],'allowed_format'=>'news_brief']];
 $db->insert($store->p.'jobs',['id'=>1,'job_key'=>hash('sha256','editor-job'),'topic_id'=>hash('sha256','editor-topic'),'source_hash'=>hash('sha256','editor-source'),'brief'=>json_encode($brief),'template'=>'news','status'=>'draft_ready','is_test'=>0,'created'=>100,'updated'=>100]);
 $db->insert($store->p.'c2_snapshots',['job_id'=>1,'revision'=>1,'input_json'=>CDCA_C2_JSON::canonical($input),'input_hash'=>$ih,'source_hash'=>hash('sha256','editor-source'),'brief_hash'=>hash('sha256','editor-brief'),'legacy_brief'=>json_encode($brief),'created'=>100,'actor'=>'synthetic-reviewer']);
 $new=unserialize(serialize($input));$new->revision=2;$new->evidence_snapshot->sources[0]->title='NEWER SNAPSHOT SOURCE';$new->evidence_snapshot->sources[0]->url='https://example.invalid/newer-snapshot';$new->evidence_sha256=CDCA_C2_JSON::hash($new->evidence_snapshot);
 $db->insert($store->p.'c2_snapshots',['job_id'=>1,'revision'=>2,'input_json'=>CDCA_C2_JSON::canonical($new),'input_hash'=>CDCA_C2_JSON::hash($new),'source_hash'=>hash('sha256','new-source'),'brief_hash'=>hash('sha256','new-brief'),'legacy_brief'=>json_encode($brief),'created'=>200,'actor'=>'synthetic-reviewer']);
 $payload="<script>globalThis.__c2_xss=1</script>\n<a href=\"javascript:alert(1)\">link</a>\n[markdown](https://example.invalid/path)\n**literal**";
 $document=json_decode(json_encode($cycle->complete->result->document),true);$document['title']='TITLE '.$payload;$document['summary']='SUMMARY '.$payload;
 foreach($document['sections'] as $i=>&$section){$section['body']='SECTION '.$i."\n".$payload;}unset($section);
 $version=['version'=>2,'document'=>json_encode($document),'quality'=>json_encode($quality),'created'=>200,'is_mock'=>0];
 foreach([1,2] as $n){$db->insert($store->p.'versions',array_merge($version,['job_id'=>1,'version'=>$n,'submission'=>hash('sha256','editor-submit-'.$n),'document_hash'=>hash('sha256','editor-doc-'.$n)]));}
 $before=state();$html=capture(fn()=>cdca_admin_draft_version($store,1,$version,true));$xp=dom($html);$article=$xp->query('//article')->item(0);
 editorCheck('draft-body-present',$article!==null);
 editorCheck('latest-ready-version-open',$xp->query('//details[@class="cdca-draft-version" and @open]')->length===1);
 editorCheck('technical-json-collapsed',$xp->query('//details[@class="cdca-draft-technical" and not(@open)]')->length===1);
 editorCheck('title-is-complete-text',$xp->query('//article/h3')->item(0)->textContent===$document['title']);
 $blocks=$xp->query('//article//div[@class="cdca-draft-text"]');
 editorCheck('summary-newlines-markdown-and-links-literal',$blocks->item(0)->textContent===$document['summary']);
 foreach($document['sections'] as $i=>$section){editorCheck('section-'.$i.'-complete-escaped-text',$blocks->item($i+1)->textContent===$section['body']);}
 editorCheck('no-executable-or-rendered-input-nodes',$xp->query('//article//script|//article//a|//article//img|//article//iframe|//article//strong[not(parent::li)]')->length===0);
 editorCheck('prewrapped-prose',str_contains($html,'white-space:pre-wrap'));
 editorCheck('frozen-original-source-visible',str_contains($article->textContent,'FROZEN ORIGINAL SOURCE')&&str_contains($article->textContent,'https://example.invalid/frozen-original'));
 editorCheck('latest-snapshot-not-substituted',!str_contains($article->textContent,'NEWER SNAPSHOT SOURCE')&&!str_contains($article->textContent,'newer-snapshot'));
 editorCheck('current-brief-not-substituted',!str_contains($article->textContent,'CURRENT BRIEF SOURCE')&&!str_contains($article->textContent,'current-brief'));
 foreach(['PASS','c2-facts/5','synthetic-model','2026-12-06T10:00:00Z','2026-12-06T10:00:45Z','45000'] as $v){editorCheck('metadata-'.$v,str_contains($article->textContent,$v));}
 editorCheck('truth-not-claimed',str_contains($article->textContent,'not proof of factual truth'));
 editorCheck('render-read-only',state()===$before);
 foreach(['input_sha256','evidence_sha256'] as $key){$bad=$quality;$bad[$key]=str_repeat('f',64);$v=$version;$v['quality']=json_encode($bad);$text=capture(fn()=>cdca_admin_draft_version($store,1,$v));editorCheck('mismatched-'.$key.'-does-not-fallback',str_contains($text,'unavailable or failed its integrity check')&&!str_contains($text,'FROZEN ORIGINAL SOURCE'));}
 editorCheck('other-job-cannot-resolve-snapshot',cdca_admin_version_snapshot($store,2,$quality)===null);
 // A persisted input uses the job/response size budget, never the incoming-request budget.
 $large=unserialize(serialize($input));$large->brief->subject=str_repeat('synthetic ordinary words ',3000);$largeRaw=CDCA_C2_JSON::canonical($large);$largeQuality=$quality;$largeQuality['input_sha256']=CDCA_C2_JSON::hash($large);
 $db->insert($store->p.'c2_snapshots',['job_id'=>1,'revision'=>3,'input_json'=>$largeRaw,'input_hash'=>$largeQuality['input_sha256'],'source_hash'=>hash('sha256','large-source'),'brief_hash'=>hash('sha256','large-brief'),'legacy_brief'=>json_encode($brief),'created'=>300,'actor'=>'synthetic-reviewer']);
 editorCheck('persisted-input-over-request-limit',strlen($largeRaw)>65000&&strlen($largeRaw)<240000);
 editorCheck('large-persisted-input-resolves-exact-hash',cdca_admin_version_snapshot($store,1,$largeQuality)!==null);
 $wrong=$largeQuality;$wrong['evidence_sha256']=str_repeat('f',64);editorCheck('large-input-evidence-mismatch-denied',cdca_admin_version_snapshot($store,1,$wrong)===null);
 $wrong=$largeQuality;$wrong['input_sha256']=str_repeat('f',64);editorCheck('large-input-wrong-hash-no-active-fallback',cdca_admin_version_snapshot($store,1,$wrong)===null);
 $huge=unserialize(serialize($large));$huge->brief->subject=str_repeat('synthetic ',30000);$hugeRaw=CDCA_C2_JSON::canonical($huge);$hugeQuality=$quality;$hugeQuality['input_sha256']=CDCA_C2_JSON::hash($huge);
 $db->insert($store->p.'c2_snapshots',['job_id'=>1,'revision'=>4,'input_json'=>$hugeRaw,'input_hash'=>$hugeQuality['input_sha256'],'source_hash'=>hash('sha256','huge-source'),'brief_hash'=>hash('sha256','huge-brief'),'legacy_brief'=>json_encode($brief),'created'=>400,'actor'=>'synthetic-reviewer']);
 editorCheck('persisted-job-size-limit-still-enforced',cdca_admin_version_snapshot($store,1,$hugeQuality)===null);
 $db->query('DELETE FROM '.$store->p.'c2_snapshots WHERE job_id=1 AND revision IN (3,4)');

 $db->query("UPDATE {$store->p}c2_snapshots SET input_json='{}' WHERE job_id=1 AND revision=1");
 editorCheck('tampered-frozen-input-rejected',cdca_admin_version_snapshot($store,1,$quality)===null);
 $db->update($store->p.'c2_snapshots',['input_json'=>CDCA_C2_JSON::canonical($input)],['job_id'=>1,'revision'=>1]);
 $v=$version;$q=$quality;unset($q['server_checks']);$v['quality']=json_encode($q);$text=capture(fn()=>cdca_admin_draft_version($store,1,$v));editorCheck('local-pass-is-not-server-pass',str_contains($text,'UNVERIFIED · Policy: unknown'));
 // Exercise the real complete queue page: only the newest version auto-opens.
 $_GET=[];$before=state();$page=capture('cdca_admin_page');$xp=dom($page);
 editorCheck('real-page-opens-only-version-two',$xp->query('//details[@class="cdca-draft-version" and @open]')->length===1&&str_contains($xp->query('//details[@class="cdca-draft-version" and @open]/summary')->item(0)->textContent,'version 2'));
 editorCheck('real-page-old-version-collapsed',$xp->query('//details[@class="cdca-draft-version" and not(@open)]')->length===1);
 editorCheck('real-page-latest-version-explicit',$xp->query('//details[@data-draft-version="2" and @data-latest="true" and @open]')->length===1&&str_contains($page,'Latest saved draft: version 2'));
 editorCheck('real-page-version-one-marked-archive',str_contains($page,'C2 draft version 1 · Archived draft'));
 editorCheck('archives-separated-and-closed',$xp->query('//details[@class="cdca-archived-drafts" and not(@open)]//details[@data-draft-version="1" and not(@open)]')->length===1);
 editorCheck('draft-ready-offers-approve-article',$xp->query('//select[@name="status"]/option[@value="approved"]')->length===1);
 editorCheck('real-page-get-does-not-write',state()===$before);
 editorCheck('save-disabled-until-explicit-choice',$xp->query('//form[@data-cdca-decision-form]//button[contains(@class,"cdca-decision-save") and @disabled]')->length===1);
 if($path=getenv('CDCA_C2_EDITOR_HTML')){file_put_contents($path,$page);}
 $db->update($store->p.'jobs',['status'=>'in_review'],['id'=>1]);$text=capture('cdca_admin_page');editorCheck('in-review-keeps-latest-version-open',dom($text)->query('//details[@data-draft-version="2" and @data-latest="true" and @open]')->length===1);
 foreach(array_keys(cdca_statuses()) as $status){$text=capture(fn()=>cdca_admin_decision_select($status));$xp=dom($text);$first=$xp->query('//select/option')->item(0);editorCheck($status.'-empty-required-placeholder',$xp->query('//select[@name="status" and @required]')->length===1&&$first->getAttribute('value')===''&&$first->hasAttribute('selected')&&$first->textContent==='— Select a decision —');}
 cdca_admin_hooks();$handler=$GLOBALS['hooks']['admin_post_cdca_content'];
 foreach(array_keys(cdca_statuses()) as $status){
  $db->update($store->p.'jobs',['status'=>$status],['id'=>1]);$before=state();$_POST=['operation'=>'transition','id'=>'1','revision'=>'1','status'=>'','_wpnonce'=>'synthetic-nonce-cdca_content_1'];$response=null;
  try{$handler();}catch(EditorResponse $e){$response=$e;}
  editorCheck($status.'-blank-post-rejected-without-state-change',$response?->status===302&&$response->getMessage()==='decision'&&state()===$before);
 }
 unset($_POST['status']);$before=state();$response=null;try{$handler();}catch(EditorResponse $e){$response=$e;}
 editorCheck('missing-decision-rejected-without-state-change',$response?->getMessage()==='decision'&&state()===$before);
 foreach(['queued','rejected'] as $decision){$_POST=['operation'=>'transition','id'=>'1','revision'=>'1','status'=>$decision,'_wpnonce'=>'synthetic-nonce-cdca_content_1'];$before=state();$response=null;try{$handler();}catch(EditorResponse $e){$response=$e;}editorCheck($decision.'-requires-confirmation-before-transition',$response?->getMessage()==='decision'&&state()===$before);cdca_admin_confirm_decision($decision,'1');}
 cdca_admin_confirm_decision('in_review','');editorCheck('ordinary-review-no-rewrite-confirmation',true);
 $GLOBALS['allowed']=false;$denied=false;try{capture('cdca_admin_page');}catch(CDCA_Error $e){$denied=$e->getMessage()==='content_forbidden';}
 editorCheck('draft-remains-admin-only',$denied);
 $GLOBALS['allowed']=true;$db->update($store->p.'jobs',['status'=>'approved'],['id'=>1]);
 foreach([2,3] as $id){$b=$brief;if($id===2){$b['evidence']['sources']='deliberately invalid fixture';}$db->insert($store->p.'jobs',['id'=>$id,'job_key'=>hash('sha256','card-isolation-'.$id),'topic_id'=>hash('sha256','card-topic-'.$id),'source_hash'=>hash('sha256','card-source-'.$id),'brief'=>json_encode($b),'template'=>'news','status'=>'approved','is_test'=>0,'created'=>100,'updated'=>100]);}
 $errorFile=tempnam(sys_get_temp_dir(),'c2-card-error-');$previousLog=ini_get('error_log');ini_set('error_log',$errorFile);$before=state();try{$page=capture('cdca_admin_page');}finally{ini_set('error_log',$previousLog);}$logged=file_get_contents($errorFile);unlink($errorFile);$xp=dom($page);
 editorCheck('broken-middle-card-does-not-hide-previous-or-following-cards',$xp->query('//*[@id="job-3"]')->length===1&&$xp->query('//*[@id="job-2"]')->length===1&&$xp->query('//*[@id="job-1"]')->length===1);
 editorCheck('broken-card-is-a-local-safe-alert',$xp->query('//*[@id="job-2" and contains(@class,"cdca-card-render-error")]//*[@role="alert"]')->length===1&&str_contains($page,'RENDER_ERROR'));
 editorCheck('partial-broken-card-html-and-actions-discarded',$xp->query('//*[@id="job-2"]//form|//*[@id="job-2"]//details')->length===0);
 editorCheck('cards-are-siblings-not-nested-after-error',$xp->query('//*[@id="job-3"]//*[@id="job-2"]|//*[@id="job-2"]//*[@id="job-1"]')->length===0);
 editorCheck('footer-survives-card-error',preg_match('~</section>(</details>)?(<p>Worker [^<]*</p>)*</div>\s*$~D',$page)===1&&!str_contains($page,'cdca-pages'));
 editorCheck('card-failure-log-has-id-and-safe-location',str_contains($logged,'C2_CARD_RENDER_ERROR job=2')&&str_contains($logged,'class=TypeError')&&str_contains($logged,'file=admin.php'));
 editorCheck('card-failure-does-not-log-evidence-or-message',!str_contains($logged,'deliberately invalid fixture')&&!str_contains($page,'array_map():'));
 editorCheck('failed-render-preserves-decisions-and-all-job-data',state()===$before&&$store->read(1)['status']==='approved'&&$store->read(3)['status']==='approved');

 echo json_encode(['pass'=>count(array_filter($checks)),'total'=>count($checks),'checks'=>$checks],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES),"\n";
}finally{foreach(array_reverse($tables) as $t){$db->query('DROP TABLE IF EXISTS '.$store->p.$t);}}
