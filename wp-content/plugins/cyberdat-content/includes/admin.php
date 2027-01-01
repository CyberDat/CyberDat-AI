<?php
defined('ABSPATH') || exit;
require_once __DIR__.'/article-render.php';
require_once __DIR__.'/c2/retry.php';
require_once __DIR__.'/owner-edit.php';
require_once __DIR__.'/queue-headline.php';
require_once __DIR__.'/one-button.php';
/** With the number in the address the page finds the card wherever a decision has moved it. */
function cdca_admin_job_url(int $job): string {return admin_url('admin.php?page=cyberdat-content&job='.$job).'#job-'.$job;}
/**
 * The order of the Content Queue: first what waits for the owner's decision, the newest text on top, then everything else by its number.
 * A test is nobody's decision. As long as fifty pages of twenty cards.
 * @return array{ids:list<int>,waiting:int}
 */
function cdca_admin_queue(CDCA_Store $s,string $section): array {
 $where=['cyber'=>"WHERE j.template<>'ai_news'",'ai'=>"WHERE j.template='ai_news'"][$section]??'';$wait="j.status IN ('draft_ready','in_review') AND j.is_test=0";
 $ids=array_map('intval',array_column((array)$s->db->get_results("SELECT j.id FROM {$s->p}jobs j LEFT JOIN (SELECT job_id,MAX(created) AS written FROM {$s->p}versions GROUP BY job_id) v ON v.job_id=j.id $where ORDER BY ($wait) DESC,IF($wait,COALESCE(v.written,0),0) DESC,j.id DESC LIMIT 1000",ARRAY_A),'id'));
 cdca_need(!$s->db->last_error,'content_read');$waiting=(int)$s->db->get_var("SELECT COUNT(*) FROM {$s->p}jobs j ".($where===''?'WHERE ':$where.' AND ').$wait);return ['ids'=>$ids,'waiting'=>$waiting];
}
function cdca_admin_authorize($nonce,$job=null){cdca_need(cdca_stage()&&current_user_can('manage_options'),'content_forbidden');cdca_need(is_string($nonce)&&wp_verify_nonce($nonce,$job===null?'cdca_content':'cdca_content_'.(int)$job),'content_nonce');}

function cdca_admin_version_snapshot($store,$job_id,$quality){$input=cdca_admin_version_input($store,$job_id,$quality);return $input===null?null:json_decode(CDCA_C2_JSON::canonical($input->evidence_snapshot),true);}
/** Read the immutable input belonging to THIS saved version, never today's brief/latest snapshot. */
function cdca_admin_version_input($store,$job_id,$quality): ?stdClass {
 if(!class_exists('CDCA_C2_JSON',false)){return null;}
 $input_hash=$quality['input_sha256']??'';$evidence_hash=$quality['evidence_sha256']??'';
 if(!is_string($input_hash)||!is_string($evidence_hash)||!preg_match('/^[a-f0-9]{64}$/D',$input_hash)||!preg_match('/^[a-f0-9]{64}$/D',$evidence_hash)){return null;}
 $row=$store->db->get_row($store->db->prepare("SELECT input_json,input_hash FROM {$store->p}c2_snapshots WHERE job_id=%d AND input_hash=%s ORDER BY revision DESC LIMIT 1",$job_id,$input_hash),ARRAY_A);
 if(!$store->db->last_error&&!$row){$row=$store->db->get_row($store->db->prepare("SELECT input_json,input_hash FROM {$store->p}c2_variants WHERE job_id=%d AND input_hash=%s ORDER BY snapshot_revision DESC LIMIT 1",$job_id,$input_hash),ARRAY_A);}
 if($store->db->last_error||!$row){return null;}
 try{
  require_once __DIR__.'/c2/limits.php';
  $input=CDCA_C2_JSON::decode($row['input_json'],CDCA_C2_Limits::get('job_bytes'));
  if(($input->job_id??null)!==(int)$job_id||!isset($input->evidence_snapshot)||!hash_equals($input_hash,CDCA_C2_JSON::hash($input))||!hash_equals($evidence_hash,CDCA_C2_JSON::hash($input->evidence_snapshot))){return null;}
  return $input;
 }catch(Throwable $e){return null;}
}

/** Plain text only: no Markdown, HTML, auto-links, filters, source fetches or writes. */
function cdca_admin_draft_text($text){
 echo '<div class="cdca-draft-text" style="white-space:pre-wrap;overflow-wrap:anywhere">'.esc_html(is_string($text)?$text:'').'</div>';
}
/** $part: 'article' the text alone, under a cover the card has shown already; 'service' everything that is not the text. */
function cdca_admin_draft_version($store,$job_id,$version,$open=false,$latest=null,?array $job=null,?array $current=null,string $part='all'){
 $document=json_decode($version['document'],true);$quality=json_decode($version['quality'],true);
 $document=is_array($document)?$document:[];$quality=is_array($quality)?$quality:[];$mock=(int)$version['is_mock']!==0;
 if($part!=='service'){
 echo '<details class="cdca-draft-version" data-draft-version="'.esc_attr($version['version']).'"'.($latest===true?' data-latest="true"':'').($open&&!$mock&&$latest!==false?' open':'').'><summary>'.($part==='article'?'Текст статьи, версия ':($mock?'TEST MOCK version ':'C2 draft version ')).esc_html($version['version']).($part==='article'?'':($latest===true?' · Latest saved draft':($latest===false?' · Archived draft':''))).esc_html(cdca_owner_version_label($quality)).($part==='article'?'':' · '.esc_html(gmdate('c',(int)$version['created']))).'</summary>';
 if($job!==null){cdca_owner_version_note($store,(int)$job_id,$version,$quality,$latest===true);if($latest===false&&$current!==null&&in_array($job['status'],['draft_ready','in_review'],true)&&!$mock&&current_user_can('manage_options')&&function_exists('cdca_images_v4')&&cdca_images_v4($version)&&!hash_equals($current['document_hash'],$version['document_hash'])){cdca_owner_restore_form($job,$current,(int)$version['version']);}}
 }
 $edit=$latest===true&&$job!==null&&cdca_owner_can_edit($job,$version);
 if(!$mock&&cdca_article_v3($document)){
  $snapshot=cdca_admin_version_snapshot($store,$job_id,$quality);
  if($part!=='service'){
  if($snapshot&&$edit){echo '<p class="cdca-owner-hint">Чтобы исправить текст, нажмите на заголовок, абзац или пункт. Можно поправить несколько мест и сохранить один раз.</p>';}
  if($snapshot){$page=cdca_queue_headline(cdca_article_render($document,$snapshot,['edit'=>$edit,'id'=>'review-'.$job_id.'-'.$version['version'],'hero'=>$part==='article'?null:cdca_images_hero($store,$job_id,$version),'warnings'=>$quality['warnings']??[],'bulletin_journal'=>($document['schema']??'')==='cyberdat-ai-news-document/1'?null:cdca_bulletin_journal($store,$store->read($job_id)),'editor_approved'=>$store->read($job_id)['status']==='approved'&&(int)$store->db->get_var($store->db->prepare("SELECT MAX(version) FROM {$store->p}versions WHERE job_id=%d",$job_id))===(int)$version['version']]),$document);echo $part==='article'?preg_replace('~<(figure|div) class="cdca-article-hero\b.*?</\1>~s','',$page,1):$page;if($edit){cdca_owner_edit_form($job,$version);}}else{echo '<p>Frozen evidence unavailable. Preview blocked.</p>';}
  }
  if($part!=='article'){
  if(in_array($document['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)){cdca_story_warning_controls($store,$job_id,$version,$quality);$origin=$snapshot?cdca_page_investigation($snapshot):null;$admission=$origin?['decision'=>'article','reasons'=>['Own investigation of a listed publisher'],'independent_groups'=>[$origin['publisher']]]:($snapshot['story_support']['admission']??null);echo '<p>Story admission: '.esc_html($admission?implode(' · ',array_filter([$admission['decision']??'',implode(', ',$admission['reasons']??[]),implode(', ',$admission['independent_groups']??[])])):'Unavailable — frozen evidence did not pass its integrity check.').'</p>';}
  echo '<details class="cdca-draft-service"><summary>Server fact check and generation provenance</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'.esc_html(json_encode(['server_checks'=>$quality['server_checks']??null,'provenance'=>$quality['provenance']??null],JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE)).'</pre></details>';
  }
 }elseif(!$mock){
  echo '<article class="cdca-draft" translate="no" style="white-space:pre-wrap;overflow-wrap:anywhere"><h3>'.esc_html($document['title']??'').'</h3><h4>Summary</h4>';
  cdca_admin_draft_text($document['summary']??'');
  $labels=['confirmed_facts'=>'Confirmed facts','technical_analysis'=>'Technical analysis','recommendations'=>'Recommendations','uncertainties'=>'Uncertainties','what_happened'=>'What happened','in_practice'=>'In practice — illustration','who_is_affected'=>'Who is affected','what_to_do'=>'What to do'];
  foreach($document['sections']??[] as $section){echo '<section><h4>'.esc_html($labels[$section['id']??'']??($section['id']??'Section')).'</h4>';cdca_admin_draft_text($section['body']??'');echo '</section>';}
  echo '<h4>Sources · frozen evidence</h4>';$snapshot=cdca_admin_version_snapshot($store,$job_id,$quality);$sources=[];
  foreach($snapshot['sources']??[] as $source){$sources[$source['id']]=$source;}
  if($snapshot===null){echo '<p>Frozen evidence for this version is unavailable or failed its integrity check. Current evidence is not substituted.</p>';}
  echo '<ol>';
  foreach($document['sources']??[] as $reference){
   $id=$reference['source_id']??'';echo '<li><strong>'.esc_html($id).'</strong>';
   if(isset($sources[$id])){
    $source=$sources[$id];cdca_admin_draft_text($source['title']??'');cdca_admin_draft_text($source['publisher']??'');cdca_admin_draft_text($source['url']??'');
    echo '<p>'.esc_html('Published: '.($source['published_at']??'unknown').' · Updated: '.($source['updated_at']??'unknown')).'</p>';
   }else{echo '<p>Source unavailable in this version’s frozen evidence.</p>';}
   echo '<p>'.esc_html('Evidence fragments: '.implode(', ',$reference['fragment_ids']??[])).'</p></li>';
  }
  echo '</ol><h4>Server fact check</h4>';$checks=$quality['server_checks']??[];
  $result=($checks['facts_valid']??null)===true?'PASS':((($checks['facts_valid']??null)===false)?'FAIL':'UNVERIFIED');
  echo '<p>'.esc_html($result.' · Policy: '.($checks['policy']??'unknown')).'</p><p>Evidence membership is not proof of factual truth. Human review is required.</p>';
  $provenance=$quality['provenance']??[];echo '<h4>Generation provenance</h4><dl>';
  foreach(['model'=>'Model','model_digest'=>'Model digest','started_at'=>'Started (UTC)','completed_at'=>'Completed (UTC)','duration_ms'=>'Duration (ms)'] as $key=>$label){
   $value=$provenance[$key]??null;echo '<dt>'.esc_html($label).'</dt><dd>'.esc_html(is_scalar($value)?(string)$value:'unknown').'</dd>';
  }
  echo '</dl></article>';
 }
 if($part==='article'){echo '</details>';return;}
 if(function_exists('cdca_images_controls')){if($part==='service'){cdca_cover_controls($store,$job_id,$version);}else{cdca_images_controls($store,$job_id,$version);}}
 if(function_exists('cdca_preview_controls')){cdca_preview_controls($store,$job_id,$version);}
 echo '<details class="cdca-draft-technical" translate="no"><summary>Technical JSON · document and quality</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'.esc_html(json_encode(['document'=>$document,'quality'=>$quality],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE)).'</pre></details>'.($part==='service'?'':'</details>');
}
/** Show one current review target; older documents belong to a separate, closed history. */
function cdca_admin_versions($store,array $job,array $versions): void {
 if(!$versions){return;}$id=(int)$job['id'];$latest=array_shift($versions);
 echo '<p class="cdca-latest-draft" data-current-draft-version="'.esc_attr($latest['version']).'">Latest saved draft: version '.esc_html($latest['version']).'. Review and approve this version; its selected background and cover apply only to this version.</p>';
 cdca_admin_draft_version($store,$id,$latest,in_array($job['status'],['draft_ready','in_review','approved'],true),true,$job);
 cdca_admin_archive($store,$job,$latest,$versions);
}
function cdca_admin_archive($store,array $job,array $latest,array $versions): void {
 $id=(int)$job['id'];if($versions){echo '<details class="cdca-archived-drafts"><summary>Archived versions · history only ('.esc_html(count($versions)).')</summary><p>These are earlier saved drafts. They are not the current review target; the current version’s background and cover are never applied to them.</p>';foreach($versions as $version){cdca_admin_draft_version($store,$id,$version,false,false,$job,$latest);}if(count($versions)===29){echo '<p>Показаны последние 30 версий.</p>';}echo '</details>';}
}
/** Presentation only. Reuse the same latest-version asset guard as the approval transition. */
function cdca_admin_article_approval($store,array $job): array {
 if(!cdca_transition($job['status'],'approved')){return ['available'=>false,'hint'=>'','code'=>'not_reviewable'];}
 $id=(int)$job['id'];$row=$store->db->get_row($store->db->prepare("SELECT * FROM {$store->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1",$id),ARRAY_A);
 if($store->db->last_error||!$row){return ['available'=>false,'hint'=>'Готовый черновик недоступен. Обновите страницу.','code'=>'draft_unavailable'];}
 if(!function_exists('cdca_images_v4')){if(in_array(json_decode($row['document'],true)['schema']??'',['cyberdat-content-document/4','cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8','cyberdat-ai-news-document/1'],true)){return ['available'=>false,'hint'=>'Проверка обложек недоступна. Сообщите администратору.','code'=>'cover_runtime_unavailable'];}return ['available'=>true,'hint'=>'','code'=>'legacy'];}
 if(!cdca_images_v4($row)){return ['available'=>true,'hint'=>'','code'=>'legacy'];}
 try{cdca_images_approval_guard($store,$id);return ['available'=>true,'hint'=>'','code'=>'ready'];}
 catch(Throwable $e){
  $code=$e->getMessage();
  if(in_array($code,['ILLUSTRATION_REQUIRED','ILLUSTRATION_NOT_READY','INPUT_CHANGED','COVER_REBUILD_REQUIRED','COVER_EDITOR_APPROVAL_REQUIRED','COVER_LINE_INVALID','COVER_LINE_REQUIRES_EDIT','COVER_LAYOUT_REQUIRES_EDIT','COVER_PANEL_TEXT_TOO_LONG','COVER_GLASS_FACTS_REQUIRED'],true)){return ['available'=>false,'hint'=>'Утвердите обложку, чтобы появилось Approve article. Выберите фон для текущей версии; после сборки нажмите Approve this final cover.','code'=>'cover_approval_required'];}
  if($code==='illustration_featured_missing'){return ['available'=>false,'hint'=>'Обновите Preview as WordPress draft, чтобы привязать утверждённую обложку текущей версии.','code'=>'featured_refresh_required'];}
  return ['available'=>false,'hint'=>'Не удалось проверить обложку текущей версии. Обновите страницу; если ошибка остаётся, сообщите администратору.','code'=>'cover_check_unavailable'];
 }
}
/** Above the decision of a draft: what happened to its source since it was written. Compared with the version that would be approved. */
function cdca_admin_source(CDCA_Store $s,array $job): array {
 $none=['refused'=>'','rows'=>[]];if((int)$job['is_test']||!in_array($job['status'],['draft_ready','in_review'],true)||!class_exists('CDCA_Source_Change',false)){return ['look'=>$none,'html'=>''];}
 try{$version=$s->db->get_row($s->db->prepare("SELECT quality FROM {$s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1",$job['id']),ARRAY_A);$look=CDCA_Source_Change::look($s,$job,$version?:null);return ['look'=>$look,'html'=>CDCA_Source_Change::note($look)];}
 catch(Throwable $e){error_log('C2_SOURCE_COMPARE_FAILED job='.(int)$job['id'].' class='.get_class($e).' line='.$e->getLine());return ['look'=>$none,'html'=>'<div class="cdca-source-note" role="note"><p>Не удалось сравнить статью с источником. Обновите страницу.</p></div>'];}
}
/** Back to the page of the queue the owner pressed the button on, at the decision of this article. */
function cdca_admin_decision_url(int $job): string {
 $from=wp_get_referer();$url=is_string($from)&&str_starts_with($from,admin_url('admin.php'))&&str_contains($from,'page=cyberdat-content')?preg_replace('/#.*$/s','',$from):admin_url('admin.php?page=cyberdat-content');return add_query_arg(['job'=>$job],remove_query_arg('cp',$url)).'#decision-'.$job;
}
/** $again: writing a saved draft again has its own button, cdca_rewrite_form(). */
function cdca_admin_decision_select($status,?array $approval=null,bool $again=false){
 echo '<label>Human decision <select name="status" required><option value="" selected>— Select a decision —</option>';
 foreach(cdca_statuses() as $key=>$label){if(cdca_transition($status,$key)&&($key!=='approved'||$approval===null||$approval['available'])&&!($again&&$key==='queued'&&$status!=='selected')){
  if($key==='queued'){$label='Queue for generation (worker)';}
  if($key==='approved'){$label=class_exists('CDCA_Publications',false)&&CDCA_Publications::enabled()?'Approve article & reserve next free slot':'Approve article (publication paused)';}
  echo '<option value="'.esc_attr($key).'">'.esc_html($label).'</option>';
 }}
 echo '</select></label><p class="description">'.($again?'':'Queue for generation sends work to the worker; it does not approve an article. ').'Review the saved draft, then approve the article. Approving a cover confirms the image only.</p>';
 if($approval!==null&&$approval['hint']!==''){echo '<p class="description cdca-approval-hint" role="status">'.esc_html($approval['hint']).'</p>';}
}
/** The queue of the worker: a status alone cannot bring a saved draft back to it, the frozen input has to follow. */
function cdca_admin_rewrites(array $job): bool {return !(int)$job['is_test']&&class_exists('CDCA_C2_Rewrite',false);}
function cdca_admin_can_view(){return current_user_can('manage_options')||(function_exists('cdca_preview_can_edit')&&cdca_preview_can_edit());}
function cdca_admin_confirm_decision($status,$confirmed): void {if(in_array($status,['queued','rejected'],true)){cdca_need($confirmed==='1','decision_confirmation_required');}}
/** Keeps the reason of a refusal or a rewriting with the decision itself. */
function cdca_admin_reason_note(CDCA_Store $s,string $to,array $v): ?callable {return class_exists('CDCA_C2_JSON',false)?static function(array $j)use($s,$to,$v){if(CDCA_Owner_Edit::asks($to,in_array($j['status'],['draft_ready','in_review'],true))){CDCA_Owner_Edit::reason($s,$j,$to,(string)($v['reason']??''),(string)($v['reason_words']??''));}}:null;}
function cdca_admin_hooks(){
 cdca_one_hooks();
 cdca_retry_admin_hooks();
 add_action('admin_enqueue_scripts',static function(){if(($_GET['page']??'')==='cyberdat-content'){wp_enqueue_script('cdca-review-decisions',plugins_url('assets/review-decisions.js',dirname(__DIR__).'/cyberdat-content.php'),[],(string)filemtime(dirname(__DIR__).'/assets/review-decisions.js'),true);}});
 // Research registers the parent at priority 10; bind this submenu afterwards.
 add_action('admin_menu',static function(){if(current_user_can('manage_options')){add_submenu_page('cyberdat-research','Content Queue','Content Queue','manage_options','cyberdat-content','cdca_admin_page');}elseif(function_exists('cdca_preview_can_edit')&&cdca_preview_can_edit()){add_menu_page('Content Queue','Content Queue','edit_others_posts','cyberdat-content','cdca_admin_page');}},20);
 add_action('admin_post_cdca_content',static function(){try{$v=wp_unslash($_POST);$action=$v['operation']??'';$card=in_array($action,['transition','enrich'],true)?(int)($v['id']??0):null;cdca_admin_authorize($v['_wpnonce']??'',$card);$s=new CDCA_Store();
  if($action==='select'){cdca_need(preg_match('/^[1-9]\d{0,9}$/D',$v['research_id']??'')&&isset(cdca_templates()[$v['template']??'']),'selection_input');$s->create(cdca_selected_evidence((int)$v['research_id']),$v['template'],false,'user:'.get_current_user_id());}
  elseif($action==='enrich'){cdca_need(preg_match('/^[1-9]\d{0,9}$/D',$v['id']??'')&&preg_match('/^[1-9]\d{0,9}$/D',$v['revision']??''),'review_input');cdca_enrichment_request((int)$v['id'],(int)$v['revision'],'user:'.get_current_user_id());}
  elseif($action==='transition'){cdca_need(preg_match('/^[1-9]\d{0,9}$/D',$v['id']??'')&&preg_match('/^[1-9]\d{0,9}$/D',$v['revision']??'')&&isset(cdca_statuses()[$v['status']??'']),'review_input');cdca_admin_confirm_decision($v['status'],$v['confirm_rewrite']??'');$to=$v['status'];if($to==='queued'){$from=$s->read((int)$v['id']);cdca_need($from['status']==='selected'||!cdca_admin_rewrites($from),'use_rewrite');}$s->transition((int)$v['id'],$to,(int)$v['revision'],'user:'.get_current_user_id(),cdca_admin_reason_note($s,$to,$v));}
  else{throw new CDCA_Error('content_action');}
  wp_safe_redirect($card===null?admin_url('admin.php?page=cyberdat-content'):cdca_admin_job_url($card));exit;
 }catch(CDCA_Source_Refused $e){/* nothing was written; the card says the reason above the decision */wp_safe_redirect(cdca_admin_decision_url((int)$v['id']));exit;
 }catch(Throwable $e){
  $card=in_array($v['operation']??'',['transition','enrich'],true)&&is_string($v['id']??null)?(int)$v['id']:0;CDCA_One_Button::log($card,$e);if($card>0&&current_user_can('manage_options')){wp_safe_redirect(cdca_one_back($card,CDCA_One_Button::note($e)));exit;}
  wp_die(esc_html(CDCA_One_Button::NOTES[CDCA_One_Button::note($e)]),'Content Queue',['response'=>409,'back_link'=>true]);}});
}
function cdca_admin_page(){
 cdca_need(cdca_stage()&&cdca_admin_can_view(),'content_forbidden');$s=new CDCA_Store();echo '<div class="wrap cdca-content-review"><h1>Content Queue</h1><details class="cdca-more"><summary>Об очереди и ручной импорт</summary><p>Human review is required for every article. TEST MOCK drafts are technical fixtures. C2 real drafts require a separately enabled worker and human review. Approval reserves the next free publication slot when publication scheduling is enabled. Drafts remain private until the server publishes an owner-approved version.</p><p>Research collectors run independently. Manual selection requires unchanged editor-selected Research evidence; automatic admission uses the separately enabled audited policy. Real jobs can be selected/queued but the mock worker only claims TEST jobs.</p>';
 if(current_user_can('manage_options')){echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_content"><input type="hidden" name="operation" value="select">';wp_nonce_field('cdca_content');echo '<label>Selected Research item ID <input name="research_id" type="number" min="1" required></label> <label>Template <select name="template">';foreach(cdca_templates() as $k=>$label){echo '<option value="'.esc_attr($k).'">'.esc_html($label).'</option>';}echo '</select></label> <button class="button">Import as Selected</button></form>';}
 echo '</details>';
 $page=max(1,min(50,(int)($_GET['cp']??1)));$section=in_array($_GET['section']??'',['cyber','ai'],true)?$_GET['section']:'';$queue=cdca_admin_queue($s,$section);
 if(is_string($_GET['job']??null)&&preg_match('/^[1-9]\d{0,9}$/D',$_GET['job'])){$at=array_search((int)$_GET['job'],$queue['ids'],true);if($at!==false){$page=intdiv($at,20)+1;}}/* a link to one card finds its page */
 $ids=array_slice($queue['ids'],($page-1)*20,20);$rows=$ids?$s->db->get_results("SELECT * FROM {$s->p}jobs WHERE id IN (".implode(',',$ids).') ORDER BY FIELD(id,'.implode(',',$ids).')',ARRAY_A):[];
 $tabs=[];foreach([''=>'All','cyber'=>'Cybersecurity','ai'=>'AI'] as $k=>$label){$tabs[]='<li><a href="'.esc_url(add_query_arg(array_filter(['page'=>'cyberdat-content','section'=>$k]),admin_url('admin.php'))).'"'.($section===$k?' class="current" aria-current="page"':'').'>'.esc_html($label).'</a></li>';}echo '<ul class="subsubsub cdca-sections" style="float:none">'.implode(' | ',$tabs).'</ul><p class="cdca-waiting"><strong>Ждут решения: '.$queue['waiting'].'</strong></p><p>Bounded queue: 20 jobs per page.</p>';if(!$rows&&$section==='ai'){echo '<p>Статей AI News в очереди пока нет.</p>';}
 foreach($rows as $j){$id=(int)$j['id'];$cardLevel=ob_get_level();ob_start();try{$brief=json_decode($j['brief'],true,64,JSON_THROW_ON_ERROR);
  $versions=$s->db->get_results($s->db->prepare("SELECT version,document_hash,document,quality,created,is_mock FROM {$s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 30",$id),ARRAY_A);
  $source=cdca_admin_source($s,$j);$ready=CDCA_One_Button::covers($j,$versions[0]??null)?CDCA_One_Button::look($s,$j,$versions[0],$source['look']['refused']):null;
  $state=cdca_statuses()[$j['status']].' · '.cdca_template_label($j['template']).' · Attempts '.$j['attempts'].'/3 · Revision '.$j['revision'].' · '.$j['last_error'];
  echo '<section id="job-'.esc_attr($id).'" data-job-id="'.esc_attr($id).'" style="margin:16px 0;padding:12px;background:#fff;border:1px solid #ccd0d4;max-width:100%;overflow-wrap:anywhere"><h2>#'.esc_html($id).' · '.esc_html($j['is_test']?'TEST MOCK — NOT AN ARTICLE':$brief['evidence']['subject']).'</h2><p>'.esc_html($ready===null?$state:(['draft'=>'Черновик','out'=>'Вышла','error'=>'Не вышла','rejected'=>'Отклонена'][$ready['kind']]??'Утверждена').' · '.($j['template']==='ai_news'?'AI News':'Cybersecurity')).'</p>';
  // A ready article: cover, button, text, button. Everything else waits under one line.
  if($ready!==null){cdca_one_top($s,$j,$versions[0],$ready,$source);cdca_admin_draft_version($s,$id,$versions[0],true,true,$j,null,'article');cdca_one_bottom($s,$j,$versions[0],$ready,$source);if(cdca_admin_rewrites($j)){cdca_rewrite_form($s,$j);}echo '<details class="cdca-more"><summary>Подробности</summary><p>'.esc_html($state).'</p>';}
  if(function_exists('cdca_auto_audit_card')){cdca_auto_audit_card($s,$id);}
  if(defined('CDCA_C2_CONFIG')){
   $meta=$s->db->get_row($s->db->prepare("SELECT blocked FROM {$s->p}c2_jobs WHERE job_id=%d",$id),ARRAY_A);
   $incompat=$s->db->get_var($s->db->prepare("SELECT ack FROM {$s->p}c2_receipts WHERE operation='input_reject' AND job_id=%d ORDER BY created DESC,receipt_key DESC LIMIT 1",$id));
   if($incompat){$note=json_decode($incompat,true);echo '<p>'.esc_html('Worker incompatibility recorded: '.($note['worker_version']??'unknown').' · input '.($note['input_sha256']??'').' · '.(!empty($note['hold'])?'HOLD — owner review required':'blocked for this worker/version/input')).'</p>';}
   if($meta&&!empty($meta['blocked'])){echo '<p>'.esc_html($meta['blocked']==='INPUT_CHANGED'?'Источник изменился, пока задание ждало в очереди.':'C2 needs human review: '.$meta['blocked']).'</p>';}
  }
  if($j['status']==='processing'&&(int)$j['lease_until']<time()){echo '<p>Worker lease expired; next worker claim will recover with bounded retry.</p>';}
  if($ready===null){cdca_admin_versions($s,$j,$versions);}
  else{cdca_admin_draft_version($s,$id,$versions[0],true,true,$j,null,'service');cdca_admin_archive($s,$j,$versions[0],array_slice($versions,1));}
  echo '<details class="cdca-evidence-service"><summary>Evidence, enrichment and source audit</summary>';cdca_admin_evidence($j);echo '</details>';
  $approval=cdca_admin_article_approval($s,$j);if($source['look']['refused']!==''&&$approval['code']!=='not_reviewable'){$approval=['available'=>false,'hint'=>'Кнопки утверждения нет: причина указана выше.','code'=>'source_refused'];}
  if(class_exists('CDCA_C2_Source_Queue',false)&&($why=CDCA_C2_Source_Queue::refused($s,$j))!==''){echo '<div class="cdca-source-note is-refused" role="note"><p><strong>Сервер снял задание с очереди. </strong>'.esc_html($why).'</p></div>';}
  if($ready===null){echo '<div id="decision-'.esc_attr($id).'">'.$source['html'];}
  if(current_user_can('manage_options')){echo '<form data-cdca-decision-form'.(in_array($j['status'],['draft_ready','in_review'],true)?' data-draft="1"':'').' method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_content"><input type="hidden" name="operation" value="transition"><input type="hidden" name="confirm_rewrite" value=""><input type="hidden" name="id" value="'.esc_attr($id).'"><input type="hidden" name="revision" value="'.esc_attr($j['revision']).'">';wp_nonce_field('cdca_content_'.$id);cdca_admin_decision_select($j['status'],$approval,cdca_admin_rewrites($j));cdca_owner_reason_fields();echo ' <button class="button cdca-decision-save" disabled aria-disabled="true">Save decision</button><noscript>Для сохранения решения включите JavaScript.</noscript></form>';}
  if($ready===null){echo '</div>';if(cdca_admin_rewrites($j)){cdca_rewrite_form($s,$j);}}
  cdca_retry_admin_form($s,$j);
  $events=$s->db->get_results($s->db->prepare("SELECT action,old_status,new_status,actor,created FROM {$s->p}events WHERE job_id=%d ORDER BY id DESC LIMIT 20",$id),ARRAY_A);echo '<details><summary>Recent processing history (20 entries)</summary><ul>';foreach($events as $event){echo '<li>'.esc_html(gmdate('c',(int)$event['created']).' · '.$event['action'].' · '.$event['old_status'].' → '.$event['new_status'].' · '.$event['actor']).'</li>';}echo '</ul>';cdca_retry_admin_history($s,$id);cdca_owner_history($s,$id);echo '</details>'.($ready===null?'':'</details>').'</section>';
   while(ob_get_level()>$cardLevel+1){ob_end_flush();}$cardHTML=ob_get_clean();echo $cardHTML;
  }catch(Throwable $error){
   while(ob_get_level()>$cardLevel){ob_end_clean();}
   $ref=bin2hex(random_bytes(6));$code=preg_match('/^[A-Z_]{3,64}$/D',$error->getMessage())?$error->getMessage():'RENDER_ERROR';
   error_log('C2_CARD_RENDER_ERROR job='.$id.' ref='.$ref.' class='.get_class($error).' file='.basename($error->getFile()).' line='.$error->getLine());
   echo '<section id="job-'.esc_attr($id).'" data-job-id="'.esc_attr($id).'" class="cdca-card-render-error" style="margin:16px 0;padding:12px;background:#fff;border:1px solid #d63638"><h2>#'.esc_html($id).'</h2><p role="alert">'.esc_html('This job could not be displayed. '.$code.' · Reference '.$ref).'</p><p>'.esc_html('Other jobs remain available. No decision or job state was changed.').'</p></section>';
  }
 }
 $agents=$s->db->get_results("SELECT worker_id,last_seen FROM {$s->p}agents ORDER BY worker_id LIMIT 10",ARRAY_A);foreach($agents as $a){echo '<p>'.esc_html('Worker '.$a['worker_id'].' · Last authenticated request '.gmdate('c',(int)$a['last_seen'])).'</p>';}
 echo '<p><a href="'.esc_url(add_query_arg(array_filter(['page'=>'cyberdat-content','section'=>$section])+['cp'=>max(1,$page-1)],admin_url('admin.php'))).'">Previous</a> · <a href="'.esc_url(add_query_arg(array_filter(['page'=>'cyberdat-content','section'=>$section])+['cp'=>min(50,$page+1)],admin_url('admin.php'))).'">Next</a></p></div>';
}

/** Read-only rendering. No fetch, retry, refresh or queue writes on GET. */
function cdca_admin_evidence($job){
 if($job['template']==='ai_news'){if(function_exists('cdca_ai_evidence')){cdca_ai_evidence(new CDCA_Store(),$job);}return;}
 $s=new CDCA_Evidence_Store();$snapshot=$s->latest($job);$brief=cdca_job_brief($job,$s);$e=$brief['evidence'];$gate=$brief['sufficiency']??cdca_sufficiency($e,$job['template']);
 if(($job['last_error']??'')==='story_card'){$q=new CDCA_Store();$mark=(int)$q->db->get_var($q->db->prepare("SELECT MAX(id) FROM {$q->p}events WHERE job_id=%d AND action='story_card'",(int)$job['id']));$reasons=$q->db->get_col($q->db->prepare("SELECT action FROM {$q->p}events WHERE job_id=%d AND id>%d ORDER BY id LIMIT 8",(int)$job['id'],$mark));echo '<p><strong>Story decision: CARD</strong> · '.esc_html(implode(', ',$reasons)).'<br>No prose assignment. The existing Threat Intelligence card is retained.</p>';}
 $latest=null;if(class_exists('CDCA_C2_JSON',false)){$queue=new CDCA_Store();$latest=$queue->db->get_row($queue->db->prepare("SELECT input_json,input_hash FROM {$queue->p}c2_snapshots WHERE job_id=%d ORDER BY revision DESC LIMIT 1",(int)$job['id']),ARRAY_A);}
 if($latest&&class_exists('CDCA_C2_JSON',false)){try{$in=CDCA_C2_JSON::decode($latest['input_json']);if(hash_equals($latest['input_hash'],CDCA_C2_JSON::hash($in))&&hash_equals($in->evidence_sha256,CDCA_C2_JSON::hash($in->evidence_snapshot))){$gate['allowed_format']=$in->brief->allowed_format;$gate['status']='frozen / human review required';$received=array_filter($in->evidence_snapshot->sources,static fn($x)=>$x->role==='vendor_advisory'&&isset($x->vendor_bulletin));$frozen_enrichment=$received?'received in frozen evidence':'no complete vendor bulletin in frozen evidence';}}catch(Throwable $error){/* No substitution when frozen integrity is invalid. */}}
 if(isset($in->evidence_snapshot->article_support)&&class_exists('CDCA_C2_Story_Input',false)){try{$assessment=CDCA_C2_Story_Input::support($in->evidence_snapshot);echo '<p><strong>Story profile eligibility: '.esc_html($assessment->admission->decision).'</strong> · '.esc_html(implode(', ',$assessment->admission->reasons)).'</p>';}catch(Throwable $e){echo '<p>Story profile eligibility: card · reviewed evidence support is incomplete.</p>';}}
 $levels=array_count_values(array_map(static fn($source)=>$source['content']['level']??'unknown (legacy brief)',$e['sources']));
 echo '<div class="cdca-evidence" data-evidence-schema="2"><h3>Evidence &amp; sufficiency</h3><p>'.esc_html('Content: '.cdca_json($levels).' · Gate: '.$gate['status'].' · Sources: '.count($e['sources']).' · Fragments: '.count($e['fragments']??[]).' · Enrichment: '.($frozen_enrichment??$snapshot['status']??'not requested')).'</p>';
 echo '<p>'.esc_html('Allowed scope: '.($gate['allowed_format']??'none').'. Deep analysis is blocked without adequate reviewed technical context. All source text is untrusted; this gate does not verify truth.').'</p><ul>';
 foreach($gate['missing_fields'] as $missing){echo '<li>'.esc_html($missing).'</li>';}echo '</ul>';
 if($snapshot){$payload=json_decode($snapshot['payload'],true);echo '<p>'.esc_html('Attempts '.$snapshot['attempts'].'/3 · Error '.($snapshot['last_error']?:'none').' · Retry after '.((int)$snapshot['next_attempt']?gmdate('c',(int)$snapshot['next_attempt']):'none')).'</p><details><summary>Retrieval status and limitations</summary><pre style="white-space:pre-wrap">'.esc_html(json_encode($payload['sources']??[],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES)).'</pre></details>';}
 echo '<details><summary>Source provenance and evidence (unverified)</summary><pre style="white-space:pre-wrap;max-height:400px;overflow:auto">'.esc_html(json_encode(['sources'=>$e['sources'],'fragments'=>$e['fragments']??[],'limitations'=>$e['limitations']],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES)).'</pre></details>';
 if(current_user_can('manage_options')&&in_array($job['status'],['selected','queued'],true)&&!(int)$job['is_test']){echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_content"><input type="hidden" name="operation" value="enrich"><input type="hidden" name="id" value="'.esc_attr($job['id']).'"><input type="hidden" name="revision" value="'.esc_attr($job['revision']).'">';wp_nonce_field('cdca_content_'.(int)$job['id']);echo '<button class="button">Request bounded evidence enrichment</button><p>Creates a request only. An authorized CLI run performs retrieval; opening this page makes no source requests.</p></form>';}
 echo '</div>';
}
