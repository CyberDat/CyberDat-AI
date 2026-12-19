<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/auto-policy.php';
/** Conservative source-bound compiler. Never calls a model or writes Research. */
final class CDCA_C2_Auto_Plan {
 public static function target(array $e,array $raw): array {
  $cves=array_values(array_unique($raw['cve_ids']??[]));CDCA_C2_Auto_Error::need(count($cves)<=1,'IDENTITY_UNCERTAIN');
  $original=$raw['cisa_original']??[];$product=null;$vendor=null;
  if(($raw['source']??'')==='kev'&&count($cves)===1&&($original['cveID']??null)===$cves[0]){$product=$original['product']??null;$vendor=$original['vendorProject']??null;}
  if($product===null){
   $text=($raw['original_title']??'')."\n".($raw['summary']??'');$matches=[];
   foreach(CDCA_C2_Story::data('popular-products')['products'] as $entry){foreach($entry['aliases'] as $alias){if(CDCA_C2_Scope::literal($text,$alias)){$matches[$entry['vendor_id']."\0".$alias]=[$entry['vendor_id'],$alias];}}}
   CDCA_C2_Auto_Error::need(count($matches)===1,'IDENTITY_UNCERTAIN');[$vendor,$product]=array_values($matches)[0];
  }
  $target=['cve'=>$cves[0]??null,'product'=>$product,'vendor'=>$vendor];CDCA_C2_Scope::target($target,['evidence'=>$e]);return $target;
 }
 public static function topic(array $e,array $raw,array $target): array {
  $subject=$target['cve']??('report:'.hash('sha256',$raw['canonical_url']??''));$kind='cve';
  if($target['cve']===null){$text=($raw['original_title']??'').' '.($raw['summary']??'');$p=CDCA_C2_Auto_Policy::data()['blueprint_patterns'];$kind=preg_match('~'.$p['INCIDENT'].'~u',$text)?'incident':(preg_match('~'.$p['CAMPAIGN_OR_MALWARE'].'~u',$text)?'campaign':'research');}
  return ['kind'=>$kind,'primary_cve'=>$target['cve'],'product'=>CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']),'vendor_id'=>mb_strtolower($target['vendor']),'subject_key'=>$subject];
 }

 /** Exact proof; domains identify organizations but cannot prove originality alone. */
 public static function proof(array $source,array $target): array {
  $entry=null;$proof=null;$verified=false;$role='other_official';$org=null;$report=null;$text='';
  if(($source['source']??'')==='kev'&&($source['active']??null)===true&&($source['kev_confirmed']??null)===true&&($source['cves']??[])===($target['cve']===null?[]:[$target['cve']])&&is_array($source['cisa_original']??null)){
   $url=parse_url($source['url']??'');$o=$source['cisa_original'];
   if(($url['scheme']??'')==='https'&&in_array($url['host']??'', ['www.cisa.gov','cisa.gov'],true)&&($url['path']??'')==='/known-exploited-vulnerabilities-catalog'&&!empty($o['dateAdded'])&&!empty($o['shortDescription'])){
    $proof='official_kev';$verified=true;$role='cisa_kev';$org='us-cisa';$entry='cisa_kev';$report='kev:'.$target['cve'];
   }
  }elseif(($source['source']??'')==='nvd'&&($source['cves']??[])===[$target['cve']]&&str_starts_with($source['url']??'','https://nvd.nist.gov/vuln/detail/')){
   if(($source['url']??'')==='https://nvd.nist.gov/vuln/detail/'.$target['cve']){$proof='official_registry_projection';$verified=true;$role='nvd';$org='us-nist';$entry='nvd';$report='nvd:'.$target['cve'];}
  }elseif(isset($source['vendor_bulletin'])||isset($source['story_retrieval'])){
   try{$row=CDCA_C2_Story_HTTP::entry($source['url']);$entry=$row['id'];$org=$row['independence_group'];$role=$row['role'];$p=$source['vendor_bulletin']??$source['story_retrieval'];
    // Only the existing extractor can mint these sealed artifacts. No proof from an arbitrary Research URL.
    $verified=($p['final_url']??null)===$source['url']&&preg_match('/^[a-f0-9]{64}$/D',$p['response_sha256']??'')===1&&hash_equals($p['text_sha256']??'',hash('sha256',$source['extracted_text']??''))&&($p['detector']['finding_count']??null)===0;
    if($verified&&(($role==='vendor_advisory'&&$org===mb_strtolower($target['vendor']))||($role!=='vendor_advisory'&&CDCA_C2_Auto_Policy::originalStatement($source['extracted_text']??'')))){$proof='fetched_first_party';$report=CDCA_C2_Auto_Policy::reportId($source['extracted_text']);}
    else{$verified=false;}
   }catch(Throwable $e){/* A link is not an original-report proof. */}
  }
  $parts=$source['parts']??[];$text=implode("\n",array_column($parts,'text'));if($proof==='official_kev'){$text=implode("\n",$source['cisa_original']);}
  $mentioned=CDCA_C2_Scope::cves($text);$scope=!array_diff($mentioned,$target['cve']===null?[]:[$target['cve']]);
  return ['source_id'=>$source['id'],'organization'=>$org,'report_id'=>$report,'proof'=>$proof,'proof_verified'=>(bool)$verified,'role'=>$role,'content_truncated'=>($source['content']['content_truncated']??null),'scope_certain'=>$scope&&($source['cves']??[])===($target['cve']===null?[]:[$target['cve']]),'derived_from'=>[],'text'=>$text,'registry_entry'=>$entry,'content_sha256'=>$source['content_hash']??null,'url'=>$source['url']??null,'metadata_origin'=>$source['automatic_metadata_origin']??null];
 }
 public static function prepare(array $legacy,array $target,array $job,CDCA_C2_Config $config,CDCA_C2_Facts $facts,string $uuid,int $now,?array $topic=null): array {
  $proofs=[];$units=[];$annotations=[];$omitted=[];
  foreach($legacy['evidence']['sources'] as &$received){
   if(!isset($received['vendor_bulletin'])&&!isset($received['story_retrieval'])){continue;}
   if(($received['published']??null)!==null){continue;}$dates=[];
   foreach($legacy['evidence']['sources'] as $original){if(isset($original['vendor_bulletin'])||isset($original['story_retrieval'])||$original['url']!==$received['url']||($original['cves']??[])!==($received['cves']??[])){continue;}$date=$original['published']??null;if(is_string($date)&&preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/D',$date)){$dates[$date]=['research_item_id'=>$original['research_item_id'],'source_hash'=>$original['content_hash'],'field'=>'payload.published'];}}
   if(count($dates)===1){$received['published']=array_key_first($dates);$received['automatic_metadata_origin']=$dates[$received['published']];}
  }unset($received);

  foreach($legacy['evidence']['sources'] as $i=>$source){
   $proof=self::proof($source,$target);if($proof['proof_verified']&&isset($source['story_registry_entry'])&&$proof['role']!=='vendor_advisory'){$legacy['evidence']['sources'][$i]['publisher']=$proof['organization'];$proof['publisher_origin']='owner_registry:'.$proof['registry_entry'];}$proofs[$source['id']]=$proof;
   if(!$proof['proof_verified']||!$proof['scope_certain']){$omitted[]=['source_id'=>$source['id'],'reason'=>$proof['scope_certain']?'ORIGIN_UNCERTAIN':'AMBIGUOUS_SCOPE'];continue;}
   $fs=array_values(array_filter($legacy['evidence']['fragments'],static fn($f)=>$f['source_id']===$source['id']));
   foreach($fs as $j=>$f){
    if($f['evidence_type']==='cve_metadata'){continue;}
    $pointer='/sources/'.$i.'/fragments/'.$j.'/text';$start=0;
    foreach(explode("\n",$f['text']) as $text){$len=mb_strlen($text);$end=$start+$len;$foreign=array_diff(CDCA_C2_Scope::cves($text),[$target['cve']]);
     if(trim($text)===''||$len>12000||$foreign){$omitted[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$start,'end'=>$end,'reason'=>$foreign?'FOREIGN_CVE':'AMBIGUOUS_SCOPE'];$start=$end+1;continue;}
     $units[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$start,'end'=>$end,'reviewed_cves'=>$target['cve']===null?[]:[$target['cve']],'reviewed_products'=>[$target['product']]];
     // Only exact known target/vendor names and numeric version atoms. No capital-word guessing.
     foreach(array_unique([$target['product'],$target['vendor'],CDCA_C2_Story_Derivation::product($target['vendor'],$target['product'])]) as $name){
      if(!is_string($name)||$name===''){continue;}preg_match_all('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($name,'~').'(?![\p{L}\p{M}\p{N}_])~u',$text,$hits,PREG_OFFSET_CAPTURE);
      foreach($hits[0] as [$literal,$offset]){$a=$start+mb_strlen(substr($text,0,$offset));$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$a,'end'=>$a+mb_strlen($literal),'kind'=>'name','name_type'=>$name===$target['vendor']?'company':'product'];}
     }
     preg_match_all('~(?<![\w.])[0-9]+(?:\.[0-9]+)+(?![\w.])~u',$text,$hits,PREG_OFFSET_CAPTURE);foreach($hits[0] as [$literal,$offset]){$a=$start+mb_strlen(substr($text,0,$offset));$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$a,'end'=>$a+mb_strlen($literal),'kind'=>'version'];}
     $start=$end+1;
    }
   }
  }
  $prepared=CDCA_C2_Scope::prepare($legacy,['target'=>$target,'units'=>$units,'annotations'=>$annotations,'assessment_mode'=>'automatic']);
  $base=CDCA_C2_Input::build($job,$prepared,$config,new CDCA_C2_Schema(),$facts,$uuid,$now,$prepared['c2_scope']['annotations']);$s=$base->evidence_snapshot;
  $support=['policy'=>'c2-article-support/2','context_key'=>null,'allowed_formats'=>['news_brief'],'paragraph_support'=>[],'attack_step_support'=>[],'affected_rows'=>[],'why_support'=>[],'how_to_check_support'=>[],'action_support'=>[],'cloud_action_state'=>'not_cloud','allowed_cover_hints'=>[],'omissions'=>[['id'=>'U1','topic'=>'number of affected deployments','sources_reviewed'=>array_map(static fn($source)=>$source->id,$s->sources)]]];$origins=[];$sources=[];$hasMechanism=false;$hasAction=false;$hasHappened=false;$isKev=false;
  foreach($s->sources as $index=>$source){$old=$prepared['evidence']['sources'][$index];$p=$proofs[$old['id']]??null;
   // Scope remaps IDs; resolve by immutable content hash plus original URL, never ordinal assumptions.
   foreach($proofs as $candidate){if($candidate['content_sha256']===($old['content_hash']??null)&&$candidate['url']===$old['url']){$p=$candidate;break;}}
   CDCA_C2_Auto_Error::need($p!==null&&$p['proof_verified'],'ORIGIN_UNCERTAIN');$source->role=$p['role'];$source->origin=(object)['reviewed'=>true,'original_reporting'=>in_array($p['proof'],CDCA_C2_Auto_Policy::data()['proofs'],true),'registry_entry'=>$p['registry_entry'],'independence_group'=>$p['organization'],'report_id'=>$p['report_id'],'derived_from_report_ids'=>[]];$origins[$source->id]=(array)$source->origin;
   $v=array_intersect_key($p,array_flip(['source_id','organization','report_id','proof','proof_verified','role','content_truncated','scope_certain','derived_from','text']));$v['source_id']=$source->id;$v['content_truncated']=$source->content_truncated;$sources[]=$v;
   if($source->role==='cisa_kev'){$isKev=true;}
   foreach($source->fragments as $fragment){$u=['source_id'=>$source->id,'fragment_ids'=>[$fragment->id]];
    if($fragment->kind!=='cve_metadata'&&mb_strlen($fragment->text)>=60&&count($support['paragraph_support'])<3){$support['paragraph_support'][]=$u;$hasHappened=true;}
    if(CDCA_C2_Story_Derivation::mechanism($source->role,$source->content_truncated,$fragment->text)){$hasMechanism=true;}
    if($source->role==='vendor_advisory'&&preg_match('/\b(?:check|review|verify|confirm)\b/i',$fragment->text)&&count($support['how_to_check_support'])<8){$support['how_to_check_support'][]=['id'=>'HC'.(count($support['how_to_check_support'])+1),'text'=>mb_substr($fragment->text,0,4000)]+$u;}
    if(CDCA_C2_Story_Derivation::directive($source,$fragment)){$hasAction=true;if(count($support['action_support'])<8){$support['action_support'][]=['id'=>'AC'.(count($support['action_support'])+1),'text'=>mb_substr($fragment->text,0,4000)]+$u;}}
   }
  }
  $s->topic=CDCA_C2_JSON::object($topic??['kind'=>'cve','primary_cve'=>$target['cve'],'product'=>CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']),'vendor_id'=>mb_strtolower($target['vendor']),'subject_key'=>$target['cve']]);
  foreach(CDCA_C2_Context31::registry()['records'] as $record){if(in_array($s->topic->product,$record['reviewed_target_aliases'],true)){$support['context_key']=$record['key'];CDCA_C2_Context31::append($s,$record['key'],$facts);$context=end($s->sources);foreach($context->fragments as $fragment){if(in_array($context->context_provenance->field_map->{$fragment->id},['check_version','check_exposure'],true)&&count($support['how_to_check_support'])<8){$support['how_to_check_support'][]=['id'=>'HC'.(count($support['how_to_check_support'])+1),'text'=>mb_substr($fragment->text,0,4000),'source_id'=>$context->id,'fragment_ids'=>[$fragment->id]];}}break;}}
  $support['allowed_cover_hints']=$isKev?['exploited']:(($support['context_key']!==null&&str_contains(strtolower(implode(' ',array_map(static fn($f)=>$f->text,$context->fragments))),'web'))?['web']:[]);$popular=false;$scores=[];
  foreach(CDCA_C2_Story::data('popular-products')['products'] as $row){if($row['vendor_id']===mb_strtolower($target['vendor'])){foreach($row['aliases'] as $alias){if(mb_strtolower($alias)===mb_strtolower(CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']))){$popular=true;}}}}
  foreach($s->sources as $src){if($src->role==='nvd'){foreach($src->fragments as $fragment){$scores=array_merge($scores,CDCA_C2_Story_Derivation::scores($fragment->text));}}}
  foreach($prepared['evidence']['sources'] as $source){if(($source['source']??'')==='nvd'){$scores=array_merge($scores,CDCA_C2_Auto_Policy::explicitScores($source));}}
  $reason=CDCA_C2_Auto_Policy::blueprint($sources,$popular,$scores);

  // No heuristic escalation from feed priority, unknown publisher or importance claims.
  $assessment=CDCA_C2_Auto_Policy::assess(['identity_certain'=>true,'blueprint_reason'=>$reason,'importance_approved'=>false,'happened'=>$hasHappened,'mechanism'=>$hasMechanism,'action'=>$hasAction,'sources'=>$sources]);
  $audit=$prepared['c2_scope']['audit'];$audit['assessment']=$assessment;$audit['blueprint_support']=['reason'=>$reason,'popular_product'=>$popular,'verified_nvd_scores'=>array_values(array_unique($scores))];$audit['proofs']=array_values(array_map(static function($p){unset($p['text']);return $p;},$proofs));$audit['automatic_exclusions']=$omitted;
  $prepared['c2_scope']['audit']=$audit;$prepared['c2_scope']['audit_sha256']=CDCA_C2_JSON::hash(CDCA_C2_JSON::object($audit));
  if($assessment['decision']!=='article'){return ['assessment'=>$assessment,'prepared'=>null];}
  $product=CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']);$vendor=mb_strtolower($target['vendor']);
  $prepared['c2_plan31']=['topic'=>$topic??['kind'=>'cve','primary_cve'=>$target['cve'],'product'=>$product,'vendor_id'=>$vendor,'subject_key'=>$target['cve']],'admission'=>['decision'=>'article','reasons'=>[$reason],'independent_groups'=>$assessment['independent_groups']],'article_support'=>$support,'origins'=>$origins];
  return ['assessment'=>$assessment,'prepared'=>$prepared];
 }
}
