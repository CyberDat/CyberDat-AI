<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/auto-policy.php';
require_once __DIR__.'/identity-runtime.php';
/** Conservative source-bound compiler. Never calls a model or writes Research. */
final class CDCA_C2_Auto_Plan {
 public static function target(array $e,array $raw):array{return CDCA_C2_Identity_Runtime::target($e,$raw);}
 public static function topic(array $e,array $raw,array $target): array {
  $subject=$target['cve']??('report:'.hash('sha256',$raw['canonical_url']??''));$kind='cve';
  if($target['cve']===null){$text=($raw['original_title']??'').' '.($raw['summary']??'');$p=CDCA_C2_Auto_Policy::data()['blueprint_patterns'];$kind=preg_match('~'.$p['INCIDENT'].'~u',$text)?'incident':(preg_match('~'.$p['CAMPAIGN_OR_MALWARE'].'~u',$text)?'campaign':'research');}
  return ['kind'=>$kind,'primary_cve'=>$target['cve'],'product'=>CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']),'vendor_id'=>mb_strtolower($target['vendor']),'subject_key'=>$subject];
 }

 /** Exact proof; domains identify organizations but cannot prove originality alone. */
 public static function proof(array $source,array $target,?array $groupCves=null): array {
  $allowed=$groupCves??($target['cve']===null?[]:[$target['cve']]);$entry=null;$proof=null;$verified=false;$role='other_official';$org=null;$report=null;$text='';
  if(($source['source']??'')==='kev'&&($source['active']??null)===true&&($source['kev_confirmed']??null)===true&&count($source['cves']??[])===1&&!array_diff($source['cves'],$allowed)&&is_array($source['cisa_original']??null)){
   $url=parse_url($source['url']??'');$o=$source['cisa_original'];
   if(($url['scheme']??'')==='https'&&in_array($url['host']??'', ['www.cisa.gov','cisa.gov'],true)&&($url['path']??'')==='/known-exploited-vulnerabilities-catalog'&&!empty($o['dateAdded'])&&!empty($o['shortDescription'])){
    $proof='official_kev';$verified=true;$role='cisa_kev';$org='us-cisa';$entry='cisa_kev';$report='kev:'.$source['cves'][0];
   }
  }elseif(($source['source']??'')==='nvd'&&count($source['cves']??[])===1&&!array_diff($source['cves'],$allowed)&&str_starts_with($source['url']??'','https://nvd.nist.gov/vuln/detail/')){
   if(($source['url']??'')==='https://nvd.nist.gov/vuln/detail/'.$source['cves'][0]){$proof='official_registry_projection';$verified=true;$role='nvd';$org='us-nist';$entry='nvd';$report='nvd:'.$source['cves'][0];}
  }elseif(isset($source['vendor_bulletin'])||isset($source['story_retrieval'])){
   try{$row=CDCA_C2_Story_HTTP::entry($source['url']);$entry=$row['id'];$org=$row['independence_group'];$role=$row['role'];$p=$source['vendor_bulletin']??$source['story_retrieval'];
    // Only the existing extractor can mint these sealed artifacts. No proof from an arbitrary Research URL.
    $verified=($p['final_url']??null)===$source['url']&&preg_match('/^[a-f0-9]{64}$/D',$p['response_sha256']??'')===1&&hash_equals($p['text_sha256']??'',hash('sha256',$source['extracted_text']??''))&&($p['detector']['finding_count']??null)===0;
    if($verified&&(($role==='vendor_advisory'&&CDCA_C2_Story_HTTP::vendorMatches($row,$target['vendor']))||($role!=='vendor_advisory'&&CDCA_C2_Auto_Policy::originalStatement($source['extracted_text']??'')))){$proof='fetched_first_party';$report=CDCA_C2_Auto_Policy::reportId($source['extracted_text']);}
    else{$verified=false;}
   }catch(Throwable $e){/* A link is not an original-report proof. */}
  }
  $parts=$source['parts']??[];$text=implode("\n",array_column($parts,'text'));if($proof==='official_kev'){$text=implode("\n",$source['cisa_original']);}
  $mentioned=CDCA_C2_Scope::cves($text);$scope=!array_diff($mentioned,$allowed);
  return ['source_id'=>$source['id'],'organization'=>$org,'report_id'=>$report,'proof'=>$proof,'proof_verified'=>(bool)$verified,'role'=>$role,'content_truncated'=>($source['content']['content_truncated']??null),'scope_certain'=>$scope&&($target['cve']===null?($source['cves']??[])===[]:(!empty($source['cves'])&&!array_diff($source['cves'],$allowed))),'derived_from'=>[],'text'=>$text,'registry_entry'=>$entry,'content_sha256'=>$source['content_hash']??null,'url'=>$source['url']??null,'metadata_origin'=>$source['automatic_metadata_origin']??null];
 }
 /** Software versions of a line: dotted numbers, also with a leading v or as a branch ("V1.20", "7.0.x"); never a score, a percentage or a size. */
 public static function versions(string $text):array {
  preg_match_all('~(?<![\w.])[vV]?[0-9]+(?:\.[0-9]+)+(?=\.[xX*](?![\w.])|(?![\w]|\.[\w*]))~u',$text,$hits,PREG_OFFSET_CAPTURE);$out=[];
  foreach($hits[0] as [$literal,$offset]){$before=substr($text,max(0,$offset-40),min(40,$offset));$after=substr($text,$offset+strlen($literal),12);if(substr_count($literal,'.')===1&&(preg_match('~(?:cvss|score|severity|rating)[^.;,]{0,24}$~i',$before)||preg_match('~^\s*(?:%|percent\b|/\s*10|[KMG]B\b|million\b|billion\b)~i',$after))){continue;}$out[]=[$literal,$offset];}return $out;
 }
 /** One number nobody can type (score or release?) costs its line, never the whole story. */
 private static function resolvable(array $legacy,array $units,array $annotations,CDCA_C2_Facts $facts,array &$omitted):array {
  $fields=[];foreach($legacy['evidence']['sources'] as $i=>$source){$j=0;foreach($legacy['evidence']['fragments'] as $f){if($f['source_id']===$source['id']){$fields['/sources/'.$i.'/fragments/'.($j++).'/text']=$f['text'];}}}
  $hints=[];foreach($annotations as $a){if($a['kind']!=='version'){continue;}try{$hints[CDCA_C2_Facts::canonical('version',mb_substr($fields[$a['pointer']],$a['start'],$a['end']-$a['start']))]=true;}catch(CDCA_C2_Error $e){/* An untypable literal is found by the scan below. */}}
  $hints=array_map(static fn($v)=>CDCA_C2_JSON::object(['id'=>'H','kind'=>'version','canonical'=>(string)$v]),array_keys($hints));$kept=[];
  $reason=static function(string $text)use($facts,$hints):?string {try{$facts->discover($text,$hints);return null;}catch(CDCA_C2_Error $e){return $e->getMessage();}};
  foreach($units as $u){$text=mb_substr($fields[$u['pointer']],$u['start'],$u['end']-$u['start']);if($reason($text)===null){$kept[]=$u;continue;}$start=$u['start'];$run=null;
   foreach(explode("\n",$text) as $line){$end=$start+mb_strlen($line);$why=$line===''?null:$reason($line);if($why!==null){$omitted[]=['source_id'=>$u['source_id'],'pointer'=>$u['pointer'],'start'=>$start,'end'=>$end,'reason'=>$why];if($run!==null){$kept[]=$run;$run=null;}}elseif($run===null){$run=['start'=>$start,'end'=>$end]+$u;}else{$run['end']=$end;}$start=$end+1;}if($run!==null&&$run['end']>$run['start']){$kept[]=$run;}}
  $inside=array_values(array_filter($annotations,static function($a)use($kept,$fields){$hit=false;foreach($kept as $u){if($u['source_id']===$a['source_id']&&$u['pointer']===$a['pointer']&&$u['start']<=$a['start']&&$a['end']<=$u['end']){$hit=true;break;}}if(!$hit){return false;}if($a['kind']!=='version'){return true;}try{CDCA_C2_Facts::canonical('version',mb_substr($fields[$a['pointer']],$a['start'],$a['end']-$a['start']));return true;}catch(CDCA_C2_Error $e){return false;}}));return [$kept,$inside];
 }
 /** An instruction to look at something, not the noun ("an authorization check occurs in middleware") and not a flaw ("fails to verify the signature"). */
 public static function saysHowToCheck(string $text): bool {
  return (bool)preg_match('~(?:(?:^|[.!?:;]\s+|\n\s*)(?:please\s+)?|\b(?:should|must|can|please)\s+(?:also\s+)?|(?<!fails )(?<!failed )(?<!failure )(?<!not )(?<!unable )\bto\s+)(?:check|review|verify|confirm|determine)\b(?!\s+(?:occurs?|fails?|is|was))~iu',$text);
 }
 public static function prepare(array $legacy,array $target,array $job,CDCA_C2_Config $config,CDCA_C2_Facts $facts,string $uuid,int $now,?array $topic=null): array {
  $run=static fn()=>self::prepareScoped($legacy,$target,$job,$config,$facts,$uuid,$now,$topic);return isset($legacy['c2_group'])?CDCA_C2_Facts::groupScope($run):$run();
 }
 private static function prepareScoped(array $legacy,array $target,array $job,CDCA_C2_Config $config,CDCA_C2_Facts $facts,string $uuid,int $now,?array $topic=null):array {
  $family=null;foreach($legacy['c2_identity']??[] as $identity){$family??=$identity['selection']['family']??null;}$forms=CDCA_C2_Identity_Policy::productForms($target['product'],$family);
  foreach($legacy['c2_identity']??[] as $identity){if(($identity['selection']['vendor_confirmation_required']??false)!==true){continue;}$confirmed=false;foreach($legacy['evidence']['sources'] as $source){if(!isset($source['vendor_bulletin'])||($source['vendor_bulletin']['detector']['decision']??'')!=='clear'){continue;}foreach($legacy['evidence']['fragments'] as $f){if($f['source_id']===$source['id']&&in_array($identity['cve']??$target['cve'],CDCA_C2_Scope::cves($f['text']),true)&&CDCA_C2_Identity_Policy::namesProduct($f['text'],$target['product'],$family)){$confirmed=true;break 2;}}}CDCA_C2_Auto_Error::need($confirmed,'BULLETIN_SCOPE_UNVERIFIED');}
  $proofs=[];$units=[];$annotations=[];$omitted=[];$allowed=$legacy['c2_group']['cves']??($target['cve']===null?[]:[$target['cve']]);
  foreach($legacy['evidence']['sources'] as &$received){
   if(!isset($received['vendor_bulletin'])&&!isset($received['story_retrieval'])){continue;}
   if(($received['published']??null)!==null){continue;}$dates=[];
   foreach($legacy['evidence']['sources'] as $original){if(isset($original['vendor_bulletin'])||isset($original['story_retrieval'])||$original['url']!==$received['url']||($original['cves']??[])!==($received['cves']??[])){continue;}$date=$original['published']??null;if(is_string($date)&&preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/D',$date)){$dates[$date]=['research_item_id'=>$original['research_item_id'],'source_hash'=>$original['content_hash'],'field'=>'payload.published'];}}
   if(count($dates)===1){$received['published']=array_key_first($dates);$received['automatic_metadata_origin']=$dates[$received['published']];}
  }unset($received);
  // The joint name of a family is KEV's own product field; a contracted one is derived from it like the dateAdded wording.
  if($family!==null&&CDCA_C2_Identity_Policy::norm($family['literal'])!==CDCA_C2_Identity_Policy::norm($target['product'])){foreach($legacy['evidence']['sources'] as $source){if(($source['source']??'')==='kev'&&($source['active']??false)&&($source['kev_confirmed']??false)&&($source['cisa_original']['product']??null)===$family['literal']){$legacy['evidence']['fragments'][]=['source_id'=>$source['id'],'text'=>$target['vendor'].' '.$target['product'],'locator'=>'research.payload.cisa_original.product#template=kev-product-family/1','evidence_type'=>'official_excerpt','verification_status'=>'source_reported'];}}}
  $unverified=[];
  foreach($legacy['evidence']['sources'] as $i=>$source){
   $proof=self::proof($source,$target,$allowed);if($proof['proof_verified']&&isset($source['story_registry_entry'])&&$proof['role']!=='vendor_advisory'){$legacy['evidence']['sources'][$i]['publisher']=$proof['organization'];$proof['publisher_origin']='owner_registry:'.$proof['registry_entry'];}$proofs[$source['id']]=$proof;
   if(!$proof['proof_verified']||(!$proof['scope_certain']&&!isset($source['vendor_bulletin'])&&!isset($source['story_retrieval']))){$omitted[]=['source_id'=>$source['id'],'reason'=>$proof['scope_certain']?'ORIGIN_UNCERTAIN':'AMBIGUOUS_SCOPE'];if(!$proof['proof_verified']){$unverified[$source['id']]='ORIGIN_UNCERTAIN';}continue;}
   $foreignInSource=array_diff(CDCA_C2_Scope::cves($source['extracted_text']??$proof['text']),$allowed);
   $fs=array_values(array_filter($legacy['evidence']['fragments'],static fn($f)=>$f['source_id']===$source['id']));
   foreach($fs as $j=>$f){
    if($f['evidence_type']==='cve_metadata'){continue;}
    $pointer='/sources/'.$i.'/fragments/'.$j.'/text';$start=0;foreach($source['extraction']['version_atoms']??[] as $atom){if($atom['locator']===$f['locator']){$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$atom['start'],'end'=>$atom['end'],'kind'=>'version'];}}
    foreach(explode("\n",$f['text']) as $text){$len=mb_strlen($text);$end=$start+$len;$foreign=array_diff(CDCA_C2_Scope::cves($text),$allowed);$owned=in_array($f['locator'],$source['extraction']['target_locators']??[],true);$ambiguous=$foreignInSource&&!$owned&&!CDCA_C2_Scope::cves($text)&&!CDCA_C2_Identity_Policy::namesProduct($text,$target['product'],$family);foreach($legacy['c2_excluded_products']??[] as $foreignProduct){if(preg_match('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($foreignProduct,'~').'(?![\p{L}\p{M}\p{N}_])~iu',$text)){$ambiguous=true;}}
     if(trim($text)===''||$len>12000||$foreign||$ambiguous){$omitted[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$start,'end'=>$end,'reason'=>$foreign?'FOREIGN_CVE':'AMBIGUOUS_SCOPE'];$start=$end+1;continue;}
     // Pack only byte-contiguous accepted lines of the same original field.
     // Excluded/blank lines break the run; no source text or scope decision is added.
     $last=array_key_last($units);if($last!==null&&$units[$last]['source_id']===$source['id']&&$units[$last]['pointer']===$pointer&&$units[$last]['end']+1===$start&&$end-$units[$last]['start']<=12000){$units[$last]['end']=$end;}else{$units[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$start,'end'=>$end,'reviewed_cves'=>$target['cve']===null?[]:$allowed,'reviewed_products'=>[$target['product']]];}
     // Only exact known target/vendor names and numeric version atoms. No capital-word guessing.
     foreach(array_unique(array_merge($forms,[$target['vendor'],CDCA_C2_Story_Derivation::product($target['vendor'],$target['product'])],array_merge(...array_map(static fn($v)=>array_column($v['aliases'],'value'),$legacy['c2_identity']??[])))) as $name){
      if(!is_string($name)||$name===''){continue;}preg_match_all('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($name,'~').'(?![\p{L}\p{M}\p{N}_])~iu',$text,$hits,PREG_OFFSET_CAPTURE);
      foreach($hits[0] as [$literal,$offset]){$a=$start+mb_strlen(substr($text,0,$offset));$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$a,'end'=>$a+mb_strlen($literal),'kind'=>'name','name_type'=>$name===$target['vendor']?'company':'product'];}
     }
     foreach(self::versions($text) as [$literal,$offset]){$a=$start+mb_strlen(substr($text,0,$offset));$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$a,'end'=>$a+mb_strlen($literal),'kind'=>'version'];}
     $start=$end+1;
    }
   }
  }
  [$units,$annotations]=self::resolvable($legacy,$units,$annotations,$facts,$omitted);
  $prepared=CDCA_C2_Scope::prepare($legacy,['target'=>$target,'group_cves'=>$allowed,'units'=>$units,'annotations'=>$annotations,'assessment_mode'=>'automatic','unverified_sources'=>$unverified]+($family!==null?['product_family'=>$family]:[]));
  $base=CDCA_C2_Input::build($job,$prepared,$config,CDCA_C2_Schema::projection(isset($legacy['c2_group'])?'2.5':'2.4'),$facts,$uuid,$now,$prepared['c2_scope']['annotations']);$s=$base->evidence_snapshot;
  $support=['policy'=>'c2-article-support/2','context_key'=>null,'allowed_formats'=>['news_brief'],'paragraph_support'=>[],'attack_step_support'=>[],'affected_rows'=>[],'why_support'=>[],'how_to_check_support'=>[],'action_support'=>[],'cloud_action_state'=>'not_cloud','allowed_cover_hints'=>[],'omissions'=>[['id'=>'U1','topic'=>'number of affected deployments','sources_reviewed'=>array_map(static fn($source)=>$source->id,$s->sources)]]];$origins=[];$sources=[];$hasMechanism=false;$hasAction=false;$hasHappened=false;$isKev=false;
  foreach($s->sources as $index=>$source){$old=$prepared['evidence']['sources'][$index];$p=$proofs[$old['id']]??null;
   // Scope remaps IDs; resolve by immutable content hash plus original URL, never ordinal assumptions.
   foreach($proofs as $candidate){if($candidate['content_sha256']===($old['content_hash']??null)&&$candidate['url']===$old['url']){$p=$candidate;break;}}
   CDCA_C2_Auto_Error::need($p!==null&&$p['proof_verified'],'ORIGIN_UNCERTAIN');$selectedText=implode("\n",array_column(array_filter($prepared['evidence']['fragments'],static fn($f)=>$f['source_id']===$old['id']),'text'));$p['scope_certain']=!array_diff(CDCA_C2_Scope::cves($selectedText),$allowed);$source->role=$p['role'];$source->origin=(object)['reviewed'=>true,'original_reporting'=>in_array($p['proof'],CDCA_C2_Auto_Policy::data()['proofs'],true),'registry_entry'=>$p['registry_entry'],'independence_group'=>$p['organization'],'report_id'=>$p['report_id'],'derived_from_report_ids'=>[]];$origins[$source->id]=(array)$source->origin;
   $v=array_intersect_key($p,array_flip(['source_id','organization','report_id','proof','proof_verified','role','content_truncated','scope_certain','derived_from','text']));$v['source_id']=$source->id;$v['content_truncated']=$source->content_truncated;$sources[]=$v;
   if($source->role==='cisa_kev'){$isKev=true;}
   if($source->role==='vendor_advisory'&&in_array($old['extraction']['policy']??null,['c2-mitel-text/1','c2-barracuda-text/1','c2-bulletin-text/1'],true)){foreach($old['extraction']['affected_rows']??[] as $row){foreach($source->fragments as $fragment){if((isset($row['line'])?str_contains($fragment->text,$row['line']):str_starts_with($fragment->locator,$row['locator']))&&str_contains($fragment->text,$row['component'])&&str_contains($fragment->text,$row['vulnerable'])&&str_contains($fragment->text,$row['fixed'])){$support['affected_rows'][]=['id'=>'VR'.(count($support['affected_rows'])+1),'component'=>$row['component'],'vulnerable'=>$row['vulnerable'],'fixed'=>$row['fixed'],'source_id'=>$source->id,'fragment_ids'=>[$fragment->id]];break;}}}}
   foreach($source->fragments as $fragment){$u=['source_id'=>$source->id,'fragment_ids'=>[$fragment->id]];
    if($fragment->kind!=='cve_metadata'&&mb_strlen($fragment->text)>=60&&count($support['paragraph_support'])<3){$support['paragraph_support'][]=$u;$hasHappened=true;}
    if(CDCA_C2_Story_Derivation::mechanism($source->role,$source->content_truncated,$fragment->text)){$hasMechanism=true;}
    if($source->role==='vendor_advisory'&&self::saysHowToCheck($fragment->text)&&count($support['how_to_check_support'])<8){$support['how_to_check_support'][]=['id'=>'HC'.(count($support['how_to_check_support'])+1),'text'=>mb_substr($fragment->text,0,4000)]+$u;}
    if(CDCA_C2_Story_Derivation::directive($source,$fragment)){$hasAction=true;if(count($support['action_support'])<8){$support['action_support'][]=['id'=>'AC'.(count($support['action_support'])+1),'text'=>mb_substr($fragment->text,0,4000)]+$u;}}
   }
  }
  if($support['affected_rows']){$hasAction=true;} // as story_support counts it: a literal fixed release is the action
  $s->topic=CDCA_C2_JSON::object($topic??['kind'=>'cve','primary_cve'=>$target['cve'],'product'=>CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']),'vendor_id'=>mb_strtolower($target['vendor']),'subject_key'=>$target['cve']]);
  foreach(CDCA_C2_Context31::registry()['records'] as $record){if(in_array($s->topic->product,$record['reviewed_target_aliases'],true)){$support['context_key']=$record['key'];CDCA_C2_Context31::append($s,$record['key'],$facts);$context=end($s->sources);foreach($context->fragments as $fragment){if(in_array($context->context_provenance->field_map->{$fragment->id},['check_version','check_exposure'],true)&&count($support['how_to_check_support'])<8){$support['how_to_check_support'][]=['id'=>'HC'.(count($support['how_to_check_support'])+1),'text'=>mb_substr($fragment->text,0,4000),'source_id'=>$context->id,'fragment_ids'=>[$fragment->id]];}}break;}}
  $support['allowed_cover_hints']=$isKev?['exploited']:(($support['context_key']!==null&&str_contains(strtolower(implode(' ',array_map(static fn($f)=>$f->text,$context->fragments))),'web'))?['web']:[]);$popular=false;$scores=[];
  foreach(CDCA_C2_Story::data('popular-products')['products'] as $row){if($row['vendor_id']===mb_strtolower($target['vendor'])){foreach($row['aliases'] as $alias){if(mb_strtolower($alias)===mb_strtolower(CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']))){$popular=true;}}}}
  foreach($s->sources as $src){if($src->role==='nvd'){foreach($src->fragments as $fragment){$scores=array_merge($scores,CDCA_C2_Story_Derivation::scores($fragment->text));}}}
  foreach($prepared['evidence']['sources'] as $source){if(($source['source']??'')==='nvd'){$scores=array_merge($scores,CDCA_C2_Auto_Policy::explicitScores($source));}}
  $reason=CDCA_C2_Auto_Policy::blueprint($sources,$popular,$scores);

  // No heuristic escalation from feed priority, unknown publisher or importance claims.
  $assessment=CDCA_C2_Auto_Policy::assess(['identity_certain'=>true,'blueprint_reason'=>$reason,'importance_approved'=>false,'happened'=>$hasHappened,'mechanism'=>$hasMechanism,'action'=>$hasAction,'sources'=>$sources]);
  $audit=$prepared['c2_scope']['audit'];$audit['assessment']=$assessment;$audit['blueprint_support']=['reason'=>$reason,'popular_product'=>$popular,'verified_nvd_scores'=>array_values(array_unique($scores))];$audit['proofs']=array_values(array_map(static function($p){unset($p['text']);return $p;},$proofs));$audit['automatic_exclusions']=$omitted;$audit['identity']=$legacy['c2_identity']??null;$audit['bulletin_group']=$legacy['c2_group']??null;
  $prepared['c2_scope']['audit']=$audit;$prepared['c2_scope']['audit_sha256']=CDCA_C2_JSON::hash(CDCA_C2_JSON::object($audit));
  if($assessment['decision']!=='article'){return ['assessment'=>$assessment,'prepared'=>null];}
  $product=CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']);$vendor=mb_strtolower($target['vendor']);
  $prepared['c2_plan31']=['topic'=>$topic??['kind'=>'cve','primary_cve'=>$target['cve'],'product'=>$product,'vendor_id'=>$vendor,'subject_key'=>$target['cve']],'admission'=>['decision'=>'article','reasons'=>[$reason],'independent_groups'=>$assessment['independent_groups']],'article_support'=>$support,'origins'=>$origins];
  if(isset($legacy['c2_group'])){$prepared['c2_group']=$legacy['c2_group'];}return ['assessment'=>$assessment,'prepared'=>$prepared];
 }
}
