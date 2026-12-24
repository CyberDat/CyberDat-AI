<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/story.php';require_once __DIR__.'/group.php';require_once __DIR__.'/story-derivation.php';
final class CDCA_C2_Story_Card extends RuntimeException {
 public function __construct(public readonly int $job,public readonly int $revision,public readonly string $sourceHash,public readonly stdClass $admission){parent::__construct('ARTICLE_EVIDENCE_INSUFFICIENT');}
}
final class CDCA_C2_Story_Input {
 public static function recordCard(CDCA_Store $store,CDCA_C2_Story_Card $card,string $actor): void {
  CDCA_C2_Error::need(current_user_can('manage_options')&&$actor==='user:'.get_current_user_id(),'EDITOR_FORBIDDEN');
  $store->tx(function() use ($store,$card,$actor){$j=$store->read($card->job,true);CDCA_C2_Error::need(in_array($j['status'],['selected','queued'],true)&&(int)$j['lease_until']===0&&(int)$j['revision']===$card->revision&&hash_equals($j['source_hash'],$card->sourceHash),'INPUT_CHANGED');
   $store->write($card->job,['last_error'=>'story_card','revision'=>$card->revision+1,'updated'=>$store->now()]);CDCA_C2_Error::need($store->db->update($store->p.'c2_jobs',['blocked'=>'story_card'],['job_id'=>$card->job])!==false,'DATABASE_UNAVAILABLE');
   $store->event($card->job,'story_card',$j['status'],$j['status'],$actor);foreach($card->admission->reasons as $reason){$store->event($card->job,$reason,$j['status'],$j['status'],$actor);}
  });
 }

 /** Derive only from scoped frozen evidence and reviewed typed support. Never model text. */
 public static function registry(): array {return CDCA_C2_Story::data('source-domains');}
 public static function identifiers(stdClass $s): array {
  $pattern=CDCA_C2_Story::data('story-policy')['identifier_patterns'][$s->topic->vendor_id]??null;
  if(!$pattern){return [];}
  $out=[];$base=count(array_filter($s->fact_ledger,static fn($f)=>$f->name_type!=='identifier'));
  foreach($s->sources as $i=>$src){
   if($src->content_truncated!==false||!in_array($src->role,['vendor_advisory','cyberdat_context'],true)){continue;}
   if($src->role==='vendor_advisory'){
    $value=strtoupper($src->vendor_bulletin->advisory_id??'');
    $url=$src->vendor_bulletin->final_url??'';
    $host=strtolower(parse_url($url,PHP_URL_HOST)?:'');
    $hosts=['drupal'=>['www.drupal.org','drupal.org','classic.drupal.org'],'vates'=>['docs.vates.tech']];
    if(!in_array($host,$hosts[$s->topic->vendor_id],true)||!str_starts_with($url,'https://')||strtoupper(basename(parse_url($url,PHP_URL_PATH)?:''))!==$value||!preg_match('~^(?:'.$pattern.')$~uD',$value)||$value==='USER 1'){continue;}
    if($s->scope->target->cve===null||!array_filter($src->fragments,static fn($f)=>preg_match('~(?<![\w-])'.preg_quote($s->scope->target->cve,'~').'(?![\w-])~i',$f->text))){continue;}
    $out[$value]??=(object)['id'=>'F'.($base+count($out)+1),'kind'=>'name','name_type'=>'identifier','canonical'=>CDCA_C2_Facts::canonical('name',$value),'aliases'=>[$value],'locations'=>[]];
    $out[$value]->locations[]=(object)['source_id'=>$src->id,'pointer'=>"/sources/$i/vendor_bulletin/advisory_id",'start'=>0,'end'=>strlen($value)];
    continue;
   }
   foreach($src->fragments as $j=>$frag){
    preg_match_all('~'.$pattern.'~u',$frag->text,$matches,PREG_OFFSET_CAPTURE);
    foreach($matches[0] as [$value,$offset]){
     if($value!=='user 1'){continue;}
     $start=mb_strlen(substr($frag->text,0,$offset));
     $out[$value]??=(object)['id'=>'F'.($base+count($out)+1),'kind'=>'name','name_type'=>'identifier','canonical'=>CDCA_C2_Facts::canonical('name',$value),'aliases'=>[$value],'locations'=>[]];
     $out[$value]->locations[]=(object)['source_id'=>$src->id,'pointer'=>"/sources/$i/fragments/$j/text",'start'=>$start,'end'=>$start+mb_strlen($value)];
    }
   }
  }
  return array_values($out);
 }
 /** Append in source order. Keep reviewed positions and IDs stable, including nested aliases. */
 public static function indexNames(stdClass $s): void {
  $names=[];$seen=[];
  foreach($s->fact_ledger as $fact){
   if($fact->kind!=='name'||$fact->name_type==='identifier'){continue;}
   $names[$fact->id]=$fact;
   foreach($fact->locations as $l){$seen[$fact->id][$l->pointer][$l->start][$l->end]=true;}
  }
  foreach($s->sources as $i=>$src){
   foreach($src->fragments as $j=>$frag){
    [$text,$map]=CDCA_C2_Unicode::comparison($frag->text);
    $text=CDCA_C2_Unicode::fold($text);$pointer="/sources/$i/fragments/$j/text";
    foreach($names as $id=>$fact){
     $name=$fact->canonical;
     if($name===''||!str_contains($text,$name)){continue;}
     $pattern='~(?<![\p{L}\p{M}\p{N}_])(?=('.preg_quote($name,'~').')(?![\p{L}\p{M}\p{N}_]))~u';
     CDCA_C2_Error::need(preg_match_all($pattern,$text,$hits,PREG_OFFSET_CAPTURE)!==false,'INPUT_CHANGED');
     foreach($hits[1] as [$literal,$offset]){
      $pos=mb_strlen(substr($text,0,$offset));
      $start=$map[$pos][0];$end=$map[$pos+mb_strlen($literal)-1][1];
      if(isset($seen[$id][$pointer][$start][$end])){continue;}
      CDCA_C2_Error::need(count($fact->locations)<1000,'JOB_TOO_LARGE');
      $fact->locations[]=(object)['source_id'=>$src->id,'pointer'=>$pointer,'start'=>$start,'end'=>$end];
      $seen[$id][$pointer][$start][$end]=true;
     }
    }
   }
  }
 }
 public static function support(stdClass $s,array $approvedTerms=[]): stdClass {return CDCA_C2_Story_Rules::run($s,static fn()=>self::supportScoped($s,$approvedTerms));}
 private static function supportScoped(stdClass $s,array $approvedTerms): stdClass {$v2=CDCA_C2_Story_Rules::active();
  $sources=[];$entities=[];$types=[];$happened=false;$attack=false;$action=false;$facts=['cve'=>$s->scope->target->cve,'kev_date'=>null,'cvss'=>null,'affected_table'=>[],'cwe'=>[],'fixed_versions'=>[],'affected_count'=>null,'actor'=>null,'attack_vector'=>null];$origins=array_fill_keys(array_keys($facts),[]);$scoreCandidates=[];$dateCandidates=[];$impactTexts=[];$mechanismOrigins=[];$actionOrigins=[];$dp=CDCA_C2_Story::data('derivation-policy');
  foreach($s->fact_ledger as $f){if($f->kind==='name'){$entities=array_merge($entities,$f->aliases);}if($f->kind==='cwe'){$facts['cwe'][]=$f->canonical;}}
  $patterns=$dp['impact_patterns'];
  foreach($s->sources as $src){$sources[$src->id]=$src;if($src->role==='cyberdat_context'||$src->content_truncated!==false){continue;}
   foreach($src->fragments as $fragment){$t=$fragment->text;if(!str_starts_with(trim($t),'{')&&preg_match('/vulnerab|impact|allow|execut|bypass|expos|take.over|scripting|spoof|privileg/i',$t)){$impactTexts[]=$t;}$origin=['source_id'=>$src->id,'fragment_ids'=>[$fragment->id]];
    if($facts['cve']!==null&&str_contains(strtoupper($t),$facts['cve'])){$origins['cve'][]=$origin;}
    if($src->role==='cisa_kev'&&preg_match('/dateAdded/i',$fragment->locator)&&preg_match('/\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b/',$t,$m)){try{$date=CDCA_C2_Facts::canonical('date',$m[0]);$dateCandidates[$date][]=$origin;}catch(CDCA_C2_Error $e){/* A malformed date cannot become a rendered fact. */}}
    if($src->role==='nvd'){if(preg_match('~CVSS:3\.[01]/[A-Z0-9:/]+~',$t,$vv)&&CDCA_C2_Story_Derivation::vector($vv[0])!==null&&preg_match('~(?:^|/)AV:([NALP])(?:/|$)~',$vv[0],$av)){$facts['attack_vector']=['N'=>'network','A'=>'adjacent','L'=>'local','P'=>'physical'][$av[1]];$origins['attack_vector'][]=$origin;}foreach(CDCA_C2_Story_Derivation::scores($t) as $score){$scoreCandidates[$score][]=$origin;}}
    foreach($patterns as $type=>$pattern){if(in_array($src->role,['nvd','vendor_advisory','cert_advisory','researcher'],true)&&preg_match('/'.$pattern.'/i',$t)){$types[]=$type;}}
    if(!$v2&&CDCA_C2_Story_Derivation::mechanism($src->role,$src->content_truncated,$t)){$attack=true;$happened=true;$mechanismOrigins[]=$origin;}
    if(!$v2&&CDCA_C2_Story_Derivation::directive($src,$fragment)){$action=true;$actionOrigins[]=$origin;}
    foreach($dp['fact_labels'] as $key=>$pattern){if(preg_match('~'.$pattern.'~iu',$t,$known)){$facts[$key]=trim($known[1]);$origins[$key][]=$origin;}}
    if(!$v2){foreach(['paragraph_support'=>'happened','attack_step_support'=>'attack','action_support'=>'action'] as $group=>$flag){foreach($s->article_support->{$group} as $u){if(($flag!=='attack'||CDCA_C2_Story_Derivation::mechanism($src->role,$src->content_truncated,$t))&&$u->source_id===$src->id&&in_array($fragment->id,$u->fragment_ids,true)&&CDCA_C2_Story::citation($t,[$t],['happened'=>'vulnerability_description','attack'=>'attack_mechanism','action'=>'fix'][$flag],$src->role)==='PASS'){$$flag=true;}}}}
   }
  }
  if($v2){$mechanismOrigins=CDCA_C2_Story_Rules::mechanismOrigins($s);$attack=$happened=(bool)$mechanismOrigins;$actionOrigins=CDCA_C2_Story_Rules::actionOrigins($s);$action=(bool)$actionOrigins;CDCA_C2_Error::need(!CDCA_C2_Story_Rules::rowsContradict($s->article_support->affected_rows,CDCA_C2_Story_Rules::vendorTexts($s)),'AFFECTED_ROW_NOT_LITERAL');}
  foreach($s->article_support->affected_rows as $row){$src=$sources[$row->source_id]??null;CDCA_C2_Error::need($src&&$src->role==='vendor_advisory'&&$src->content_truncated===false,'ATTRIBUTION_ROLE');$text=implode(' ',array_map(static fn($f)=>in_array($f->id,$row->fragment_ids,true)?$f->text:'',$src->fragments));foreach(['component','vulnerable','fixed'] as $k){CDCA_C2_Error::need($row->{$k}!==''&&str_contains($text,$row->{$k}),'AFFECTED_ROW_NOT_LITERAL');}preg_match_all('/(?<![\w.])[0-9]+(?:\.[0-9]+)+(?![\w.])/u',$row->fixed,$fixed);foreach($fixed[0] as $v){if(!in_array($v,$facts['fixed_versions'],true)){foreach($src->fragments as $fragment){if(in_array($fragment->id,$row->fragment_ids,true)&&str_contains($fragment->text,$v)){$facts['fixed_versions'][]=$v;$origins['fixed_versions'][]=['source_id'=>$src->id,'fragment_ids'=>[$fragment->id]];break;}}}}if($s->topic->vendor_id==='vates'&&$row->component==='Xen Orchestra'&&preg_match('/^before (\d+(?:\.\d+)+) \(stable\) and (\d+(?:\.\d+)+) \(latest\)$/D',$row->vulnerable,$pair)&&$row->fixed===$pair[2].' and Xen Orchestra '.$pair[1]){
    foreach([1=>'stable',2=>'latest'] as $index=>$branch){
     $facts['affected_table'][]=['component'=>$row->component.' ('.$branch.')','vulnerable'=>'< '.$pair[$index],'fixed'=>$pair[$index]];
     $origins['affected_table'][]=['source_id'=>$src->id,'fragment_ids'=>$row->fragment_ids];
    }
    continue;
   }
   $facts['affected_table'][]=['component'=>$row->component,'vulnerable'=>$row->vulnerable,'fixed'=>$row->fixed];$origins['affected_table'][]=['source_id'=>$src->id,'fragment_ids'=>$row->fragment_ids];}
  $facts['cwe']=CDCA_C2_Input31::cwes($s);
  if(count($scoreCandidates)===1){$key=array_key_first($scoreCandidates);$facts['cvss']=(string)$key;$origins['cvss']=$scoreCandidates[$key];}
  if(count($dateCandidates)===1){$key=array_key_first($dateCandidates);$facts['kev_date']=(string)$key;$origins['kev_date']=$dateCandidates[$key];}
  foreach($facts['cwe'] as $cwe){foreach($s->sources as $src){if(!in_array($src->role,$v2?['cisa_kev','nvd','vendor_advisory']:['cisa_kev','nvd'],true)){continue;}foreach($src->fragments as $fragment){if(str_contains(strtoupper($fragment->text),$cwe)){$origins['cwe'][]=['source_id'=>$src->id,'fragment_ids'=>[$fragment->id]];continue 3;}}}}
  $facts['fixed_versions']=array_values(array_unique($facts['fixed_versions']));if($facts['fixed_versions']){$action=true;$actionOrigins=array_merge($actionOrigins,$origins['fixed_versions']);}$types=CDCA_C2_Story_Derivation::types($types,$facts['cwe'],implode(' ',$impactTexts));$entities=CDCA_C2_Story_Derivation::entities($entities);$omissionFacts=$facts;if(count($scoreCandidates)>1){$omissionFacts['cvss']='conflicting';}$omissions=CDCA_C2_Story_Derivation::omissions($s,$omissionFacts,$v2&&CDCA_C2_Story_Rules::undisclosed($s,$mechanismOrigins));
  $fixOrigins=$v2&&!$facts['fixed_versions']?CDCA_C2_Story_Rules::fixOrigins($s):[];
  $registry=self::registry();$reports=CDCA_C2_Input31::reports($s,$registry);$groups=[];foreach($s->sources as $src){if(isset($src->origin)&&in_array($src->origin->report_id,$reports,true)){$groups[]=$src->origin->independence_group;}}$admission=CDCA_C2_Story::admission($groups,$happened,$attack,$action);
  return CDCA_C2_JSON::object(['policy_release'=>'c2-story-20261215.6','product'=>CDCA_C2_Story_Derivation::product($s->scope->target->vendor,$s->scope->target->product),'attack_types'=>array_values(array_unique($types)),'facts'=>$facts,'fact_origins'=>$origins,'approved_terms'=>$approvedTerms,'mechanism_origins'=>$mechanismOrigins,'action_origins'=>$actionOrigins,'omissions'=>$omissions,'entity_names'=>array_values(array_unique($entities)),'admission'=>$admission]+($fixOrigins?['fix_origins'=>$fixOrigins]:[]));
 }
 public static function validate(stdClass $input): void {
  $s=$input->evidence_snapshot;CDCA_C2_Error::need($input->brief->cwes===$s->cwes&&$s->cwes===CDCA_C2_Input31::cwes($s),'KEY_FACT_CWE_MISMATCH');
  CDCA_C2_Error::need(CDCA_C2_JSON::hash($input->brief->topic)===CDCA_C2_JSON::hash($s->topic)&&CDCA_C2_JSON::hash($input->brief->admission)===CDCA_C2_JSON::hash($s->admission)&&CDCA_C2_JSON::hash($s->admission)===CDCA_C2_JSON::hash($s->story_support->admission),'INPUT_CHANGED');
  if($s->topic->kind==='cve'){CDCA_C2_Error::need($s->topic->primary_cve===$s->scope->target->cve&&$s->topic->product===CDCA_C2_Story_Derivation::product($s->scope->target->vendor,$s->scope->target->product),'TARGET_MISMATCH');}
  if(array_filter($s->sources,static fn($src)=>$src->role==='cyberdat_context')){$context=clone $s;$context->fact_ledger=array_values(array_filter($s->fact_ledger,static fn($f)=>$f->name_type!=='identifier'));CDCA_C2_Context31::validate($context);}$actual=array_values(array_filter($s->fact_ledger,static fn($f)=>$f->name_type==='identifier'));
  CDCA_C2_Error::need(CDCA_C2_JSON::hash($actual)===CDCA_C2_JSON::hash(self::identifiers($s)),'INPUT_CHANGED');
  $expected=self::support($s,$s->story_support->approved_terms);
  CDCA_C2_Error::need(CDCA_C2_JSON::hash($expected)===CDCA_C2_JSON::hash($s->story_support),'INPUT_CHANGED');
  CDCA_C2_Error::need($s->story_support->admission->decision==='article','ARTICLE_EVIDENCE_INSUFFICIENT');
  CDCA_C2_Error::need($input->brief->allowed_format==='news_story'&&$input->brief->document_revision==='5'&&$s->facts_policy==='c2-facts/12','UNSUPPORTED_PROTOCOL');
 }
 public static function build(array $job,array $legacy,CDCA_C2_Config $config,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,string $id,int $now,array $annotations): stdClass {
  $input=CDCA_C2_Input::build($job,$legacy,$config,CDCA_C2_Schema::projection(isset($legacy['c2_group'])?'2.5':'2.4'),$facts,$id,$now,$annotations);
  $s=$input->evidence_snapshot;$plan=$legacy['c2_plan31']??null;CDCA_C2_Error::need(is_array($plan),'FORMAT_GATE');if(isset($legacy['c2_group'])){$s->derivation_policy=CDCA_C2_Story_Rules::data()['policy'];}if(!isset($legacy['c2_group'])){$old=json_decode(file_get_contents(dirname(__DIR__,2).'/resources/c2/story/source-domains.json'),true,64,JSON_THROW_ON_ERROR);$ids=array_merge(array_column($old['entries'],'id'),array_keys($old['offline_roles']));foreach($plan['origins']??[] as $origin){CDCA_C2_Error::need(in_array($origin['registry_entry'],$ids,true),'UNSUPPORTED_PROTOCOL');}}
  foreach(['topic','admission','article_support'] as $k){CDCA_C2_Error::need(isset($plan[$k]),'FORMAT_GATE');$s->{$k}=CDCA_C2_JSON::object($plan[$k]);}
  foreach($s->sources as $index=>$source){$origin=$plan['origins'][$source->id]??null;CDCA_C2_Error::need(is_array($origin),'SOURCE_ORIGIN_INVALID');$source->origin=CDCA_C2_JSON::object($origin);$source->retrieval_provenance=null;$legacySource=$legacy['evidence']['sources'][$index];$entryId=$legacySource['story_registry_entry']??null;
   if($entryId){$entries=array_column(CDCA_C2_Story::data('source-domains')['entries'],null,'id');$entry=$entries[$entryId]??null;CDCA_C2_Error::need($entry&&$entryId===$origin['registry_entry'],'SOURCE_ORIGIN_INVALID');if(isset($legacySource['cna_record'])){CDCA_C2_Error::need($entry['role']==='cve_record'&&isset($legacy['c2_group']),'SOURCE_ORIGIN_INVALID');$source->cna_record=CDCA_C2_JSON::object($legacySource['cna_record']);$source->role='vendor_advisory';}else{$source->role=$entry['role'];}CDCA_C2_Error::need(isset($legacySource['story_retrieval']),'SOURCE_ORIGIN_INVALID');$source->retrieval_provenance=CDCA_C2_JSON::object($legacySource['story_retrieval']);}else{$source->role=CDCA_C2_Input31::sourceRole($legacySource['source']??'',$source->role);}
   if(isset($source->vendor_bulletin)){$source->vendor_bulletin->domain_policy_revision='c2-source-domains/2';}
  }
  $s->context_revision='c2-context/2';$s->context_release_id=CDCA_C2_Context31::RELEASE;$s->context_release_sha256=CDCA_C2_Context31::MANIFEST_SHA256;
  if($s->article_support->context_key!==null){CDCA_C2_Context31::append($s,$s->article_support->context_key,$facts);}$s->cwes=CDCA_C2_Input31::cwes($s);
  $s=$input->evidence_snapshot;$s->schema='cyberdat-content-evidence/2.4';$s->facts_policy='c2-facts/12';$s->topic->product=CDCA_C2_Story_Derivation::product($s->scope->target->vendor,$s->scope->target->product);self::indexNames($s);$s->fact_ledger=array_merge($s->fact_ledger,self::identifiers($s));$s->story_support=self::support($s,CDCA_C2_Editorial_Data::read()['terms']);$s->admission=clone $s->story_support->admission;
  if($s->story_support->admission->decision!=='article'){throw new CDCA_C2_Story_Card((int)$job['id'],(int)$job['revision'],$job['source_hash'],$s->story_support->admission);}
  $b=$input->brief;
  $b->policy->illustration_enabled=true;
  $b->schema='cyberdat-content-worker-brief/2.4';$b->context_revision='c2-context/2';$b->context_release_id=$s->context_release_id;$b->context_release_sha256=$s->context_release_sha256;$b->cwes=$s->cwes;$b->topic=$s->topic;$b->admission=$s->admission;$b->document_revision='5';$b->allowed_format='news_story';$b->required_sections=CDCA_C2_Story::data('story-policy')['sections'];$b->editorial_guidance=['Tell a clear story using the supplied facts.','Keep general explanation separate from factual claims.','Use placeholders for numerical facts and source markers for factual paragraphs.','Write the scenario in your own words, with only mapped consequences. Use the template only after all permitted scenario repairs fail, and report the path.','Do not browse or execute anything.'];
  $input->generation->max_calls=8;$input->evidence_sha256=CDCA_C2_JSON::hash($s);
  // A 2.5 group is checked against its own complete schema right after this step (CDCA_C2_Group::buildScoped).
  if(!isset($legacy['c2_group'])){$schema->validate('snapshot.schema.json',$s);}self::validate($input);return $input;
 }
}
