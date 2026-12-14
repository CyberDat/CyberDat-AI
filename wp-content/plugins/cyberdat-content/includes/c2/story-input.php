<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/story.php';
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
 public static function support(stdClass $s,array $approvedTerms=[]): stdClass {
  $sources=[];$entities=[];$types=[];$happened=false;$attack=false;$action=false;$facts=['cve'=>$s->scope->target->cve,'kev_date'=>null,'cvss'=>null,'affected_table'=>[],'cwe'=>[]];$origins=array_fill_keys(array_keys($facts),[]);$scoreCandidates=[];$dateCandidates=[];
  foreach($s->fact_ledger as $f){if($f->kind==='name'){$entities=array_merge($entities,$f->aliases);}if($f->kind==='cwe'){$facts['cwe'][]=$f->canonical;}}
  $patterns=['site_takeover'=>'take[ -]?over.{0,30}site|control.{0,30}site|site.{0,30}take[ -]?over','auth_bypass'=>'authentication bypass|bypass.{0,20}authentication','rce'=>'remote code execution','data_exposure'=>'data exposure|information disclosure','privilege_escalation'=>'privilege escalation|escalat.{0,20}privilege','dos'=>'denial of service'];
  foreach($s->sources as $src){$sources[$src->id]=$src;if($src->role==='cyberdat_context'||$src->content_truncated!==false){continue;}
   foreach($src->fragments as $fragment){$t=$fragment->text;$origin=['source_id'=>$src->id,'fragment_ids'=>[$fragment->id]];
    if(str_contains(strtoupper($t),$facts['cve'])){$origins['cve'][]=$origin;}
    if($src->role==='cisa_kev'&&preg_match('/dateAdded/i',$fragment->locator)&&preg_match('/\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b/',$t,$m)){try{$date=CDCA_C2_Facts::canonical('date',$m[0]);$dateCandidates[$date][]=$origin;}catch(CDCA_C2_Error $e){/* A malformed date cannot become a rendered fact. */}}
    if($src->role==='nvd'&&preg_match('/\bCVSS\b\s*(?:base\s*)?(?:score\s*)?[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)(?![0-9.])/i',$t,$m)){$score=CDCA_C2_Facts::canonical('number',$m[1]);$scoreCandidates[$score][]=$origin;}
    foreach($patterns as $type=>$pattern){if(in_array($src->role,['nvd','vendor_advisory','cert_advisory','researcher'],true)&&preg_match('/'.$pattern.'/i',$t)){$types[]=$type;}}
    foreach(['paragraph_support'=>'happened','attack_step_support'=>'attack','action_support'=>'action'] as $group=>$flag){foreach($s->article_support->{$group} as $u){if($u->source_id===$src->id&&in_array($fragment->id,$u->fragment_ids,true)&&CDCA_C2_Story::citation($t,[$t],['happened'=>'vulnerability_description','attack'=>'attack_mechanism','action'=>'fix'][$flag],$src->role)==='PASS'){$$flag=true;}}}
   }
  }
  foreach($s->article_support->affected_rows as $row){$src=$sources[$row->source_id]??null;CDCA_C2_Error::need($src&&$src->role==='vendor_advisory'&&$src->content_truncated===false,'ATTRIBUTION_ROLE');$text=implode(' ',array_map(static fn($f)=>in_array($f->id,$row->fragment_ids,true)?$f->text:'',$src->fragments));foreach(['component','vulnerable','fixed'] as $k){CDCA_C2_Error::need($row->{$k}!==''&&str_contains($text,$row->{$k}),'AFFECTED_ROW_NOT_LITERAL');}$facts['affected_table'][]=['component'=>$row->component,'vulnerable'=>$row->vulnerable,'fixed'=>$row->fixed];$origins['affected_table'][]=['source_id'=>$src->id,'fragment_ids'=>$row->fragment_ids];}
  $facts['cwe']=CDCA_C2_Input31::cwes($s);
  if(count($scoreCandidates)===1){$key=array_key_first($scoreCandidates);$facts['cvss']=(string)$key;$origins['cvss']=$scoreCandidates[$key];}
  if(count($dateCandidates)===1){$key=array_key_first($dateCandidates);$facts['kev_date']=(string)$key;$origins['kev_date']=$dateCandidates[$key];}
  foreach($facts['cwe'] as $cwe){foreach($s->sources as $src){if(!in_array($src->role,['cisa_kev','nvd'],true)){continue;}foreach($src->fragments as $fragment){if(str_contains(strtoupper($fragment->text),$cwe)){$origins['cwe'][]=['source_id'=>$src->id,'fragment_ids'=>[$fragment->id]];continue 3;}}}}
  $registry=self::registry();$reports=CDCA_C2_Input31::reports($s,$registry);$groups=[];foreach($s->sources as $src){if(isset($src->origin)&&in_array($src->origin->report_id,$reports,true)){$groups[]=$src->origin->independence_group;}}$admission=CDCA_C2_Story::admission($groups,$happened,$attack&&(bool)$types,$action);
  return CDCA_C2_JSON::object(['policy_release'=>'c2-story-20261214.2','product'=>$s->scope->target->product,'attack_types'=>array_values(array_unique($types)),'facts'=>$facts,'fact_origins'=>$origins,'approved_terms'=>$approvedTerms,'entity_names'=>array_values(array_unique($entities)),'admission'=>$admission]);
 }
 public static function validate(stdClass $input): void {
  $s=$input->evidence_snapshot;CDCA_C2_Error::need($input->brief->cwes===$s->cwes&&$s->cwes===CDCA_C2_Input31::cwes($s),'KEY_FACT_CWE_MISMATCH');
  CDCA_C2_Error::need(CDCA_C2_JSON::hash($input->brief->topic)===CDCA_C2_JSON::hash($s->topic)&&CDCA_C2_JSON::hash($input->brief->admission)===CDCA_C2_JSON::hash($s->admission)&&CDCA_C2_JSON::hash($s->admission)===CDCA_C2_JSON::hash($s->story_support->admission),'INPUT_CHANGED');
  if($s->topic->kind==='cve'){CDCA_C2_Error::need($s->topic->primary_cve===$s->scope->target->cve&&$s->topic->product===$s->scope->target->product,'TARGET_MISMATCH');}
  if(array_filter($s->sources,static fn($src)=>$src->role==='cyberdat_context')){CDCA_C2_Context31::validate($s);}$expected=self::support($s,$s->story_support->approved_terms);
  CDCA_C2_Error::need(CDCA_C2_JSON::hash($expected)===CDCA_C2_JSON::hash($s->story_support),'INPUT_CHANGED');
  CDCA_C2_Error::need($s->story_support->admission->decision==='article','ARTICLE_EVIDENCE_INSUFFICIENT');
  CDCA_C2_Error::need($input->brief->allowed_format==='news_story'&&$input->brief->document_revision==='5'&&$s->facts_policy==='c2-facts/9','UNSUPPORTED_PROTOCOL');
 }
 public static function build(array $job,array $legacy,CDCA_C2_Config $config,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,string $id,int $now,array $annotations): stdClass {
  $input=CDCA_C2_Input::build($job,$legacy,$config,new CDCA_C2_Schema(),$facts,$id,$now,$annotations);
  $s=$input->evidence_snapshot;$plan=$legacy['c2_plan31']??null;CDCA_C2_Error::need(is_array($plan),'FORMAT_GATE');
  foreach(['topic','admission','article_support'] as $k){CDCA_C2_Error::need(isset($plan[$k]),'FORMAT_GATE');$s->{$k}=CDCA_C2_JSON::object($plan[$k]);}
  foreach($s->sources as $index=>$source){$origin=$plan['origins'][$source->id]??null;CDCA_C2_Error::need(is_array($origin),'SOURCE_ORIGIN_INVALID');$source->origin=CDCA_C2_JSON::object($origin);$source->retrieval_provenance=null;$legacySource=$legacy['evidence']['sources'][$index];$entryId=$legacySource['story_registry_entry']??null;
   if($entryId){$entries=array_column(CDCA_C2_Story::data('source-domains')['entries'],null,'id');$entry=$entries[$entryId]??null;CDCA_C2_Error::need($entry&&$entryId===$origin['registry_entry'],'SOURCE_ORIGIN_INVALID');$source->role=$entry['role'];CDCA_C2_Error::need(isset($legacySource['story_retrieval']),'SOURCE_ORIGIN_INVALID');$source->retrieval_provenance=CDCA_C2_JSON::object($legacySource['story_retrieval']);}else{$source->role=CDCA_C2_Input31::sourceRole($legacySource['source']??'',$source->role);}
   if(isset($source->vendor_bulletin)){$source->vendor_bulletin->domain_policy_revision='c2-source-domains/2';}
  }
  $s->context_revision='c2-context/2';$s->context_release_id=CDCA_C2_Context31::RELEASE;$s->context_release_sha256=CDCA_C2_Context31::MANIFEST_SHA256;
  if($s->article_support->context_key!==null){CDCA_C2_Context31::append($s,$s->article_support->context_key,$facts);}$s->cwes=CDCA_C2_Input31::cwes($s);
  $s=$input->evidence_snapshot;$s->schema='cyberdat-content-evidence/2.4';$s->facts_policy='c2-facts/9';$s->story_support=self::support($s,CDCA_C2_Editorial_Data::read()['terms']);$s->admission=clone $s->story_support->admission;
  if($s->story_support->admission->decision!=='article'){throw new CDCA_C2_Story_Card((int)$job['id'],(int)$job['revision'],$job['source_hash'],$s->story_support->admission);}
  $b=$input->brief;$b->schema='cyberdat-content-worker-brief/2.4';$b->context_revision='c2-context/2';$b->context_release_id=$s->context_release_id;$b->context_release_sha256=$s->context_release_sha256;$b->cwes=$s->cwes;$b->topic=$s->topic;$b->admission=$s->admission;$b->document_revision='5';$b->allowed_format='news_story';$b->required_sections=CDCA_C2_Story::data('story-policy')['sections'];$b->editorial_guidance=['Tell a clear story using the supplied facts.','Keep general explanation separate from factual claims.','Use placeholders for numerical facts and source markers for factual paragraphs.','Write the scenario in your own words, with only mapped consequences. Use the template only after two failed scenario repairs, and report the path.','Do not browse or execute anything.'];
  $input->generation->max_calls=8;$input->evidence_sha256=CDCA_C2_JSON::hash($s);$schema->validate('snapshot.schema.json',$s);self::validate($input);return $input;
 }
}
