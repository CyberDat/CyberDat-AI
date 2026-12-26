<?php
declare(strict_types=1);
defined('ABSPATH') || exit;require_once __DIR__.'/story-rules.php';
/** Independent PHP c2-facts/12 predicates; policy data is generated from the contract. */
final class CDCA_C2_Story {
 public static function data(string $name): array {if($name==='source-domains'){require_once __DIR__.'/identity-policy.php';return CDCA_C2_Identity_Policy::data('source-domains');}
  $root=dirname(__DIR__,2).'/resources/c2/story/';CDCA_C2_Error::need((bool)preg_match('/^[a-z-]+$/D',$name),'CAPACITY_UNAVAILABLE');$manifest=json_decode(file_get_contents($root.'manifest.json'),true,64,JSON_THROW_ON_ERROR);$sha=null;foreach($manifest['files'] as $entry){if($entry['path']===$name.'.json'){$sha=$entry['sha256'];break;}}$file=$root.$name.'.json';CDCA_C2_Error::need(is_string($sha)&&is_file($file)&&!is_link($file)&&hash_equals($sha,hash_file('sha256',$file)),'CAPACITY_UNAVAILABLE');return json_decode(file_get_contents($file),true,64,JSON_THROW_ON_ERROR);
 }
 public static function norm(string $t): string {return CDCA_C2_Unicode::fold(CDCA_C2_Unicode::normalize($t));}
 public static function words(string $t): array {preg_match_all("/\\b[^\\W\\d_]+(?:['’-][^\\W\\d_]+)*\\b/u",$t,$m);return $m[0];}
 public static function scenario(string $kind,array $ids): string {
  $c=self::data('attack-consequences');CDCA_C2_Error::need(isset($c['types'][$kind])&&($ids||$kind==='unclassified')&&count(array_unique($ids))===count($ids)&&!array_diff($ids,array_keys($c['types'][$kind])),'SCENARIO_CONSEQUENCE_DENIED');
  return implode(' ',array_merge([$c['scenario_opening']],array_map(static fn($id)=>'An attacker could '.$c['types'][$kind][$id].'.',$ids),[$c['scenario_bridge'],$c['scenario_ending']]));
 }
 public static function prose(string $text,string $kind,string $product,array $terms=[],array $entities=[]): string {
  $text=CDCA_C2_Unicode::normalize($text);$p=self::data('story-policy');
  if(preg_match('~<\s*[a-zA-Z!/]|javascript:|\]\(~',$text)){return 'FIELD_TEXT_INVALID';}
  if(preg_match('/\bimagin(?:e|ed|ing)\b/iu',$text)&&$kind!=='scenario'){return 'STYLE_HYPOTHETICAL';}
  if(preg_match('/(?<!\w)(?:v(?:ersion)?\s*)?\d+(?:\.\d+)+(?!\w)/iu',$text)){return 'VERSION_IN_PROSE';}
  $masked=preg_replace('/\[[1-9][0-9]?\]/u',' ',$text);$masked=preg_replace('/\{\{(?:'.implode('|',array_keys($p['placeholder_fields'])).')\}\}/u',' ',$masked);
  if(str_contains($masked,'{{')||str_contains($masked,'}}')){return 'FACT_NOT_IN_EVIDENCE';}if(preg_match('/\d/u',$masked)){return 'NUMERIC_IN_PROSE';}
  if($kind==='explainer'){
   if(preg_match('/\bcritical\b/iu',$text)){return 'EXPLAINER_FACT';}
   if(preg_match('/\[[0-9]+\]|\{\{/',$text)){return 'EXPLAINER_FACT';}
   $masked=preg_replace('/(?<!\w)'.preg_quote($product,'/').'(?!\w)/iu',' ',$text);
   if(preg_match('/\b(?:CVE|CWE)-/iu',$masked)){return 'EXPLAINER_FACT';}
   foreach($entities as $e){if(preg_match('/(?<!\w)'.preg_quote(self::norm($e),'/').'(?!\w)/u',self::norm($masked))){return 'EXPLAINER_FACT';}}
  }return 'PASS';
 }
 public static function warning(array $w,string $field,string $text,array $terms,array $entities): string {
  $word=$w['word']??'';$p=self::data('scenario-policy');$known=in_array(self::norm($word),array_map([self::class,'norm'],$terms),true);
  $names=array_merge($entities,$p['recognized_entities']);foreach(self::data('popular-products')['products'] as $row){$names=array_merge($names,$row['aliases']);}$insideName=(bool)array_filter($names,static fn($name)=>preg_match('/(?<!\w)'.preg_quote($word,'/').'(?!\w)/iu',$name)&&preg_match('/(?<!\w)'.preg_quote($name,'/').'(?!\w)/iu',$text));$entity=$insideName||(bool)preg_match('~'.$p['entity_suffix'].'~iu',$word)||in_array(self::norm($word),array_map([self::class,'norm'],array_merge($entities,$p['recognized_entities'])),true)||(bool)preg_match('~'.str_replace('{word}',preg_quote($word,'~'),$p['entity_context']).'~iu',$text);
  return ($w['field']??'')===$field&&($w['rule']??'')==='UNKNOWN_NAME'&&in_array($w['level']??'', $known?['known','warn']:['warn'],true)&&mb_strlen($word)>0&&mb_strlen($word)<=80&&preg_match('/^[^\W\d_]+$/uD',$word)&&!$entity&&preg_match('/(?<!\w)'.preg_quote($word,'/').'(?!\w)/u',$text)?'PASS':'WARNING_DENIED';
 }
 public static function scenarioText(string $kind,array $ids,string $text,bool $exploitation=false): string {
  try{self::scenario($kind,$ids);}catch(CDCA_C2_Error $e){return $e->getMessage();}
  $code=self::prose($text,'scenario','');if($code!=='PASS'){return $code;}
  if(preg_match('/\[|\]|\{\{|\b(?:CVE|CWE)-/i',$text)){return 'NUMERIC_IN_PROSE';}
  if(count(self::words($text))<80||count(self::words($text))>150){return 'SCENARIO_LENGTH';}
  if(!preg_match('/^Imagine\b/u',$text)){return 'SCENARIO_TEXT_UNSUPPORTED';}
  $p=self::data('scenario-policy');$t=self::norm($text);foreach($p['deny_patterns'] as $pat){if(preg_match('~'.$pat.'~u',$t)){return 'SCENARIO_CONSEQUENCE_DENIED';}}
  if(preg_match('~'.$p['observed_pattern'].'~u',$t)){if(!$exploitation){return 'SCENARIO_TEXT_UNSUPPORTED';}$t=preg_replace('~'.$p['observed_pattern'].'~u',' ',$t);}
  if(!preg_match('/\b(?:can|could)\b/u',$t)||preg_match('/\b(?:will|shall)\b/u',$t)){return 'SCENARIO_TEXT_UNSUPPORTED';}
  $found=[];foreach($p['effects'] as $id=>$pat){if($id==='read_site_data'&&$kind==='data_exposure'){continue;}if(preg_match('~'.$pat.'~u',$t)){$found[]=$id;$t=preg_replace('~'.$pat.'~u',' ',$t);}}
  if(array_diff($found,$ids)||array_diff($ids,$found)||array_diff($found,array_keys(self::data('attack-consequences')['types'][$kind]))){return 'SCENARIO_CONSEQUENCE_DENIED';}
  foreach($p['neutral_patterns'] as $pat){$t=preg_replace('~'.$pat.'~u',' ',$t);}preg_match_all('/\b(?:can|could)\s+([^.!?;]*)/u',$t,$clauses);foreach($clauses[1] as $clause){$clause=trim(preg_replace('/\b(?:and|also|then)\b/u',' ',$clause));if($clause!==''&&!array_filter($p['neutral_modals'],static fn($pattern)=>preg_match('~^(?:'.$pattern.')$~uD',$clause))){return 'SCENARIO_CONSEQUENCE_DENIED';}}if(preg_match('~'.$p['action_roots'].'~u',$t)){return 'SCENARIO_CONSEQUENCE_DENIED';}return 'PASS';
 }
 public static function maskQuoteLeads(string $masked,string $text,array $proof): string {
  preg_match_all('~"([^"\n]+)"|“([^”\n]+)”~u',$text,$hits,PREG_SET_ORDER|PREG_OFFSET_CAPTURE);
  foreach($hits as $hit){
   $quote=$hit[1][0]!==''?$hit[1][0]:$hit[2][0];
   if(!preg_match('~^(?:[Ff]irst|Your)(?=\s+\w)~u',$quote,$lead)
     || !array_filter($proof,static fn($f)=>str_contains($f??'',$quote))){continue;}
   $a=mb_strlen(substr($text,0,$hit[0][1]))+1;
   $n=strlen($lead[0]);
   $last=$a+mb_strlen($quote);
   $masked=mb_substr($masked,0,$a-1).str_repeat(' ',$n+1)
     .mb_substr($masked,$a+$n,$last-$a-$n).' '.mb_substr($masked,$last+1);
  }
  return $masked;
 }
 public static function confirmedExploitation(array $sources): bool {
  foreach($sources as $src){if(($src->content_truncated??null)!==false){continue;}if($src->role==='cisa_kev'){return true;}if(in_array($src->role,['vendor_advisory','cert_advisory'],true)){foreach($src->fragments as $fragment){foreach(preg_split('/[.!?]\s*/u',$fragment->text) as $sentence){if(preg_match('/\b(?:actively exploited|active exploitation|exploited in the wild)\b/i',$sentence)&&!preg_match('/\b(?:not|no|never|unconfirmed|unknown)\b/i',$sentence)){return true;}}}}}return false;
 }
 public static function citation(string $text,array $fragments,string $claim,string $role,?string $cvss=null): string {
  $roles=CDCA_C2_Story_Rules::claims();if(!in_array($role,$roles[$claim]??[],true)){return 'ATTRIBUTION_ROLE';}
  $p=self::data('story-policy');$joined=self::norm(implode(' ',$fragments));$t=self::norm(CDCA_C2_Story_Rules::withoutGloss(preg_replace('/\[[1-9][0-9]?\]|\{\{[a-z_]+\}\}/',' ',$text)));
  $joined=CDCA_C2_Story_Rules::withoutNames($joined);if(preg_match('/\bcritical\b/u',$t)&&!($role==='nvd'&&$cvss!==null&&(float)$cvss>=9)){return 'CITATION_UNSUPPORTED';}
  $anchors=CDCA_C2_Story_Rules::anchors($claim,$p['claim_anchors'][$claim]??[]);if($anchors&&!array_filter($anchors,static fn($a)=>str_contains($joined,$a))){return 'CITATION_UNSUPPORTED';}
  $t=CDCA_C2_Story_Rules::withoutAccess($t,$joined);$plain=CDCA_C2_Story_Rules::grammar();$stop=array_merge($p['stop_words'],$plain??[]);$own=static fn(string $x)=>$plain===null?$x:preg_replace("/['’]s$/u",'',$x);
  $same=CDCA_C2_Story_Rules::sameWords();$bag=static fn(string $z)=>array_values(array_unique(array_map(static fn($x)=>$same[$x]??$x,array_filter(array_map(static fn($x)=>$own(self::norm($x)),self::words($z)),static fn($x)=>!in_array($x,$stop,true)))));$a=$bag($t);$b=$bag($joined);
  if($a&&count(array_intersect($a,$b))*2<count($a)){return 'CITATION_UNSUPPORTED';}
  foreach(preg_split('/[.!?]\s*/u',$t) as $sentence){$terms=$bag($sentence);if(!$terms){continue;}$ok=false;foreach(CDCA_C2_Story_Rules::clauses(preg_split('/[.!?]\s*/u',$joined)) as $part){if(count(array_intersect($terms,$bag($part)))*2>=count($terms)&&(bool)preg_match('/\b(?:not|never|no)\b/u',$part)===(bool)preg_match('/\b(?:not|never|no)\b/u',$sentence)){$ok=true;break;}}if(!$ok){return 'CITATION_UNSUPPORTED';}}return 'PASS';
 }
 public static function admission(array $groups,bool $happened,bool $attack,bool $action): array {
  $reasons=[];if(count(array_unique($groups))<2){$reasons[]='INSUFFICIENT_INDEPENDENT_SOURCES';}foreach([[$happened,'NO_WHAT_HAPPENED'],[$attack,'NO_ATTACK_MECHANISM'],[$action,'NO_DOCUMENTED_ACTION']] as [$ok,$code]){if(!$ok){$reasons[]=$code;}}
  return ['decision'=>$reasons?'card':'article','reasons'=>$reasons?:['SUPPORTED_STORY'],'independent_groups'=>array_values(array_unique($groups))];
 }
 public static function plainTitle(string $text,array $facts): string {
  $text=preg_replace('/\[[1-9][0-9]?\]/','',$text);
  return trim(preg_replace_callback('/\{\{([a-z_]+)\}\}/',static function($m)use($facts){$v=$facts[$m[1]]??null;if(is_array($v)){return count(array_filter($v,'is_string'))===count($v)?implode(' · ',$v):'Version details';}return is_string($v)?$v:'';},$text));
 }
 public static function fields(stdClass $doc): array {
  $out=['/hook'=>['kind'=>'fact','text'=>$doc->hook]];if(property_exists($doc,'cover_line')){$out['/cover_line']=['kind'=>'fact','text'=>$doc->cover_line];}foreach(self::data('story-policy')['sections'] as $s){if($s==='what_this_means'&&!is_array($doc->{$s})){$out['/'.$s.'/text']=['kind'=>'scenario','text'=>$doc->{$s}->text];continue;}foreach($doc->{$s} as $i=>$v){$out['/'.$s.'/'.$i.'/text']=['kind'=>$v->kind,'text'=>$v->text];if(property_exists($v,'title')){$out['/'.$s.'/'.$i.'/title']=['kind'=>'explainer','text'=>$v->title];}}}
  foreach(['flaw_line','attack_result'] as $k){if(property_exists($doc,$k)){$out['/'.$k]=['kind'=>'explainer','text'=>$doc->{$k}];}}
  foreach(['hook','scene_lines'] as $k){foreach((array)$doc->cover->{$k} as $i=>$v){$out['/cover/'.$k.($k==='scene_lines'?'/'.$i:'')]=['kind'=>'explainer','text'=>$v];}}return $out;
 }
 public static function fieldEvidence(string $text,array $attrs,array $markers,array $sources): string {
  $rules=self::data('validation-rules');
  $visible=array_filter($attrs,static fn($a)=>in_array($a->marker,$markers,true));
  if(preg_match('/\bcritical\b/iu',$text)&&!array_filter($visible,static fn($a)=>$a->claim==='severity'&&($sources[$a->source_id]->role??'')==='nvd')){return 'CITATION_UNSUPPORTED';}
  $explicit=preg_match('~'.$rules['exploitation'].'~iu',$text);
  $wild='~'.$rules['wild'].'~iu';
  if(!$explicit&&!preg_match($wild,$text)){return 'PASS';}
  if(array_filter($visible,static fn($a)=>$a->claim==='exploitation')){return 'PASS';}
  if($explicit){return 'CITATION_UNSUPPORTED';}
  $sentences=static fn($t)=>array_map(static fn($v)=>trim(self::norm($v)),preg_split('/[.!?\r\n]/u',$t));
  $hits=array_values(array_filter($sentences(preg_replace('/\[[1-9][0-9]?\]/','',$text)),static fn($v)=>preg_match($wild,$v)));
  if(count($hits)!==1||!in_array($hits[0],$rules['vendor_renderings'],true)){return 'CITATION_UNSUPPORTED';}
  foreach($visible as $a){
   $src=$sources[$a->source_id]??null;
   if($a->claim!=='vulnerability_description'||($src->role??'')!=='vendor_advisory'||($src->content_truncated??null)!==false){continue;}
   foreach($src->fragments as $f){
    if(in_array($f->id,$a->fragment_ids,true)&&in_array($rules['vendor_statement'],$sentences($f->text),true)){return 'PASS';}
   }
  }
  return 'CITATION_UNSUPPORTED';
 }
 public static function validate(stdClass $r,stdClass $input,CDCA_C2_Facts $facts): void {
  $run=static fn()=>CDCA_C2_Story_Rules::run($input->evidence_snapshot,static fn()=>self::validateScoped($r,$input,$facts));if(($input->evidence_snapshot->facts_policy??null)==='c2-facts/14'&&($input->brief->schema??null)==='cyberdat-content-worker-brief/2.5'){CDCA_C2_Facts::groupScope($run);}else{$run();}
 }
 private static function validateScoped(stdClass $r,stdClass $input,CDCA_C2_Facts $facts):void {
  $facts=$facts->forStory();
  $doc=$r->document;$snap=$input->evidence_snapshot;$support=$snap->story_support;$policy=self::data('story-policy');
  if(property_exists($doc,'cover_line')){CDCA_C2_Error::need(is_string($doc->cover_line)&&mb_strlen($doc->cover_line)>0&&mb_strlen($doc->cover_line)<=self::data('validation-rules')['cover_line']['max_length'],'INVALID_SCHEMA');CDCA_C2_Error::need(preg_replace('/[ \t\r\n\v\f]+/','',$doc->cover_line) !== ''&&!preg_match('/[\r\n<>]|…|\.{3}/u',$doc->cover_line),'FIELD_TEXT_INVALID');}
  CDCA_C2_Error::need(is_array($doc->what_this_means)===CDCA_C2_Story_Rules::active(),'INVALID_SCHEMA');if(CDCA_C2_Story_Rules::active()){$scenes=array_keys(array_filter($doc->what_this_means,static fn($p)=>$p->kind==='scene'));if($scenes!==[0]){throw new CDCA_C2_Error('SCENARIO_TEXT_UNSUPPORTED','/what_this_means');}CDCA_C2_Story_Rules::sections($doc);}else{CDCA_C2_Error::need(!property_exists($doc,'flaw_line')&&!property_exists($doc,'attack_result')&&!array_filter($doc->how_attack_works,static fn($p)=>property_exists($p,'title')),'INVALID_SCHEMA');}$fields=self::fields($doc);$sources=[];$numbers=[];$total=0;
  $target=$snap->scope->target;
  CDCA_C2_Error::need($snap->topic->primary_cve===$target->cve&&$support->facts->cve===$target->cve&&$snap->topic->product===$support->product&&$support->product===CDCA_C2_Story_Derivation::product($target->vendor,$target->product),'TARGET_MISMATCH');
  CDCA_C2_Error::need($support->admission->decision==='article','ARTICLE_EVIDENCE_INSUFFICIENT');foreach($snap->sources as $s){$sources[$s->id]=$s;}
  foreach($doc->sources as $i=>$s){CDCA_C2_Error::need($s->number===$i+1&&!isset($numbers[$s->number])&&isset($sources[$s->source_id]),'CITATION_NUMBERING');$numbers[$s->number]=$s;CDCA_C2_Error::need(!array_diff($s->fragment_ids,array_map(static fn($f)=>$f->id,$sources[$s->source_id]->fragments)),'CITATION_UNKNOWN');}
  $terms=array_values(array_unique(array_merge($policy['common_terms'],$support->approved_terms)));$entities=$support->entity_names;$warnings=$r->warnings??[];$scanLedger=array_values(array_filter($snap->fact_ledger,static fn($f)=>$f->kind!=='name'||(bool)CDCA_C2_Story_Derivation::entities($f->aliases)));
  foreach($warnings as $w){$field=$w->field;CDCA_C2_Error::need(isset($fields[$field])&&self::warning((array)$w,$field,$fields[$field]['text'],$terms,$entities)==='PASS','WARNING_DENIED');}
  foreach($fields as $field=>$v){
   try{
    $text=$v['text'];if(in_array($field,['/hook','/cover_line'],true)){CDCA_C2_Error::need(!str_contains($text,'{{affected_table}}'),'FIELD_TEXT_INVALID');}$normalized=self::norm($text);foreach(self::data('validation-rules')['banned'] as $bad){CDCA_C2_Error::need(!str_contains($normalized,$bad),'STYLE_EMPTY_PHRASE');}$total+=(in_array($field,['/cover_line','/flaw_line','/attack_result'],true)||str_starts_with($field,'/cover/'))?0:count(self::words($text));$plain=$text;$identifierSpans=[];
    if($v['kind']==='fact'){
     foreach($scanLedger as $item){
      if(($item->name_type??null)!=='identifier'){continue;}
      $alias=$item->aliases[0];
      preg_match_all('~(?<![\w-])'.preg_quote($alias,'~').'(?![\w-]|\.\d)~u',$text,$hits,PREG_OFFSET_CAPTURE);
      foreach($hits[0] as [$literal,$offset]){
       $start=mb_strlen(substr($text,0,$offset));$end=$start+mb_strlen($literal);
       $identifierSpans[]=[$start,$end,'name',[$item->id]];
       $plain=mb_substr($plain,0,$start).str_repeat(' ',$end-$start).mb_substr($plain,$end);
      }
     }
    }
    if(CDCA_C2_Story_Rules::active()){
     // Profile rules: who says what, directive names, and the sentences built from frozen facts.
     $own=array_values(array_filter($doc->attributions,static fn($a)=>$a->field===$field));$code=CDCA_C2_Story_Rules::text($field,$v['kind'],$text,$own,$numbers,$sources,$snap);CDCA_C2_Error::need(in_array($code,['PASS','NOTICE'],true),$code);
     if($code==='NOTICE'){CDCA_C2_Error::need(!array_filter($doc->fact_bindings,static fn($b)=>$b->field===$field),'UNBOUND_FACT');continue;}
     $plain=CDCA_C2_Story_Rules::mask($plain,$own,$sources,$snap);
    }
    $told=CDCA_C2_Story_Rules::active()&&$v['kind']==='explainer'&&(str_starts_with($field,'/how_attack_works/')||in_array($field,['/flaw_line','/attack_result'],true));
    $code=self::prose($plain,$v['kind']==='scene'||$told?'scenario':$v['kind'],$support->product,$terms,$entities);CDCA_C2_Error::need($code==='PASS',$code);
    // Only cited guide delimiters may survive to the fact scanner.
    CDCA_C2_Unicode::assertText($v['kind']==='fact'?str_replace(['"','“','”'],' ',$text):$text);
    $masked=$plain;
    if($v['kind']==='scenario'){
     $scenario=$doc->what_this_means;CDCA_C2_Error::need(in_array($scenario->attack_type,$support->attack_types,true),'SCENARIO_CONSEQUENCE_DENIED');$trace=$r->provenance->scenario;
     if($trace->path==='template_fallback'){CDCA_C2_Error::need(count($trace->repair_failures)===2&&count(array_filter($r->provenance->calls,static fn($c)=>$c->stage==='repair'))===2&&self::scenario($scenario->attack_type,$scenario->consequence_ids)===$text,'SCENARIO_TEXT_UNSUPPORTED');}
     else{$scenarioMasked=$text;$scenarioMasked=preg_replace_callback('/(?<!\w)'.preg_quote($support->product,'/').'(?!\w)/iu',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$scenarioMasked);CDCA_C2_Error::need(!$facts->scan($scenarioMasked,[]),'EXPLAINER_FACT');$exploited=self::confirmedExploitation($sources);$code=self::scenarioText($scenario->attack_type,$scenario->consequence_ids,$text,$exploited);CDCA_C2_Error::need($code==='PASS',$code);}
     CDCA_C2_Error::need(count(self::words($text))>=80&&count(self::words($text))<=150,'SCENARIO_LENGTH');continue;
    }
    if($v['kind']==='scene'||$told){
     CDCA_C2_Error::need(!$told||!array_filter($doc->attributions,static fn($a)=>$a->field===$field),'EXPLAINER_FACT');
     CDCA_C2_Error::need(!preg_match('/\[|\]|\{\{|\b(?:CVE|CWE)-/iu',$text),'NUMERIC_IN_PROSE');$masked=preg_replace_callback('/(?<!\w)'.preg_quote($support->product,'/').'(?!\w)/iu',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$plain);
     foreach($warnings as $w){if($w->field===$field){$masked=preg_replace_callback('/(?<!\w)'.preg_quote($w->word,'/').'(?!\w)/u',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$masked);}}
     $facts->scan($masked,array_values(array_filter($scanLedger,static fn($f)=>$f->kind==='name')));$code=str_ends_with($field,'/title')?'PASS':($told?CDCA_C2_Story_Rules::explained($text,$snap):CDCA_C2_Story_Rules::scene($text,$snap));CDCA_C2_Error::need($code==='PASS',$code);continue;/* A title is compared with its card (cards()). */
    }
    foreach($warnings as $w){if($w->field===$field){$masked=preg_replace_callback('/(?<!\w)'.preg_quote($w->word,'/').'(?!\w)/u',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$masked);}}
    if($v['kind']==='explainer'){
     $masked=preg_replace_callback('/(?<!\w)'.preg_quote($support->product,'/').'(?!\w)/iu',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$masked);
     CDCA_C2_Error::need(!array_filter($doc->attributions,static fn($a)=>$a->field===$field),'EXPLAINER_FACT');CDCA_C2_Error::need(!$facts->scan($masked,[]),'EXPLAINER_FACT');continue;
    }
    preg_match_all('/\{\{([a-z_]+)\}\}/',$text,$slots);
    foreach($slots[1] as $slot){$value=$support->facts->{$slot}??null;CDCA_C2_Error::need($value!==null&&$value!==[]&&$value!=='','FACT_NOT_IN_EVIDENCE');$proofs=[];foreach($support->fact_origins->{$slot}??[] as $origin){$ok=false;foreach($doc->attributions as $a){if($a->field===$field&&$a->source_id===$origin->source_id&&!array_diff($origin->fragment_ids,$a->fragment_ids)&&in_array($sources[$origin->source_id]->role,CDCA_C2_Story_Rules::placeholderFields($policy['placeholder_fields'])[$slot],true)&&in_array($a->claim,$policy['placeholder_claims'][$slot],true)){$ok=true;}}$proofs[]=$ok;}CDCA_C2_Error::need($proofs&&(is_array($value)?!in_array(false,$proofs,true):in_array(true,$proofs,true)),'UNBOUND_FACT');}
    preg_match_all('/\[([1-9][0-9]?)\]/',$text,$markers);$attrs=array_values(array_filter($doc->attributions,static fn($a)=>$a->field===$field));
    CDCA_C2_Error::need($markers[1]&&$attrs,'ATTRIBUTION_MISSING');foreach($markers[1] as $n){CDCA_C2_Error::need(isset($numbers[(int)$n])&&(bool)array_filter($attrs,static fn($a)=>$a->marker===(int)$n),'CITATION_UNBOUND');}
    $code=self::fieldEvidence($text,$attrs,array_map('intval',$markers[1]),$sources);
    CDCA_C2_Error::need($code==='PASS',$code);
    if(str_starts_with($field,'/what_to_do/')){foreach($attrs as $a){CDCA_C2_Error::need(in_array($a->claim,['fix','workaround','how_to_check'],true),'ATTRIBUTION_ROLE');}}
    if(str_starts_with($field,'/unknowns/')){CDCA_C2_Error::need((bool)preg_match('/^(?:the )?sources do not say\b/iu',$text),'STYLE_UNKNOWN_WORLD_ASSERTION');foreach($attrs as $a){CDCA_C2_Error::need($a->claim==='source_limit','ATTRIBUTION_ROLE');CDCA_C2_Error::need((bool)array_filter($support->omissions,static fn($u)=>$u->id===$a->support_id&&in_array($a->source_id,$u->sources_reviewed,true)&&in_array($support->facts->{$u->fact_key}??null,[null,'',[],false,0],true)&&preg_match('~'.CDCA_C2_Story_Rules::omissionTopics()[$u->fact_key].'~iu',$text)),'SUPPORT_UNKNOWN');}}
    if(str_starts_with($field,'/how_attack_works/')){CDCA_C2_Error::need((bool)array_filter($attrs,static fn($a)=>$a->claim==='attack_mechanism'),'ATTRIBUTION_MISSING');}
    foreach($attrs as $a){$src=$sources[$a->source_id]??null;$selected=$numbers[$a->marker]??null;CDCA_C2_Error::need($src&&$selected&&$selected->source_id===$a->source_id&&!array_diff($a->fragment_ids,$selected->fragment_ids),'CITATION_UNKNOWN');$fragments=[];foreach($src->fragments as $fragment){if(in_array($fragment->id,$a->fragment_ids,true)){$fragments[]=$fragment->text;}}
     if(in_array($a->marker,array_map('intval',$markers[1]),true)){
      $masked=self::maskQuoteLeads($masked,$text,array_merge([$src->title??''],$fragments));
     }
     if($src->role==='cyberdat_context'){
      CDCA_C2_Error::need(str_starts_with($field,'/what_to_do/')&&$a->claim==='how_to_check'&&in_array($a->marker,array_map('intval',$markers[1]),true)&&!str_contains($text,'{{'),'ATTRIBUTION_ROLE');
      foreach($a->fragment_ids as $fid){CDCA_C2_Error::need(in_array($src->context_provenance->field_map->{$fid}??null,$policy['context_checks'],true),'ATTRIBUTION_ROLE');}
      $check=trim(preg_replace('/\[\d+\]/','',$text)," .\n\t");
      CDCA_C2_Error::need($check!==''&&(bool)array_filter($fragments,static fn($f)=>str_contains(self::norm($f),self::norm($check))),'CITATION_UNSUPPORTED');
     }
     if(str_starts_with($field,'/unknowns/')){continue;}if(CDCA_C2_Story_Rules::active()){CDCA_C2_Error::need(CDCA_C2_Story_Rules::bound($support,$a,$src),'CITATION_UNSUPPORTED');}elseif($a->claim==='attack_mechanism'){CDCA_C2_Error::need(CDCA_C2_Story_Derivation::mechanism($src->role,$src->content_truncated,implode(' ',$fragments)),'CITATION_UNSUPPORTED');}
     $cvss=is_string($support->facts->cvss??null)?$support->facts->cvss:null;$c=self::citation($text,$fragments,$a->claim,$src->role,$cvss);if($c!=='PASS'){throw new CDCA_C2_Error($c,$field,$a->claim,$src->role);}
    }
    $masked=preg_replace_callback('/\[[1-9][0-9]?\]|\{\{[a-z_]+\}\}/',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$masked);
    CDCA_C2_Error::need(!preg_match('/["“”]/u',$masked),'ACTIVE_CONTENT');
    $spans=array_merge($facts->scan($masked,$scanLedger),$identifierSpans);$bindings=array_values(array_filter($doc->fact_bindings,static fn($b)=>$b->field===$field));CDCA_C2_Error::need(count($spans)===count($bindings),'UNBOUND_FACT');
    foreach($spans as [$start,$end,$kind,$ids]){CDCA_C2_Error::need(count(array_filter($bindings,static fn($b)=>$b->start===$start&&$b->end===$end&&in_array($b->fact_id,$ids,true)))===1,'UNBOUND_FACT');}
    foreach($bindings as $binding){$fact=null;foreach($snap->fact_ledger as $f){if($f->id===$binding->fact_id){$fact=$f;break;}}$loc=$fact->locations[$binding->location_index]??null;CDCA_C2_Error::need($loc!==null,'UNBOUND_FACT');$src=$sources[$loc->source_id]??null;
     CDCA_C2_Error::need($src && preg_match('~^/sources/([0-9]+)/(?:fragments/([0-9]+)/text|vendor_bulletin/advisory_id)$~D',$loc->pointer,$m)
       && ($snap->sources[(int)$m[1]]??null)===$src,'UNBOUND_FACT');
     $identifier=($fact->name_type??null)==='identifier';
     $cited=static fn($f)=>(bool)array_filter($attrs,static fn($a)=>$a->source_id===$src->id&&in_array($f->id,$a->fragment_ids,true));
     $term=mb_substr($text,$binding->start,$binding->end-$binding->start);
     if(!isset($m[2])){
      CDCA_C2_Error::need($identifier&&$src->role==='vendor_advisory'&&strtoupper($src->vendor_bulletin->advisory_id??'')===$term,'UNBOUND_FACT');
      CDCA_C2_Error::need((bool)array_filter($src->fragments,static fn($f)=>$cited($f)&&$snap->scope->target->cve!==null&&preg_match('~(?<![\w-])'.preg_quote($snap->scope->target->cve,'~').'(?![\w-])~iu',$f->text)),'UNBOUND_FACT');
      continue;
     }
     $fragment=$src->fragments[(int)$m[2]]??null;
     CDCA_C2_Error::need($fragment&&$loc->start>=0&&$loc->end>$loc->start&&$loc->end<=mb_strlen($fragment->text),'UNBOUND_FACT');
     $literal=mb_substr($fragment->text,$loc->start,$loc->end-$loc->start);
     // A name identifies an entity in the snapshot. Claims still require their own cited evidence.
     if($identifier||$fact->kind!=='name'){CDCA_C2_Error::need($cited($fragment)&&(!$identifier||$literal===$term),'UNBOUND_FACT');}
     try{$canonical=CDCA_C2_Facts::canonical($fact->kind,$literal);}
     catch(CDCA_C2_Error $error){throw new CDCA_C2_Error('UNBOUND_FACT');}
     CDCA_C2_Error::need($canonical===$fact->canonical,'UNBOUND_FACT');
    }

   }catch(CDCA_C2_Error $e){if($e->field!==null){throw $e;}throw new CDCA_C2_Error($e->getMessage(),$field);}
  }
  foreach($doc->attributions as $a){CDCA_C2_Error::need(isset($fields[$a->field])&&$fields[$a->field]['kind']==='fact','ATTRIBUTION_FIELD');}
  foreach($doc->fact_bindings as $b){CDCA_C2_Error::need(isset($fields[$b->field])&&$fields[$b->field]['kind']==='fact','UNBOUND_FACT');}
  if(CDCA_C2_Story_Rules::active()&&($gap=CDCA_C2_Story_Rules::gap($doc,$snap))!==null){throw new CDCA_C2_Error($gap,'/what_to_do');}
  if(CDCA_C2_Story_Rules::active()){CDCA_C2_Story_Rules::cards($doc,$snap);}
  if($support->facts->fixed_versions&&!array_filter($doc->what_to_do,static fn($p)=>str_contains($p->text,'{{fixed_versions}}')||str_contains($p->text,'{{affected_table}}'))){throw new CDCA_C2_Error('FIX_VERSIONS_MISSING','/what_to_do');}
  $names=array_merge([$support->product],$policy['product_aliases'][$support->product]??[]);
  foreach(['/hook'=>$doc->hook,'/cover/hook'=>$doc->cover->hook] as $path=>$hook){
   if($path==='/cover/hook'&&CDCA_C2_Story_Rules::active()){$names[]=CDCA_C2_Story_Rules::coverName($support->product);}
   if(!array_filter($names,static fn($name)=>preg_match('~(?<!\w)'.preg_quote($name,'~').'(?!\w)~iu',$hook))){throw new CDCA_C2_Error('STYLE_HEADLINE',$path);}
  }
  $title=self::plainTitle($doc->hook,(array)$support->facts);CDCA_C2_Error::need(mb_strlen($title,'UTF-8')>0&&mb_strlen($title,'UTF-8')<=110,'STYLE_HEADLINE');
  if(property_exists($doc,'cover_line')){$visible=self::plainTitle($doc->cover_line,(array)$support->facts);CDCA_C2_Error::need(mb_strlen($visible)>0&&mb_strlen($visible)<=self::data('validation-rules')['cover_line']['max_length'],'FIELD_TEXT_INVALID');}
  [$low,$high]=CDCA_C2_Story_Rules::wordCount($policy['word_count'],$doc);CDCA_C2_Error::need($total>=$low&&$total<=$high,'STORY_LENGTH');
 }
}
