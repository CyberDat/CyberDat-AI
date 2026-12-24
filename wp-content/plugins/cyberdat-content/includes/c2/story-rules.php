<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
/** c2-story-derivation/2 (v2.5/story-rules.json): which passages prove a story, without a phrase list. Snapshots without the marker keep /1. */
final class CDCA_C2_Story_Rules {
 private static ?array $active=null;
 public static function data():array {static $d=null;if($d===null){$root=dirname(__DIR__,2).'/resources/c2/group/';$m=json_decode(file_get_contents($root.'manifest.json'),true,32,JSON_THROW_ON_ERROR);$sha=array_column($m['files'],'sha256','path')['story-rules.json']??'';CDCA_C2_Error::need(is_file($root.'story-rules.json')&&!is_link($root.'story-rules.json')&&hash_equals($sha,hash_file('sha256',$root.'story-rules.json')),'CAPACITY_UNAVAILABLE');$d=json_decode(file_get_contents($root.'story-rules.json'),true,32,JSON_THROW_ON_ERROR);}return $d;}
 public static function applies(stdClass $snapshot):bool {if(!property_exists($snapshot,'derivation_policy')){return false;}CDCA_C2_Error::need($snapshot->derivation_policy===self::data()['policy'],'UNSUPPORTED_PROTOCOL');return true;}
 public static function run(stdClass $snapshot,callable $f):mixed {$old=self::$active;self::$active=self::applies($snapshot)?self::data():null;try{return $f();}finally{self::$active=$old;}}
 public static function active():bool {return self::$active!==null;}
 private static function add(array $table,array $more):array {foreach($more as $k=>$v){$table[$k]=array_values(array_unique(array_merge($table[$k]??[],$v)));}return $table;}
 public static function claims():array {$c=CDCA_C2_Story::data('attribution-roles')['claims'];return self::$active===null?$c:self::add($c,self::$active['claims_added']);}
 public static function placeholderFields(array $fields):array {return self::$active===null?$fields:self::add($fields,self::$active['placeholder_roles_added']);}
 public static function anchors(string $claim,array $anchors):array {return self::$active!==null&&in_array($claim,self::$active['anchor_free_claims'],true)?[]:$anchors;}
 public static function omissionTopics():array {$t=CDCA_C2_Story::data('derivation-policy')['omission_topics'];return self::$active===null?$t:array_merge($t,self::$active['omission_topics_added']);}
 /** attack_mechanism cites a frozen description passage, a fix from CISA KEV its required action; a placeholder may add its own fragment. */
 public static function bound(stdClass $support,stdClass $a,stdClass $src):bool {
  $inside=static function(array $origins)use($a,$src):bool {$ids=[];foreach($origins as $o){if($o->source_id===$src->id){$ids=array_merge($ids,$o->fragment_ids);}}return (bool)array_intersect($a->fragment_ids,$ids);};
  if($a->claim==='attack_mechanism'){return $inside($support->mechanism_origins);}return $a->claim==='fix'&&$src->role==='cisa_kev'?$inside($support->action_origins):true;
 }
 public static function sentences(string $text):array {return array_values(array_filter(preg_split('/[.!?](?:\s+|$)|\n/u',$text),static fn($x)=>count(CDCA_C2_Story::words($x))>=3&&!preg_match('/^\s*note\b/iu',$x)));}
 private static function origins(stdClass $s,string $group,callable $admit):array {
  $sources=[];foreach($s->sources as $src){$sources[$src->id]=$src;}$out=[];
  foreach($s->article_support->{$group} as $u){$src=$sources[$u->source_id]??null;CDCA_C2_Error::need($src!==null&&$src->content_truncated===false,'ATTRIBUTION_ROLE');foreach($src->fragments as $f){if(in_array($f->id,$u->fragment_ids,true)){$admit($src,$f);$o=['source_id'=>$src->id,'fragment_ids'=>[$f->id]];if(!in_array($o,$out,true)){$out[]=$o;}}}}return $out;
 }
 public static function mechanismOrigins(stdClass $s):array {
  $roles=CDCA_C2_Story::data('derivation-policy')['mechanism_roles'];return self::origins($s,'attack_step_support',static function($src,$f)use($roles){CDCA_C2_Error::need(in_array($src->role,$roles,true),'ATTRIBUTION_ROLE');CDCA_C2_Error::need(mb_strlen($f->text)>=self::data()['description_min_length'],'EVIDENCE_INSUFFICIENT');});
 }
 public static function actionOrigins(stdClass $s):array {
  return self::origins($s,'action_support',static fn($src,$f)=>CDCA_C2_Error::need($src->role==='vendor_advisory'||($src->role==='cisa_kev'&&str_contains($f->locator,self::data()['kev_action_locator'])),'ATTRIBUTION_ROLE'));
 }
 /** The vendor says what the flaw is and nothing more: the description passages hold one sentence. */
 public static function undisclosed(stdClass $s,array $origins):bool {
  $seen=[];foreach($origins as $o){foreach($s->sources as $src){if($src->id!==$o['source_id']){continue;}foreach($src->fragments as $f){if(in_array($f->id,$o['fragment_ids'],true)){foreach(self::sentences($f->text) as $x){$seen[CDCA_C2_Story::norm(trim(preg_replace('/\s+/u',' ',$x)))]=true;}}}}}return count($seen)<=self::data()['attack_details']['undisclosed_max_sentences'];
 }
 /** What the sources leave open is said, not skipped. */
 public static function document(stdClass $doc,stdClass $s):void {
  if(!self::applies($s)){return;}foreach($s->story_support->omissions as $u){if(!in_array($u->fact_key,self::data()['required_unknowns'],true)){continue;}CDCA_C2_Error::need((bool)array_filter($doc->attributions,static fn($a)=>str_starts_with($a->field,'/unknowns/')&&($a->support_id??null)===$u->id),'SUPPORT_UNKNOWN');}
 }
}
