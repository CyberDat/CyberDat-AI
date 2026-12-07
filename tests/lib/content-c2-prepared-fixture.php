<?php
/** Explicit scoped projection fixture, not a bypass in application code.
 * Tests of name union/normalization operate AFTER selection. Metadata assertions
 * now use explicitly selected literal metadata fragments, never implicit title authority.
 * End-to-end scope/gate tests separately call the real prepare() method.
 */
function c2_prepared_fixture(array $legacy,array $annotations): array {
 $original=$legacy['evidence']['fragments'];$out=[];
 foreach($legacy['evidence']['sources'] as $i=>$source){
  $out[]=['source_id'=>$source['id'],'text'=>$source['title'],'evidence_type'=>'official_excerpt','locator'=>'explicitly reviewed synthetic title fragment','verification_status'=>'human_reviewed'];
  foreach($original as $f){if($f['source_id']===$source['id']){$out[]=$f;}}
 }
 foreach($annotations as &$a){if(preg_match('~^/sources/([0-9]+)/title$~D',$a['pointer'],$m)){$a['pointer']='/sources/'.$m[1].'/fragments/0/text';}
  elseif(preg_match('~^/sources/([0-9]+)/fragments/([0-9]+)/text$~D',$a['pointer'],$m)){$a['pointer']='/sources/'.$m[1].'/fragments/'.((int)$m[2]+1).'/text';}}
 unset($a);$legacy['evidence']['fragments']=$out;
 foreach($legacy['evidence']['sources'] as $i=>$source){foreach($annotations as &$a){if($a['pointer']==='/sources/'.$i.'/publisher'){$index=count(array_filter($legacy['evidence']['fragments'],static fn($f)=>$f['source_id']===$source['id']));$a['pointer']='/sources/'.$i.'/fragments/'.$index.'/text';$legacy['evidence']['fragments'][]=['source_id'=>$source['id'],'text'=>$source['publisher'],'evidence_type'=>'official_excerpt','locator'=>'explicitly reviewed synthetic publisher fragment','verification_status'=>'human_reviewed'];}}unset($a);}
 $legacy['c2_scope']=['target'=>['cve'=>'CVE-2026-12345','product'=>'VectorGate','vendor'=>'Northstar Labs'],'audit_sha256'=>str_repeat('a',64),'reference_links'=>[],'annotations'=>$annotations];
 return [$legacy,$annotations];
}
