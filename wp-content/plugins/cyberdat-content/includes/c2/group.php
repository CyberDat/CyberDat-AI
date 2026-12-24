<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
require_once __DIR__.'/group-facts.php';require_once __DIR__.'/identity-policy.php';require_once __DIR__.'/http-codec.php';
/** Bulletin grouping is a separately negotiated profile. Old workers can never claim it. */
final class CDCA_C2_Group {
 public static function legacy(stdClass $input):stdClass {
  $copy=unserialize(serialize($input));$s=$copy->evidence_snapshot;$s->schema='cyberdat-content-evidence/2.4';$s->facts_policy='c2-facts/12';unset($s->bulletin_group);$copy->brief->schema='cyberdat-content-worker-brief/2.4';$copy->brief->document_revision='5';unset($copy->brief->covered_cves);$copy->evidence_sha256=CDCA_C2_JSON::hash($s);return $copy;
 }
 public static function validate(stdClass $input):void {CDCA_C2_Facts::groupScope(static function()use($input){self::metadata($input);CDCA_C2_Story_Input::validate(self::legacy($input));});}
 public static function metadata(stdClass $input):void {
  CDCA_C2_Group_Facts::validate($input);
  CDCA_C2_Error::need($input->brief->schema==='cyberdat-content-worker-brief/2.5'&&$input->brief->document_revision==='6'&&$input->evidence_snapshot->facts_policy==='c2-facts/14','UNSUPPORTED_PROTOCOL');$s=$input->evidence_snapshot;$g=$s->bulletin_group;$cves=$g->cves;$sorted=$cves;sort($sorted,SORT_STRING);
  CDCA_C2_Error::need($cves===$sorted&&count(array_unique($cves))===count($cves)&&count($cves)>=1&&count($cves)<=8&&$input->brief->covered_cves===$cves&&$s->scope->target->cve===$cves[0],'TARGET_MISMATCH');
  $key=hash('sha256',CDCA_C2_Identity_Policy::norm($s->scope->target->vendor)."\0".CDCA_C2_Identity_Policy::norm($s->scope->target->product));CDCA_C2_Error::need($g->product_sha256===$key&&hash_equals(hash('sha256',$g->bulletin_url."\0".$key),$g->bulletin_group_sha256),'TARGET_MISMATCH');
  $family=isset($g->product_family)?CDCA_C2_Identity_Policy::native($g->product_family):null;if($family!==null){CDCA_C2_Error::need(CDCA_C2_Identity_Policy::familyMembers($family['literal'])===$family['members']&&in_array($s->scope->target->product,[$family['literal'],CDCA_C2_Identity_Policy::displayProduct($family['literal']),CDCA_C2_Identity_Policy::familyName($family['members'])],true),'TARGET_MISMATCH');}$members=[];$ids=[];
  foreach($g->members as $m){CDCA_C2_Error::need(!isset($ids[$m->research_id])&&in_array($m->cve,$cves,true),'TARGET_MISMATCH');$ids[$m->research_id]=true;$members[]=$m->cve;}sort($members,SORT_STRING);$members=array_values(array_unique($members));CDCA_C2_Error::need($members===$cves,'TARGET_MISMATCH');
  $by=[];foreach($s->sources as $src){if(isset($src->transport_provenance)){CDCA_C2_Error::need(CDCA_C2_HTTP_Codec::provenance(CDCA_C2_Identity_Policy::native($src->transport_provenance))&&$src->transport_provenance->final_url===$src->url&&$src->transport_provenance->wire_sha256===$src->content_sha256,'SOURCE_ORIGIN_INVALID');}$by[$src->id]=$src;foreach($src->fragments as $f){CDCA_C2_Error::need(!array_diff(CDCA_C2_Scope::cves($f->text),$cves),'TARGET_MISMATCH');}}
  $verified=[];foreach($g->verified_pairs as $pair){$src=$by[$pair->source_id]??null;CDCA_C2_Error::need($src&&$src->role==='vendor_advisory'&&$src->content_truncated===false&&$src->url===$g->bulletin_url&&($src->vendor_bulletin->response_sha256??'')===$g->bulletin_sha256&&$pair->product_sha256===$key&&in_array($pair->cve,$cves,true),'SOURCE_ORIGIN_INVALID');$ok=false;
   foreach($src->fragments as $f){if(in_array($f->id,$pair->fragment_ids,true)&&in_array($pair->cve,CDCA_C2_Scope::cves($f->text),true)&&CDCA_C2_Identity_Policy::namesProduct($f->text,$s->scope->target->product,$family)){$ok=true;}}
   CDCA_C2_Error::need($ok&&!isset($verified[$pair->cve]),'SOURCE_ORIGIN_INVALID');$verified[$pair->cve]=true;
  }$actual=array_keys($verified);sort($actual);CDCA_C2_Error::need($actual===$cves,'SOURCE_ORIGIN_INVALID');
 }
 public static function document(stdClass $result,stdClass $input):void {CDCA_C2_Error::need($result->document->schema==='cyberdat-content-document/6'&&$result->document->covered_cves===$input->brief->covered_cves,'TARGET_MISMATCH');}
 public static function build(array $job,array $legacy,CDCA_C2_Config $config,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,string $id,int $now,array $annotations):stdClass {
  return CDCA_C2_Facts::groupScope(static fn()=>self::buildScoped($job,$legacy,$config,$schema,$facts,$id,$now,$annotations));
 }
 private static function buildScoped(array $job,array $legacy,CDCA_C2_Config $config,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,string $id,int $now,array $annotations):stdClass {
  CDCA_C2_Error::need(isset($legacy['c2_group']),'TARGET_MISMATCH');$in=CDCA_C2_Story_Input::build($job,$legacy,$config,CDCA_C2_Schema::story(),$facts,$id,$now,$annotations);$s=$in->evidence_snapshot;$g=$legacy['c2_group'];$pairs=[];
  foreach($g['cves'] as $cve){$found=null;foreach($s->sources as $src){if($src->role!=='vendor_advisory'||$src->url!==$g['bulletin_url']){continue;}foreach($src->fragments as $f){if(in_array($cve,CDCA_C2_Scope::cves($f->text),true)&&CDCA_C2_Identity_Policy::namesProduct($f->text,$s->scope->target->product,$g['product_family']??null)){$found=['cve'=>$cve,'product_sha256'=>$g['product_sha256'],'source_id'=>$src->id,'fragment_ids'=>[$f->id]];$g['bulletin_sha256']=$src->vendor_bulletin->response_sha256;break 2;}}}CDCA_C2_Error::need($found!==null,'SOURCE_ORIGIN_INVALID');$pairs[]=$found;}
  $g['verified_pairs']=$pairs;foreach($s->sources as $index=>$src){$transport=$legacy['evidence']['sources'][$index]['transport_provenance']??null;if(is_array($transport)){$src->transport_provenance=CDCA_C2_JSON::object($transport);}if(isset($src->vendor_bulletin)){$src->vendor_bulletin->domain_policy_revision=CDCA_C2_Story::data('source-domains')['policy'];}if(isset($src->retrieval_provenance)){$src->retrieval_provenance->domain_policy_revision=CDCA_C2_Story::data('source-domains')['policy'];}}$s->story_support=CDCA_C2_Story_Input::support($s,$s->story_support->approved_terms);$s->admission=clone $s->story_support->admission;$in->brief->admission=clone $s->admission;$s->bulletin_group=CDCA_C2_JSON::object($g);$s->schema='cyberdat-content-evidence/2.5';$s->facts_policy='c2-facts/14';$in->brief->schema='cyberdat-content-worker-brief/2.5';$in->brief->document_revision='6';$in->brief->covered_cves=$g['cves'];$in->evidence_sha256=CDCA_C2_JSON::hash($s);$schema->validate('snapshot.schema.json',$s);self::validate($in);return $in;
 }
}
