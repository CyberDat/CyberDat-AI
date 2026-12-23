<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
/** Deterministic projection of frozen official fragments. No network or model inference. */
final class CDCA_C2_Group_Facts {
 public const PROFILE='group_cve_facts';
 public static function derive(stdClass $in):array {
  $s=$in->evidence_snapshot;$g=$s->bulletin_group;$rows=[];$by=[];foreach($s->sources as $src){$by[$src->id]=$src;}
  $ref=static fn($src,$f)=>['source_id'=>$src->id,'fragment_ids'=>[$f->id],'locator'=>$f->locator,'url'=>$src->url,'content_sha256'=>$src->content_sha256];
  foreach($in->brief->covered_cves as $cve){
   $item=['cve_id'=>$cve,'cwe'=>null,'cvss'=>['score'=>null,'vector'=>null,'source'=>null],'affected_versions'=>null,'fixed_version'=>null,'kev'=>['listed'=>null,'date'=>null],'sources'=>['cve_id'=>[],'cwe'=>[],'cvss'=>[],'affected_versions'=>[],'fixed_version'=>[],'kev'=>[]]];$cwes=[];$scores=[];$vectors=[];$dates=[];
   foreach($s->sources as $src){
    if(!in_array($src->role,['nvd','cisa_kev'],true)||$src->content_truncated!==false||!preg_match('~(?<![A-Z0-9-])'.preg_quote($cve,'~').'(?![A-Z0-9-])~i',$src->url)){continue;}
    foreach($src->fragments as $f){$loc=$f->locator;$text=$f->text;$origin=$ref($src,$f);
     if($src->role==='nvd'&&str_contains($loc,'/cwe/')&&preg_match('/^CWE-[0-9]+$/D',$text)){$cwes[$text]=true;$item['sources']['cwe'][]=$origin;}
     if($src->role==='nvd'&&str_contains($loc,'/cvss/score')&&preg_match('/^CVSS (10(?:\.0)?|[0-9](?:\.[0-9])?)$/D',$text,$m)){$scores[$m[1]]=['value'=>$m[1],'source'=>$origin];}
     if($src->role==='nvd'&&str_contains($loc,'/cvss/vector')&&preg_match('~^CVSS:[234]\.[01]/[A-Z0-9:/.-]+$~D',$text)){$vectors[$text]=$origin;}
     if($src->role==='cisa_kev'&&str_contains($loc,'cisa_original.dateAdded#cp=')&&preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/D',$text)){$dates[$text]=$origin;}
    }
   }
   if($cwes){$item['cwe']=array_keys($cwes);sort($item['cwe'],SORT_STRING);}
   if(count($scores)===1){$v=array_values($scores)[0];$item['cvss']['score']=$v['value'];$item['cvss']['source']=$v['source'];$item['sources']['cvss'][]=$v['source'];}
   if(count($vectors)===1){$item['cvss']['vector']=array_key_first($vectors);$item['sources']['cvss'][]=array_values($vectors)[0];}
   if(count($dates)===1){$item['kev']=['listed'=>true,'date'=>array_key_first($dates)];$item['sources']['kev'][]=array_values($dates)[0];}
   foreach($g->verified_pairs as $pair){if($pair->cve!==$cve){continue;}$src=$by[$pair->source_id];foreach($src->fragments as $f){if(in_array($f->id,$pair->fragment_ids,true)){$item['sources']['cve_id'][]=$ref($src,$f);}}}
   $affected=[];$fixed=[];
   foreach($s->article_support->affected_rows as $row){$src=$by[$row->source_id]??null;if(!$src||$src->role!=='vendor_advisory'||$src->url!==$g->bulletin_url||$src->content_truncated!==false||$row->component!==$s->scope->target->product){continue;}
    $text='';$origins=[];foreach($src->fragments as $f){if(in_array($f->id,$row->fragment_ids,true)){$text.=' '.$f->text;$origins[]=$ref($src,$f);}}
    $mentioned=CDCA_C2_Scope::cves($text);if($mentioned&&!in_array($cve,$mentioned,true)){continue;}
    if(!$origins||!str_contains($text,$row->component)||!str_contains($text,$row->vulnerable)||!str_contains($text,$row->fixed)){continue;}
    $affected[]=['component'=>$row->component,'vulnerable'=>$row->vulnerable,'fixed'=>$row->fixed!==''?$row->fixed:null,'source'=>$origins];$item['sources']['affected_versions']=array_merge($item['sources']['affected_versions'],$origins);
    if($row->fixed!==''){$fixed[$row->fixed]=true;$item['sources']['fixed_version']=array_merge($item['sources']['fixed_version'],$origins);}
   }
   if($affected){$item['affected_versions']=$affected;}if(count($fixed)===1){$item['fixed_version']=array_key_first($fixed);}else{$item['sources']['fixed_version']=[];}
   $rows[]=$item;
  }
  $scopes=[];foreach($rows as $item){$values=array_unique(array_column($item['affected_versions']??[],'vulnerable'));$scopes[]=count($values)===1?array_values($values)[0]:null;}
  $scope=$scopes&&!in_array(null,$scopes,true)&&count(array_unique($scopes))===1?$scopes[0]:null;
  return ['per_cve_facts'=>$rows,'group_headline_facts'=>['cve_count'=>count($rows),'products'=>[$s->scope->target->product],'version_scope'=>$scope,'sources'=>['cve_count'=>$g->verified_pairs,'products'=>$g->verified_pairs,'version_scope'=>$scope!==null?array_merge(...array_column(array_column($rows,'sources'),'affected_versions')):[]]]];
 }
 public static function extend(stdClass $input):stdClass {$out=unserialize(serialize($input));$derived=CDCA_C2_JSON::object(self::derive($input));foreach(get_object_vars($derived) as $key=>$value){$out->brief->$key=$value;}return $out;}
 public static function validate(stdClass $input):void {if(!isset($input->brief->per_cve_facts)&&!isset($input->brief->group_headline_facts)){return;}$base=unserialize(serialize($input));unset($base->brief->per_cve_facts,$base->brief->group_headline_facts);CDCA_C2_Error::need(CDCA_C2_JSON::canonical(self::extend($base))===CDCA_C2_JSON::canonical($input),'INPUT_CHANGED');}
}
