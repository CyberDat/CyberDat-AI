<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

/** C2 selection only: never changes Research or trusts worker-supplied scope. */
final class CDCA_C2_Scope {
    private static function need(bool $ok): void {CDCA_C2_Error::need($ok,'EVIDENCE_INSUFFICIENT');}
    public static function cves(string $text): array {
        preg_match_all('/(?<![\p{L}\p{M}\p{N}_])CVE-[0-9]{4}-[0-9]{4,}(?![\p{L}\p{M}\p{N}_])/iu',$text,$m);
        return array_values(array_unique(array_map('strtoupper',$m[0])));
    }
    /** Exact decision-table API shared with the documented synthetic vectors. */
    public static function select(array $v): array {
        $accepted=[];$excluded=[];$facts=[];$locations=[];$allowed=$v['group_cves']??[$v['target']];
        foreach($v['units'] as $u){
            $a=$u['start'];$b=$u['end'];$text=mb_substr($v['original'],$a,max(0,$b-$a));
            if($text!==$u['text']||!($a>=0&&$b>$a&&$b<=mb_strlen($v['original']))){$reason='SOURCE_IDENTITY_CONFLICT';}
            elseif(array_diff(self::cves($text),$allowed)){$reason='FOREIGN_CVE';}
            elseif(array_diff($u['reviewed_products'],[$v['product']])){$reason='FOREIGN_PRODUCT';}
            elseif(($v['target']===null?$u['reviewed_cves']!==[]:(!$u['reviewed_cves']||array_diff($u['reviewed_cves'],$allowed)))||$u['reviewed_products']!==[$v['product']]){$reason='AMBIGUOUS_SCOPE';}
            else{$reason=null;}
            if($reason!==null){$excluded[]=['unit'=>$u['id'],'reason'=>$reason];continue;}
            $accepted[]=$u['id'];$facts=array_merge($facts,self::cves($text));
            foreach($u['annotations'] as $ann){$x=$ann['start'];$y=$ann['end'];
                if(!($a<=$x&&$x<$y&&$y<=$b)||mb_substr($v['original'],$x,$y-$x)!==$ann['value']){$excluded[]=['annotation'=>$ann['value'],'reason'=>'ANNOTATION_OUT_OF_SCOPE'];continue;}
                $facts[]=$ann['value'];$locations[]=['value'=>$ann['value'],'unit'=>$u['id'],'start'=>$x-$a,'end'=>$y-$a];
            }
        }
        foreach($v['structured'] as $row){
            if(in_array($row['cve']??null,$allowed,true)){$facts[]=$row['cve'];if(isset($row['metric'])){$facts[]=$row['metric'];}}
            elseif(!isset($row['cve'])){$excluded[]=['structured'=>$row['id'],'reason'=>'UNKEYED_METRIC'];}
            else{$excluded[]=['structured'=>$row['id'],'reason'=>'FOREIGN_CVE'];}
        }
        $facts=array_values(array_unique($facts));sort($facts,SORT_STRING);
        return compact('accepted','facts','locations','excluded');
    }
    public static function gate(array $v): string {
        if(!$v['selected_evidence_sufficient']){return 'EVIDENCE_INSUFFICIENT';}
        return $v['retrieval']==='received'&&$v['target_scope']&&$v['explanation_supported']?'news_explained':'news_brief';
    }
    public static function attribution(array $v): string {
        if(!$v['source_in_snapshot']||!$v['fragment_cited']||!$v['target_scope']){return 'REJECT';}
        $allowed=['exploitation'=>['cisa_kev'],'affected_versions'=>['vendor_advisory'],'fix'=>['vendor_advisory'],'workaround'=>['vendor_advisory'],'vulnerability_description'=>['nvd','vendor_advisory']];
        if(!in_array($v['role'],$allowed[$v['claim']]??[],true)){return 'REJECT';}
        if($v['role']==='cisa_kev'&&!$v['active_kev']){return 'REJECT';}
        if($v['role']==='vendor_advisory'&&!$v['vendor_text_received']){return 'REJECT';}
        return $v['explicit_passage']?'PASS':'REJECT';
    }
    public static function literal(string $text,string $name): bool {return preg_match('/(?<![\p{L}\p{M}\p{N}_])'.preg_quote($name,'/').'(?![\p{L}\p{M}\p{N}_])/u',$text)===1;}
    public static function target(array $target,array $legacy): void {
        self::need(array_keys($target)===['cve','product','vendor']||count(array_diff(array_keys($target),['cve','product','vendor']))===0);
        self::need(array_key_exists('cve',$target)&&isset($target['product'])&&($target['cve']===null||(is_string($target['cve'])&&preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/D',$target['cve'])===1))&&is_string($target['product'])&&trim($target['product'])!==''&&mb_strlen($target['product'])<=300&&array_key_exists('vendor',$target));
        self::need($target['vendor']===null||(is_string($target['vendor'])&&trim($target['vendor'])!==''&&mb_strlen($target['vendor'])<=300));
        self::need($target['cve']===null?empty($legacy['evidence']['cves']):in_array($target['cve'],$legacy['evidence']['cves']??[],true));
    }
    /** Review spans refer to exact original source fields, before S/E remapping. */
    public static function prepare(array $legacy,array $plan): array {
        $target=$plan['target']??[];$allowed=$plan['group_cves']??[$target['cve']??null];self::target($target,$legacy);self::need(is_array($plan['units']??null)&&array_is_list($plan['units']));
        self::need(count($plan['units'])<=200&&count($legacy['evidence']['sources'])<=20);
        $audit=['policy'=>'c2-evidence-scope/1','target'=>$target,'original_sha256'=>hash('sha256',cdca_json($legacy)),'selected'=>[],'excluded'=>[]];
        $sources=[];$fragments=[];$annotations=[];$links=[];$identityText='';
        foreach($legacy['evidence']['sources'] as $oldIndex=>$source){
            $oldSid=$source['id'];
            // A related record without a verified origin supports nothing: it stays in the audit, not in the evidence.
            if(isset($plan['unverified_sources'][$oldSid])){$audit['excluded'][]=['reason'=>$plan['unverified_sources'][$oldSid],'source_id'=>$oldSid];continue;}
            $newSid='S'.(count($sources)+1);$sourceFragments=[];$oldFragments=array_values(array_filter($legacy['evidence']['fragments']??[],static fn($f)=>$f['source_id']===$oldSid));
            // Metadata can become authority only through an explicitly reviewed fragment.
            $fields=['/sources/'.$oldIndex.'/title'=>$source['title']];
            foreach($oldFragments as $j=>$f){$fields['/sources/'.$oldIndex.'/fragments/'.$j.'/text']=$f['text'];}
            foreach($plan['units'] as $n=>$unit){
                if(($unit['source_id']??null)!==$oldSid){continue;}
                $pointer=$unit['pointer']??'';CDCA_C2_Error::need(isset($fields[$pointer])&&is_int($unit['start']??null)&&is_int($unit['end']??null),'INVALID_SCHEMA');
                $original=$fields[$pointer];$a=$unit['start'];$b=$unit['end'];CDCA_C2_Error::need($a>=0&&$b>$a&&$b<=mb_strlen($original),'INVALID_SCHEMA');
                $text=mb_substr($original,$a,$b-$a);// Whole lines; in a KEV entry whole sentences, because one that names another CVE is left out alone.
                $sentence=($source['source']??'')==='kev';self::need(($a===0||mb_substr($original,$a-1,1)==="\n"||($sentence&&preg_match('/^[.!?] $/D',mb_substr($original,$a-2,2))===1))&&($b===mb_strlen($original)||mb_substr($original,$b,1)==="\n"||($sentence&&preg_match('/^[.!?] $/D',mb_substr($original,$b-1,2))===1)));$u=['id'=>'U'.$n,'text'=>$text,'start'=>$a,'end'=>$b,'reviewed_cves'=>$unit['reviewed_cves']??[],'reviewed_products'=>$unit['reviewed_products']??[],'annotations'=>[]];
                $decision=self::select(['target'=>$target['cve'],'group_cves'=>$allowed,'product'=>$target['product'],'original'=>$original,'units'=>[$u],'structured'=>[]]);
                if(!$decision['accepted']){$audit['excluded']=array_merge($audit['excluded'],$decision['excluded']);continue;}
                self::need(mb_strlen($text)<=12000);$j=count($sourceFragments);$newPointer='/sources/'.count($sources).'/fragments/'.$j.'/text';
                $sourceFragments[]=['source_id'=>$newSid,'text'=>$text,'evidence_type'=>'official_excerpt','locator'=>(str_contains($pointer,'/fragments/')?($oldFragments[(int)explode('/fragments/',$pointer)[1]]['locator']??$pointer):$pointer).'#cp='.$a.':'.$b,'verification_status'=>($plan['assessment_mode']??'manual')==='automatic'?'source_reported':'human_reviewed'];$identityText.="\n".$text;
                $audit['selected'][]=['source_id'=>$oldSid,'pointer'=>$pointer,'start'=>$a,'end'=>$b,'fragment_pointer'=>$newPointer,'text_sha256'=>hash('sha256',$text)];
                foreach($plan['annotations']??[] as $ann){
                    if(($ann['source_id']??null)!==$oldSid||($ann['pointer']??null)!==$pointer){continue;}
                    CDCA_C2_Error::need(is_int($ann['start']??null)&&is_int($ann['end']??null)&&$ann['start']>=0&&$ann['end']>$ann['start']&&$ann['end']<=mb_strlen($original),'INVALID_SCHEMA');
                    if($ann['start']<$a||$ann['end']>$b){$audit['excluded'][]=['reason'=>'ANNOTATION_OUT_OF_SCOPE','source_id'=>$oldSid];continue;}
                    $ann['source_id']=$newSid;$ann['pointer']=$newPointer;$ann['start']-=$a;$ann['end']-=$a;$annotations[]=$ann;
                }
            }
            // A multi-CVE metadata blob may retain only the literal target ID;
            // unkeyed metrics/CWE/actions from that shared blob are never copied.
            if(array_intersect($allowed,$source['cves']??[])){
                foreach($oldFragments as $f){if(($f['evidence_type']??'')!=='cve_metadata'){continue;}
                    $data=json_decode($f['text'],true);if(!is_array($data)||!array_intersect($allowed,$data['cves']??[])){continue;}
                    if(array_diff($data['cves'],$allowed)){$data=['cves'=>array_values(array_intersect($allowed,$data['cves']))];$audit['excluded'][]=['reason'=>'UNKEYED_METRIC','source_id'=>$oldSid];}
                    if(($plan['assessment_mode']??'manual')==='automatic'){
                        require_once __DIR__.'/metadata-policy.php';$projection=CDCA_C2_Metadata_Policy::project(['metadata'=>$data,'allowed_cves'=>$allowed,'source_is_nvd'=>($source['source']??'')==='nvd']);
                        $audit['metadata_projections'][]=['source_id'=>$oldSid,'locator'=>$f['locator'],'original_sha256'=>hash('sha256',$f['text']),'policy'=>$projection['policy'],'selected'=>$projection['fragments'],'omissions'=>$projection['omissions']];
                        foreach($projection['fragments'] as $typed){$sourceFragments[]=['source_id'=>$newSid,'text'=>$typed['text'],'evidence_type'=>'cve_metadata','locator'=>$f['locator'].'#json='.$typed['pointer'].';projection='.$projection['policy'],'verification_status'=>'source_reported'];}
                    }else{
                        $sourceFragments[]=['source_id'=>$newSid,'text'=>json_encode($data,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE),'evidence_type'=>'cve_metadata','locator'=>$f['locator'],'verification_status'=>'source_reported'];
                    }
                }
            }
            if(!$sourceFragments){continue;}self::need(count($sourceFragments)<=30);
            $source['id']=$newSid;$source['cves']=$target['cve']===null?[]:array_values(array_intersect($allowed,$source['cves']??$allowed));$sources[]=$source;$fragments=array_merge($fragments,$sourceFragments);
            foreach(['kev_notes'=>$source['notes_links']??[],'nvd_references'=>($source['source']??'')==='nvd'?($source['references']??[]):[]] as $origin=>$urls){foreach(array_values(array_unique($urls)) as $url){if(cdca_public_url($url)!==null){$links[]=['id'=>'R'.(count($links)+1),'source_id'=>$newSid,'origin'=>$origin,'url'=>$url,'retrieval'=>'link_only','bulletin_source_id'=>null];}}}
        }
        $identityLiteral=static fn($name)=>(($plan['assessment_mode']??'manual')==='automatic')?preg_match('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($name,'~').'(?![\p{L}\p{M}\p{N}_])~iu',$identityText)===1:self::literal($identityText,$name);
        self::need($sources&&count($fragments)<=200&&count($links)<=100&&($identityLiteral($target['product'])||(isset($plan['product_family'])&&CDCA_C2_Identity_Policy::namesProduct($identityText,$target['product'],$plan['product_family']))));
        if($target['vendor']!==null){self::need($identityLiteral($target['vendor']));}
        CDCA_C2_Vendor::pid(implode('\n',array_merge(array_column($sources,'title'),array_column($sources,'publisher'),array_column($fragments,'text'))));
        $prepared=$legacy;$prepared['evidence']['sources']=$sources;$prepared['evidence']['fragments']=$fragments;$prepared['evidence']['cves']=$target['cve']===null?[]:$allowed;
        $substantive=false;foreach($sources as $s){$texts=array_column(array_filter($fragments,static fn($f)=>$f['source_id']===$s['id']&&$f['evidence_type']!=='cve_metadata'),'text');if(mb_strlen(implode("\n",$texts))>=100&&!empty($s['published'])&&(in_array($s['source']??'',['kev','nvd','msrc','cisa-advisories','vendor'],true)||(($s['source']??'')==='story'&&($s['story_retrieval']['final_url']??null)===$s['url']&&($s['story_retrieval']['detector']['finding_count']??null)===0))){$substantive=true;}}
        self::need($substantive);$vendor=false;foreach($sources as $s){if(($s['source']??'')!=='vendor'||!isset($s['vendor_bulletin'])){continue;}$selected=array_values(array_filter($fragments,static fn($f)=>$f['source_id']===$s['id']));$texts=implode('\n',array_column($selected,'text'));$locators=implode('\n',array_column($selected,'locator'));if(preg_match('/affect|vulnerab|version/i',$texts)&&preg_match('/fix|update|patch|install|recommend/i',$texts)){CDCA_C2_Vendor::pid(($s['title']??'').'\n'.$texts);$vendor=true;}}
        $prepared['sufficiency']=['generation_allowed'=>true,'allowed_format'=>$vendor?'news_explained':'news_brief'];
        $prepared['c2_scope']=['target'=>$target,'audit'=>$audit,'audit_input_json'=>cdca_json($legacy),'audit_sha256'=>CDCA_C2_JSON::hash(CDCA_C2_JSON::object($audit)),'reference_links'=>$links,'annotations'=>$annotations];
        return $prepared;
    }
}
