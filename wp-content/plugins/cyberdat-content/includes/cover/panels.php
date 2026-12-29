<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Presentation projection only. Never adds facts, guesses a command, or changes the worker contract. */
final class CDCA_Cover_Panels {
    private static function plain(string $s): string {return trim(preg_replace('/\s+/u',' ',preg_replace('/\[[1-9][0-9]?\]/u','',$s)));}
    private static function safe(string $s,int $max=260): bool {return $s!==''&&mb_check_encoding($s,'UTF-8')&&mb_strlen($s)<=$max&&!preg_match('/<\s*[A-Za-z!\/]|[\p{C}]|…|\.{3}/u',$s);}
    private static function texts(array $doc): array {
        $out=[];foreach(['about_product','headline_hook','dek'] as $k){if(is_string($doc[$k]??null)){$out['/'.$k]=$doc[$k];}}
        foreach(['what_happened','why_it_matters','tldr'] as $k){foreach($doc[$k]??[] as $i=>$text){if(is_string($text)){$out['/'.$k.'/'.$i]=$text;}}}
        foreach(['how_to_check','what_to_do'] as $k){foreach($doc[$k]??[] as $i=>$row){if(is_string($row['text']??null)){$out['/'.$k.'/'.$i.'/text']=$row['text'];}}}
        if(is_string($doc['key_facts']['impact']??null)){$out['/key_facts/impact']=$doc['key_facts']['impact'];}return $out;
    }
    private static function refs(array $doc,array $snap,string $field): array {
        $sources=array_column($snap['sources']??[],null,'id');$refs=[];
        foreach($doc['attributions']??[] as $a){if(($a['field']??'')!==$field||!isset($sources[$a['source_id']??''])){continue;}$s=$sources[$a['source_id']];$valid=array_column($s['fragments']??[],null,'id');foreach($a['fragment_ids']??[] as $id){if(isset($valid[$id])){$refs[]=['field'=>$field,'source_id'=>$s['id'],'fragment_id'=>$id];}}}return array_values(array_unique($refs,SORT_REGULAR));
    }
    private static function literal(array $refs,array $snap,string $value,bool $exact=false): bool {
        $sources=array_column($snap['sources']??[],null,'id');foreach($refs as $r){$fs=array_column($sources[$r['source_id']]['fragments']??[],null,'id');if(isset($fs[$r['fragment_id']])&&($exact?str_contains($fs[$r['fragment_id']]['text'],$value):str_contains(self::plain($fs[$r['fragment_id']]['text']),self::plain($value)))){return true;}}return false;
    }
    private static function panel(string $kind,string $title,array $rows,array $refs,array $extra=[]): array {$refs=array_values(array_unique($refs,SORT_REGULAR));return ['kind'=>$kind,'title'=>$title,'rows'=>$rows,'proof'=>array_slice($refs,0,12),'proof_count'=>count($refs),'proof_sha256'=>hash('sha256',json_encode($refs,JSON_THROW_ON_ERROR))]+$extra;}
    /** Exact article text plus validated source references; long fields are omitted, never abbreviated into a new claim. */
    public static function collect(array $doc,array $snap,string $style,array $facts=[]): array {
        if(($doc['schema']??'')==='cyberdat-ai-news-document/1'){return [];}
        CDCA_Cover_Policy::need(in_array($style,['cyber','ai_news'],true),'COVER_STYLE');$texts=self::texts($doc);$panels=[];$sources=array_column($snap['sources']??[],null,'id');
        if($style==='ai_news'){
            $attributes=[];$proof=[];
            foreach($texts as $field=>$text){$refs=self::refs($doc,$snap,$field);if(!$refs){continue;}
                if(preg_match_all('/\b(License|Modalities|Variants|Sizes)\s*:\s*([^;\n]+?)(?=;|$)/iu',preg_replace('/\[[1-9][0-9]?\]/u','',$text),$matches,PREG_SET_ORDER)){foreach($matches as $m){$value=rtrim(trim($m[2]),'.');$key=ucfirst(strtolower($m[1]));if(self::safe($value,100)&&self::literal($refs,$snap,$m[0])){$attributes[$key]=['label'=>$key,'value'=>$value];$proof=array_merge($proof,$refs);}}}
            }
            if($attributes){$panels[]=self::panel('model','MODEL CARD',array_values($attributes),$proof);}
            foreach($texts as $field=>$text){$refs=self::refs($doc,$snap,$field);$clean=self::plain($text);
                if($refs&&preg_match('/^Benchmark:\s*([^;]+);\s*(score|rank):\s*([0-9]+(?:\.[0-9]+)?(?:\s+[A-Za-z%]+)?);\s*variant:\s*([^;]+?)[.]?$/iu',$clean,$m)&&self::literal($refs,$snap,$clean)){
                    $title=$sources[$refs[0]['source_id']]['title']??$refs[0]['source_id'];$rows=[['label'=>$m[1].' · '.$m[4],'value'=>ucfirst(strtolower($m[2])).': '.$m[3]],['label'=>'Source','value'=>self::safe($title,90)?$title:$refs[0]['source_id']]];$panels[]=self::panel('benchmark','BENCHMARK / RANKING',$rows,$refs);break;
                }
            }
        }else{
            $summary=null;$summaryRefs=[];
            foreach(array_merge(['/key_facts/impact'],array_keys(array_filter($texts,static fn($k)=>str_starts_with($k,'/tldr/'),ARRAY_FILTER_USE_KEY)),['/what_happened/0']) as $field){$value=self::plain($texts[$field]??'');$refs=self::refs($doc,$snap,$field);if($refs&&self::safe($value,180)){$summary=$value;$summaryRefs=$refs;break;}}
            $chips=[];foreach($facts['chips']??[] as $chip){if(in_array($chip['kind'],['kev','zero_day'],true)){$chips[]=$chip['text'];if($chip['kind']==='kev'){$chips[]='CISA KEV';}}}
            foreach($doc['key_facts']['cwe']??[] as $i=>$cwe){$cweRefs=array_values(array_filter(self::refs($doc,$snap,'/key_facts/cwe/'.$i),static fn($r)=>in_array($sources[$r['source_id']]['role']??'',['cisa_kev','nvd'],true)));if(!$cweRefs||!self::literal($cweRefs,$snap,$cwe)){continue;}foreach($snap['fact_ledger']??[] as $fact){if(($fact['kind']??'')==='cwe'&&($fact['canonical']??'')===$cwe&&preg_match('/^CWE-[0-9]+$/D',$cwe)){foreach($fact['locations']??[] as $loc){if(in_array($sources[$loc['source_id']]['role']??'', ['cisa_kev','nvd'],true)){$chips[]=$cwe;break 2;}}}}}
            $events=[];
            foreach($doc['sources']??[] as $ref){$s=$sources[$ref['source_id']]??null;if(!$s){continue;}
                if(($s['role']??'')==='vendor_advisory'&&preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}T/',$s['published_at']??'')){$events['advisory']=['label'=>'Advisory','date'=>substr($s['published_at'],0,10),'source_id'=>$s['id'],'basis'=>'source.published_at'];}
                if(($s['role']??'')==='cisa_kev'){foreach($s['fragments']??[] as $fragment){if(!in_array($fragment['id'],$ref['fragment_ids']??[],true)){continue;}if(str_contains($fragment['locator']??'','cisa_original.dateAdded')){$date=null;if(preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/D',$fragment['text'])){$date=$fragment['text'];}elseif(str_contains($fragment['locator']??'','#template=cisa-kev-catalog-added/1')&&preg_match('/^Added to the Known Exploited Vulnerabilities catalog on ([0-9]{4}-[0-9]{2}-[0-9]{2})[.]$/D',$fragment['text'],$m)){$date=$m[1];}if($date&&checkdate((int)substr($date,5,2),(int)substr($date,8,2),(int)substr($date,0,4))){$events['kev']=['label'=>'Added to KEV','date'=>$date,'source_id'=>$s['id'],'fragment_id'=>$fragment['id'],'basis'=>$fragment['locator']];}}}}
            }
            // No first-exploitation or patch date is inferred from KEV membership or an advisory date.
            if($summary){$panels[]=self::panel('threat','THREAT CARD',[['label'=>'','value'=>$summary]],$summaryRefs,['chips'=>array_values(array_unique($chips)),'milestones'=>array_values($events),'hero_impact'=>self::impact($texts,self::refs($doc,$snap,'/key_facts/impact'),self::refs($doc,$snap,'/headline_hook'))]);}
            $rows=[];$proof=[];
            foreach($doc['affected_table']??[] as $i=>$row){$refs=[];$valid=true;foreach(['component','vulnerable','fixed'] as $k){$r=self::refs($doc,$snap,'/affected_table/'.$i.'/'.$k);$r=array_values(array_filter($r,static fn($x)=>($sources[$x['source_id']]['role']??'')==='vendor_advisory'));$valid=$valid&&self::safe($row[$k]??'',100)&&$r&&self::literal($r,$snap,$row[$k]);$refs=array_merge($refs,$r);}if($valid){$versions=CDCA_Cover_Policy::versions([$row['fixed']],$doc['key_facts']['product']??'');if(!$versions){continue;}$rows[]=['component'=>$row['component'],'vulnerable'=>$row['vulnerable'],'fixed'=>implode(' · ',$versions),'fixed_literal'=>$row['fixed']];$proof=array_merge($proof,$refs);}}
            // Never silently show only part of a version table.
            if($rows&&count($rows)<=3&&count($rows)===count($doc['affected_table'])){$panels[]=self::panel('versions','AFFECTED → FIXED',$rows,$proof);}
            elseif(!$rows&&empty($doc['affected_table'])){
                $product=$doc['key_facts']['product']??'';$refs=self::refs($doc,$snap,'/key_facts/product');$rows=[];if($refs&&self::safe($product,100)){$rows[]=['label'=>'Product','value'=>$product];}
                $vendor=$snap['scope']['target']['vendor']??'';foreach($texts as $field=>$text){$r=self::refs($doc,$snap,$field);if($vendor&&self::safe($vendor,100)&&str_contains($text,$vendor)&&self::literal($r,$snap,$vendor)){$rows[]=['label'=>'Vendor','value'=>$vendor];$refs=array_merge($refs,$r);break;}}
                if($rows){$panels[]=self::panel('affected','AFFECTED',$rows,$refs);}
            }
        }
        $command=null;$commandRefs=[];
        foreach($texts as $field=>$text){if(!str_starts_with($field,'/how_to_check/')&& !($style==='ai_news'&&str_starts_with($field,'/what_to_do/'))){continue;}$refs=self::refs($doc,$snap,$field);if(preg_match_all('/`([^`\r\n]+)`/u',$text,$ms)){foreach($ms[1] as $value){if(self::safe($value,100)&&$refs&&self::literal($refs,$snap,$value,true)){$command=$value;$commandRefs=$refs;break 2;}}}}
        if($command){$panels[]=self::panel('command',$style==='ai_news'?'RUN LOCALLY':'HOW TO CHECK',[['label'=>'','value'=>$command]],$commandRefs,['mono'=>true]);}
        elseif($style==='ai_news'){$rows=[];$proof=[];foreach($doc['tldr']??[] as $i=>$text){$r=self::refs($doc,$snap,'/tldr/'.$i);$value=self::plain($text);if($r&&self::safe($value,110)){$rows[]=['label'=>'','value'=>$value];$proof=array_merge($proof,$r);}}if(count($rows)>=2){$panels[]=self::panel('new',"WHAT'S NEW",array_slice($rows,0,3),$proof);}}
        return array_slice($panels,0,3);
    }
    /** A short existing noun phrase, never an abbreviated raw paragraph or a generated assertion. */
    private static function impact(array $texts,array $impactRefs,array $headlineRefs): ?array {
        foreach([['/key_facts/impact',$impactRefs],['/headline_hook',$headlineRefs]] as [$field,$refs]){
            if(!$refs){continue;}$raw=self::plain($texts[$field]??'');$raw=trim(preg_replace('/\s+([.,;:!?])/u','$1',$raw));
            $candidate=rtrim($raw,'.!');
            if(!self::safe($candidate,40)){
                // Only a complete, explicitly present consequence clause; never take an arbitrary word prefix.
                if(preg_match('/\b(?:not|never|no|cannot|without|unlikely)\b/iu',$raw)){continue;}
                if(!preg_match('/\b(?:open to|leads? to|results? in|allows?|enables?|gives? attackers)\s+(.+)$/iu',$raw,$m)){continue;}
                $candidate=rtrim(trim($m[1]),'.!');
                if(!self::safe($candidate,40)){continue;}
            }
            return ['text'=>mb_strtoupper(mb_substr($candidate,0,1)).mb_substr($candidate,1),'literal'=>$raw,'field'=>$field,'proof'=>$refs];
        }return null;
    }
    /** Conservative version grammar. The lower patch is decremented only for a strict numeric exclusive upper bound. */
    public static function versionRows(array $row): array {
        $raw=trim($row['vulnerable']);$fixed=explode(' · ',$row['fixed']);$base=['component'=>$row['component'],'fixed'=>$row['fixed'],'vulnerable_literal'=>$raw,'fixed_literal'=>$row['fixed_literal']??$row['fixed']];
        $v='[0-9]{1,9}(?:\.[0-9]{1,9}){1,5}';
        if(preg_match('/^before ('.$v.') \(stable\) and ('.$v.') \(latest\)$/D',$raw,$m)&&in_array($m[1],$fixed,true)&&in_array($m[2],$fixed,true)){
            return [array_merge($base,['component'=>$row['component'].' · stable','vulnerable'=>'< '.$m[1],'fixed'=>$m[1],'branch'=>'stable']),array_merge($base,['component'=>$row['component'].' · latest','vulnerable'=>'< '.$m[2],'fixed'=>$m[2],'branch'=>'latest'])];
        }
        if(preg_match('/^>=\s*('.$v.')\s+<\s*('.$v.')$/D',$raw,$m)){
            $low=explode('.',$m[1]);$high=explode('.',$m[2]);
            if(count($low)===count($high)&&count($high)===3&&version_compare($m[1],$m[2],'<')&&(int)$high[2]>0&&!preg_match('/(?:^|\.)0[0-9]/',$m[1].'.'.$m[2])){
                $high[2]=(string)((int)$high[2]-1);return [array_merge($base,['vulnerable'=>$m[1].' – '.implode('.',$high)])];
            }
            // Do not guess a predecessor at a major/minor boundary or broaden the lower bound.
            if(version_compare($m[1],$m[2],'<')){return [array_merge($base,['vulnerable'=>'≥ '.$m[1].' · < '.$m[2]])];}
        }
        if(preg_match('/^(?:<\s*|before\s+)('.$v.')$/D',$raw,$m)){return [array_merge($base,['vulnerable'=>'< '.$m[1]])];}
        if(preg_match('/^('.$v.')\s*(?:–|to)\s*('.$v.')$/D',$raw,$m)&&version_compare($m[1],$m[2],'<=') ){return [array_merge($base,['vulnerable'=>$m[1].' – '.$m[2]])];}
        // Unrecognized syntax is not translated into an invented vulnerability interval.
        return [array_merge($base,['vulnerable'=>null,'fixed_only'=>true])];
    }
    /** One canonical presentation for both sizes; source literals/proofs stay intact. */
    public static function display(array $panels): array {
        $out=[];foreach($panels as $panel){
            if(!empty($panel['display_normalized'])){$out[]=$panel;continue;}
            if($panel['kind']==='affected'){continue;} // Product/vendor already appear in the left headline.
            if($panel['kind']==='threat'){
                if(empty($panel['hero_impact'])){continue;}
                $panel['rows']=[['label'=>'','value'=>$panel['hero_impact']['text']]];
            }
            if($panel['kind']==='versions'){
                $rows=[];foreach($panel['rows'] as $row){$rows=array_merge($rows,self::versionRows($row));}
                $panel['rows']=$rows;$panel['fixed_only']=(bool)array_filter($rows,static fn($r)=>$r['vulnerable']===null);
                if($panel['fixed_only']){$panel['title']='FIXED';foreach($panel['rows'] as &$row){$row['vulnerable']=null;}unset($row);}
            }
            $panel['display_normalized']=true;$out[]=$panel;
        }return array_slice($out,0,3);
    }
    public static function hero(array $panels): array {return self::display($panels);}
    public static function choice(string $choice): string {CDCA_Cover_Policy::need(in_array($choice,['auto','glass','plain'],true),'COVER_TEMPLATE_INVALID');return $choice;}
    /** The owner, 29 Dec 2026: no glass cards on covers. What nobody chose is always the simple panel, however many facts there are. */
    public static function resolve(array $facts,string $choice='auto'): string {self::choice($choice);$count=count($facts['panels']??[]);if($choice==='glass'){CDCA_Cover_Policy::need($count>=2,'COVER_GLASS_FACTS_REQUIRED');return 'glass';}return 'plain';}
    public static function social(array $panels,string $style): array {
        $panels=self::display($panels);$priority=$style==='ai_news'?['model']:['versions','threat'];foreach($priority as $kind){foreach($panels as $panel){if($panel['kind']===$kind){return [$panel];}}}return [];
    }
}
