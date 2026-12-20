<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/scope.php';

final class CDCA_C2_Snapshot {
    public function __construct(private CDCA_C2_Schema $schema,private CDCA_C2_Facts $facts) {}
    public static function pointer(stdClass $snapshot,string $pointer): string {
        $v=$snapshot;
        foreach(explode('/',substr($pointer,1)) as $part){$part=str_replace(['~1','~0'],['/','~'],$part);if(is_object($v)&&property_exists($v,$part)){$v=$v->{$part};}elseif(is_array($v)&&ctype_digit($part)&&array_key_exists((int)$part,$v)){$v=$v[(int)$part];}else{throw new CDCA_C2_Error('INPUT_CHANGED');}}
        CDCA_C2_Error::need(is_string($v),'INPUT_CHANGED');return $v;
    }
    public function validate(stdClass $s,bool $fixture=false): void {
        $run=fn()=>$this->validateScoped($s,$fixture);
        if($this->schema->protocol()==='2.5'){CDCA_C2_Facts::groupScope($run);}else{$run();}
    }
    private function validateScoped(stdClass $s,bool $fixture): void {
        self::sourceFlags($s);$this->schema->validate('snapshot.schema.json',$s);if($this->schema->protocol()==='2.2'){require_once __DIR__.'/article-input.php';CDCA_C2_Article_Input::support($s,$this->schema,$this->facts);}if($this->schema->protocol()==='2.3'){CDCA_C2_Input31::support($s,$this->schema,$this->facts);}$sourceIds=[];$fragmentIds=[];$factIds=[];$fragments=0;
        foreach($s->sources as $source){
            CDCA_C2_Error::need(!isset($sourceIds[$source->id]),'INPUT_CHANGED');$sourceIds[$source->id]=true;
            $fixtureAllowed=$fixture&&defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli';
            CDCA_C2_Error::need($source->role==='cyberdat_context'||$fixtureAllowed||cdca_public_url($source->url)!==null,'INPUT_CHANGED');
            foreach($source->fragments as $f){CDCA_C2_Error::need(!isset($fragmentIds[$f->id]),'INPUT_CHANGED');$fragmentIds[$f->id]=$source->id;++$fragments;}
        }
        CDCA_C2_Error::need($fragments<=200,'JOB_TOO_LARGE');$references=[];$bySource=[];foreach($s->sources as $source){$bySource[$source->id]=$source;CDCA_C2_Error::need(($source->role==='vendor_advisory')===isset($source->vendor_bulletin),'INPUT_CHANGED');}
        foreach($s->reference_links as $link){CDCA_C2_Error::need(!isset($references[$link->id])&&isset($sourceIds[$link->source_id]),'INPUT_CHANGED');$references[$link->id]=true;
            if($link->retrieval==='received'){$bulletin=$bySource[$link->bulletin_source_id]??null;CDCA_C2_Error::need($bulletin!==null&&$bulletin->role==='vendor_advisory'&&isset($bulletin->vendor_bulletin)&&$bulletin->url===$bulletin->vendor_bulletin->final_url,'INPUT_CHANGED');}
        }
        foreach($s->fact_ledger as $fact){
            CDCA_C2_Error::need(!isset($factIds[$fact->id]),'INPUT_CHANGED');$factIds[$fact->id]=true;
            $literals=[];
            foreach($fact->locations as $loc){
                CDCA_C2_Error::need((bool)preg_match('~^/sources/([0-9]+)/~D',$loc->pointer,$m)&&isset($s->sources[(int)$m[1]])&&$s->sources[(int)$m[1]]->id===$loc->source_id,'INPUT_CHANGED');
                $v=self::pointer($s,$loc->pointer);CDCA_C2_Error::need($loc->start>=0&&$loc->end>$loc->start&&$loc->end<=mb_strlen($v),'INPUT_CHANGED');$raw=mb_substr($v,$loc->start,$loc->end-$loc->start);
                CDCA_C2_Error::need(CDCA_C2_Facts::canonical($fact->kind,$raw)===$fact->canonical,'INPUT_CHANGED');$literals[]=$raw;
            }
            foreach($fact->aliases as $alias){CDCA_C2_Error::need(CDCA_C2_Facts::canonical($fact->kind,$alias)===$fact->canonical,'INPUT_CHANGED');}
        }
    }
    /** Unknown legacy clipping is conservative, not coerced to false. Structured selected records have a known projection boundary. */
    public static function truncated(array $source,array $fragments): bool {
        $flag=$source['content']['content_truncated']??null;
        if(is_bool($flag)){return $flag;}
        CDCA_C2_Error::need($flag===null,'SOURCE_ORIGIN_INVALID');
        if(!in_array($source['source']??'',['kev','nvd'],true)){return true;}
        if(($source['source']??'')==='kev'&&empty($source['cisa_original'])){return true;}
        // These are finite structured-record projections, not assertions about a full external article.
        foreach($fragments as $fragment){if(mb_strlen($fragment->text)>=12000){return true;}}
        return false;
    }
    public static function sourceFlags(stdClass $snapshot): void {
        foreach($snapshot->sources??[] as $source){CDCA_C2_Error::need(isset($source->content_truncated)&&is_bool($source->content_truncated),'SOURCE_ORIGIN_INVALID');}
    }
    /** Complete only genuinely overlapping reviewed company/product spans in one source string.
     * Disjoint spans, different sources/fields and person annotations never create a new alias.
     * Originals remain available; the exact union is another source-bound fact, not inferred prose.
     */
    private static function completeNames(stdClass $snapshot,array $annotations): array {
        $groups=[];
        foreach($annotations as $a){
            if(!is_array($a)||($a['kind']??null)!=='name'||!in_array($a['name_type']??null,['company','product'],true)){continue;}
            CDCA_C2_Error::need(isset($a['source_id'],$a['pointer'],$a['start'],$a['end'])&&is_int($a['start'])&&is_int($a['end']),'INVALID_SCHEMA');
            $v=self::pointer($snapshot,$a['pointer']);
            CDCA_C2_Error::need($a['start']>=0&&$a['end']>$a['start']&&$a['end']<=mb_strlen($v),'INVALID_SCHEMA');
            $groups[$a['source_id']."\0".$a['pointer']][]=$a;
        }
        foreach($groups as $spans){
            usort($spans,static fn($a,$b)=>$a['start']<=>$b['start']?:$b['end']<=>$a['end']);
            $current=null;$members=0;
            $flush=static function()use(&$current,&$members,&$annotations,$snapshot): void {
                if($current!==null&&$members>1){
                    $v=self::pointer($snapshot,$current['pointer']);$a=$current['start'];$b=$current['end'];
                    CDCA_C2_Error::need(($a===0||!CDCA_C2_Unicode::word(mb_substr($v,$a-1,1)))&&($b===mb_strlen($v)||!CDCA_C2_Unicode::word(mb_substr($v,$b,1))),'INVALID_SCHEMA');
                    $annotations[]=$current;
                }
            };
            foreach($spans as $span){
                if($current!==null&&$span['start']<$current['end']){
                    $current['end']=max($current['end'],$span['end']);
                    if($span['name_type']==='product'){$current['name_type']='product';}
                    ++$members;
                }else{$flush();$current=$span;$members=1;}
            }
            $flush();
        }
        return $annotations;
    }
    private static function timestamp(?string $s): ?string {
        if($s===null||$s===''){return null;}
        if(preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/D',$s)){CDCA_C2_Facts::date($s);return $s;}
        if(preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$/D',$s)){$s=str_replace(' ','T',$s).'Z';CDCA_C2_Facts::date($s);return $s;}
        // Do not manufacture midnight/timezone for day-only or unknown publication dates.
        return null;
    }
    public function project(array $legacy,string $snapshotId,int $now,array $reviewedAnnotations=[]): stdClass {
        CDCA_C2_Error::need(($legacy['schema']??'')==='cyberdat-content-brief/2'&&($legacy['sufficiency']['generation_allowed']??false)===true&&!($legacy['is_test']??true),'EVIDENCE_INSUFFICIENT');
        CDCA_C2_Error::need(isset($legacy['c2_scope']),'EVIDENCE_INSUFFICIENT');$scope=$legacy['c2_scope'];
        $s=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-evidence/2.1','snapshot_id'=>$snapshotId,'created_at'=>gmdate('Y-m-d\TH:i:s\Z',$now),'sources'=>[],'fact_ledger'=>[],'facts_policy'=>'c2-facts/5','caps_revision'=>'c2-caps/2']);$sourceMap=[];$next=1;
        foreach($legacy['evidence']['sources'] as $index=>$source){
            $sid='S'.($index+1);$sourceMap[$source['id']]=$sid;$fs=[];
            foreach($legacy['evidence']['fragments']??[] as $f){if($f['source_id']!==$source['id']){continue;}$kind=in_array($f['evidence_type'],['source_claim','cve_metadata','official_excerpt','abstract'],true)?$f['evidence_type']:'source_claim';$fs[]=CDCA_C2_JSON::object(['id'=>'E'.$next++,'text'=>$f['text'],'kind'=>$kind,'locator'=>$f['locator'],'verification'=>in_array($f['verification_status'],['unverified','source_reported','human_reviewed'],true)?$f['verification_status']:'unverified']);}
            CDCA_C2_Error::need((bool)$fs,'EVIDENCE_INSUFFICIENT');
            $s->sources[]=CDCA_C2_JSON::object(['id'=>$sid,'url'=>$source['url'],'publisher'=>$source['publisher'],'title'=>$source['title'],'authors'=>$source['authors']??[],'published_at'=>self::timestamp($source['published']??null),'updated_at'=>self::timestamp($source['source_updated']??null),'content_sha256'=>$source['content_hash'],'content_level'=>$source['content']['level']??'metadata_only','content_truncated'=>self::truncated($source,$fs),'license_note'=>$source['content']['license_or_usage_notes']??null,'fragments'=>$fs,'role'=>($source['source']??'')==='vendor'?'vendor_advisory':((($source['source']??'')==='kev'&&($source['active']??false)&&($source['kev_confirmed']??false))?'cisa_kev':(($source['source']??'')==='nvd'?'nvd':'other_official')),'vendor_bulletin'=>$source['vendor_bulletin']??null]);
        }
        $s->scope=CDCA_C2_JSON::object(['policy'=>'c2-evidence-scope/1','target'=>$scope['target'],'audit_sha256'=>$scope['audit_sha256']]);$s->reference_links=array_map(static fn($v)=>CDCA_C2_JSON::object($v),$scope['reference_links']);
        self::sourceFlags($s);$this->schema->validate('snapshot.schema.json',$s);if($this->schema->protocol()==='2.2'){require_once __DIR__.'/article-input.php';CDCA_C2_Article_Input::support($s,$this->schema,$this->facts);}
        $ledger=[];$hints=[];
        $add=static function(string $kind,string $canonical,string $raw,stdClass $location,?string $nameType=null)use(&$ledger): void {
            $key=$kind."\0".$canonical;
            if(!isset($ledger[$key])){$ledger[$key]=CDCA_C2_JSON::object(['id'=>'F'.(count($ledger)+1),'kind'=>$kind,'canonical'=>$canonical,'aliases'=>[$raw],'locations'=>[$location],'name_type'=>$nameType]);}
            else{$f=$ledger[$key];if(!in_array($raw,$f->aliases,true)){$f->aliases[]=$raw;}$duplicate=false;foreach($f->locations as $l){if(CDCA_C2_JSON::hash($l)===CDCA_C2_JSON::hash($location)){$duplicate=true;break;}}if(!$duplicate){$f->locations[]=$location;}}
        };
        $reviewedAnnotations=self::completeNames($s,$reviewedAnnotations);
        foreach($reviewedAnnotations as $a){
            CDCA_C2_Error::need(is_array($a)&&isset($a['source_id'],$a['pointer'],$a['start'],$a['end'],$a['kind'])&&in_array($a['kind'],['name','number','date','version','cve','cwe'],true),'INVALID_SCHEMA');
            $loc=CDCA_C2_JSON::object(array_intersect_key($a,array_flip(['source_id','pointer','start','end'])));$v=self::pointer($s,$loc->pointer);CDCA_C2_Error::need(is_int($loc->start)&&is_int($loc->end)&&$loc->start>=0&&$loc->end>$loc->start&&$loc->end<=mb_strlen($v),'INVALID_SCHEMA');$raw=mb_substr($v,$loc->start,$loc->end-$loc->start);$canonical=CDCA_C2_Facts::canonical($a['kind'],$raw);$nameType=$a['kind']==='name'?($a['name_type']??null):null;
            $add($a['kind'],$canonical,$raw,$loc,$nameType);$hints[]=CDCA_C2_JSON::object(['id'=>'H'.count($hints),'kind'=>$a['kind'],'canonical'=>$canonical]);
        }
        foreach($s->sources as $i=>$source){
            $pointers=[];
            foreach($source->fragments as $j=>$fragment){$pointers[]='/sources/'.$i.'/fragments/'.$j.'/text';}
            foreach($pointers as $pointer){$text=self::pointer($s,$pointer);foreach($this->facts->discover($text,$hints) as $f){$raw=mb_substr($text,$f['start'],$f['end']-$f['start']);$loc=CDCA_C2_JSON::object(['source_id'=>$source->id,'pointer'=>$pointer,'start'=>$f['start'],'end'=>$f['end']]);$add($f['kind'],$f['canonical'],$raw,$loc);
                    if($f['kind']==='date'&&preg_match('/^([0-9]{4})-([0-9]{2})-([0-9]{2})/D',$f['canonical'],$d)){
                        if(str_contains($f['canonical'],'T')){$dayLoc=clone $loc;$dayLoc->end=$dayLoc->start+10;$add('date',substr($f['canonical'],0,10),substr($raw,0,10),$dayLoc);}
                        $position=mb_strpos($raw,$d[1]);if($position!==false){$yearLoc=clone $loc;$yearLoc->start+=$position;$yearLoc->end=$yearLoc->start+4;$add('date','year:'.$d[1],$d[1],$yearLoc);}
                    }
                }}
        }
        $s->fact_ledger=array_values($ledger);$this->validate($s,defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST);return $s;
    }
}
