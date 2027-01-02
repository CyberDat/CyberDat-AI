<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/vendor.php';

/** Approved immutable repository package, never supplied by a worker or fetched on GET. */
final class CDCA_C2_Context31 {
    public const RELEASE='c2-context/2@2026-12-12.1';
    public const MANIFEST_SHA256='6498eb749ce4dd203831350c215984b52506cc99a00301c34fbe8d7046d5cd82';
    /** Advice that belongs to another vulnerability (the installer, /core/install.php) and stood in every story about Drupal (owner, 02.01.2027).
        The approved files stay byte for byte: their release hash is part of every answer to the worker. New inputs leave these fields out. */
    private const WITHHELD=['drupal-core'=>['check_exposure','after_patching']];
    private static function fields(string $key,array $v): array {return array_diff_key($v['fields'],array_fill_keys(self::WITHHELD[$key]??[],true));}
    public static function directory(): string {return dirname(__DIR__,2).'/resources/c2/v31/contexts';}
    public static function registry(): array {
        CDCA_C2_Error::need(hash_equals('141805235a244bb4691f98f8edbf3bad1f7ed3998b3c0d45c409016861daef09',hash_file('sha256',self::directory().'/registry.json')),'CONTEXT_INTEGRITY');
        $manifest=json_decode(file_get_contents(self::directory().'/release.json')); CDCA_C2_Error::need($manifest->release_id===self::RELEASE&&hash_equals(self::MANIFEST_SHA256,CDCA_C2_JSON::hash($manifest)),'CONTEXT_INTEGRITY');
        $v=json_decode(file_get_contents(self::directory().'/registry.json'),true,32,JSON_THROW_ON_ERROR);
        CDCA_C2_Error::need(($v['revision']??'')==='c2-context/2'&&hash_equals($v['annotations_sha256'],hash_file('sha256',self::directory().'/annotations.json')),'CONTEXT_INTEGRITY');return $v;
    }
    public static function record(string $key): array {
        foreach(self::registry()['records'] as $r){if($r['key']!==$key){continue;}$path=self::directory().'/'.$key.'.json';
            CDCA_C2_Error::need(is_file($path)&&!is_link($path)&&hash_equals($r['file_sha256'],hash_file('sha256',$path)),'CONTEXT_INTEGRITY');$v=json_decode(file_get_contents($path),true,32,JSON_THROW_ON_ERROR);
            CDCA_C2_Error::need(hash_equals($r['content_sha256'],CDCA_C2_JSON::hash(CDCA_C2_JSON::object($v))),'CONTEXT_INTEGRITY');return [$r,$v];
        }throw new CDCA_C2_Error('CONTEXT_REQUIRED');
    }
    public static function release(): string {return self::RELEASE;}
    public static function validate(stdClass $snapshot): stdClass {
        $contexts=array_values(array_filter($snapshot->sources,static fn($s)=>$s->role==='cyberdat_context'));
        CDCA_C2_Error::need(count($contexts)===1,'CONTEXT_REQUIRED');$s=$contexts[0];$p=$s->context_provenance;$key=$snapshot->article_support->context_key;
        CDCA_C2_Error::need($p->key===$key,'CONTEXT_PRODUCT_MISMATCH');[$r,$v]=self::record($key);$reg=self::registry();
        CDCA_C2_Error::need(in_array($snapshot->topic->product,$r['reviewed_target_aliases'],true),'CONTEXT_PRODUCT_MISMATCH');
        CDCA_C2_Error::need($p->release_id===self::release()&&$p->release_sha256===self::MANIFEST_SHA256&&$snapshot->context_release_id===self::release()&&$snapshot->context_release_sha256===self::MANIFEST_SHA256&&$p->annotations_sha256===$reg['annotations_sha256']&&$p->policy==='c2-context/2'&&$p->record_revision===$r['record_revision']&&$p->repository_path===$r['path']&&$p->file_sha256===$r['file_sha256']&&$p->content_sha256===$r['content_sha256']&&$s->content_sha256===$r['content_sha256'],'CONTEXT_INTEGRITY');
        $ids=[];foreach($s->fragments as $f){$field=$p->field_map->{$f->id}??null;CDCA_C2_Error::need(is_string($field)&&isset($v['fields'][$field])&&$f->text===$v['fields'][$field],'CONTEXT_INTEGRITY');$ids[]=$f->id;}
        $keys=array_keys(get_object_vars($p->field_map));sort($ids);sort($keys);$used=array_values(get_object_vars($p->field_map));sort($used);$whole=array_keys($v['fields']);sort($whole);$kept=array_keys(self::fields($key,$v));sort($kept);
        // An input frozen before the advice was withheld still holds the whole record.
        CDCA_C2_Error::need($ids===$keys&&in_array($used,[$whole,$kept],true),'CONTEXT_INTEGRITY');
        $annotations=json_decode(file_get_contents(self::directory().'/annotations.json'),true)['annotations'];
        foreach($snapshot->fact_ledger as $fact){foreach($fact->locations as $loc){if($loc->source_id!==$s->id||$fact->kind!=='name'){continue;}
            $tokens=explode('/',$loc->pointer);$f=$s->fragments[(int)($tokens[4]??-1)]??null;CDCA_C2_Error::need($f!==null,'CONTEXT_INTEGRITY');$field=$p->field_map->{$f->id};$ok=false;
            foreach($annotations as $a){if($a['key']===$key&&$a['field']===$field&&$a['start']===$loc->start&&$a['end']===$loc->end&&CDCA_C2_Facts::canonical('name',$a['value'])===$fact->canonical){$ok=true;break;}}
            // Story may repeat an already reviewed alias elsewhere in the same pinned record.
            if(!$ok&&($snapshot->schema??'')==='cyberdat-content-evidence/2.4'){
                $reviewed=false;
                foreach($annotations as $a){
                    if($a['key']===$key&&CDCA_C2_Facts::canonical('name',$a['value'])===$fact->canonical){$reviewed=true;break;}
                }
                if(!$reviewed){foreach($fact->locations as $prior){
                    if($prior->source_id!==$s->id&&CDCA_C2_Facts::canonical('name',mb_substr(CDCA_C2_Snapshot::pointer($snapshot,$prior->pointer),$prior->start,$prior->end-$prior->start))===$fact->canonical){$reviewed=true;break;}
                }}
                $ok=$reviewed&&CDCA_C2_Facts::canonical('name',mb_substr($f->text,$loc->start,$loc->end-$loc->start))===$fact->canonical;
            }
            CDCA_C2_Error::need($ok,'CONTEXT_INTEGRITY');
        }}return $s;
    }
    /** Append full record fields with exact reviewed name spans; no metadata enters facts. */
    public static function append(stdClass $snapshot,string $key,CDCA_C2_Facts $facts): void {
        [$record,$v]=self::record($key);$reg=self::registry();$v['fields']=self::fields($key,$v);
        CDCA_C2_Error::need(in_array($snapshot->topic->product,$record['reviewed_target_aliases'],true),'CONTEXT_PRODUCT_MISMATCH');
        // Approval is not a PID bypass. The same pinned detector runs before any field enters the snapshot.
        CDCA_C2_Vendor::pid(implode("\n",array_values($v['fields'])));
        $i=count($snapshot->sources);$sid='S'.($i+1);$next=1;foreach($snapshot->sources as $s){foreach($s->fragments as $f){$next=max($next,(int)substr($f->id,1)+1);}}
        $fragments=[];$fieldMap=[];$indexes=[];
        foreach($v['fields'] as $field=>$text){$fid='E'.$next++;$indexes[$field]=count($fragments);$fieldMap[$fid]=$field;$fragments[]=['id'=>$fid,'text'=>$text,'kind'=>'official_excerpt','locator'=>'context.fields.'.$field,'verification'=>'human_reviewed'];}
        $snapshot->sources[]=CDCA_C2_JSON::object(['id'=>$sid,'url'=>null,'publisher'=>'CyberDat owner-approved context','title'=>$record['display_name'].' — approved product context','authors'=>[],'published_at'=>null,'updated_at'=>null,'content_sha256'=>$record['content_sha256'],'content_level'=>'summary','content_truncated'=>false,'license_note'=>null,'fragments'=>$fragments,'role'=>'cyberdat_context','source_type'=>'cyberdat-context','vendor_bulletin'=>null,'context_provenance'=>['policy'=>'c2-context/2','key'=>$key,'record_revision'=>$record['record_revision'],'repository_path'=>$record['path'],'release_id'=>self::release(),'release_sha256'=>self::MANIFEST_SHA256,'file_sha256'=>$record['file_sha256'],'content_sha256'=>$record['content_sha256'],'annotations_sha256'=>$reg['annotations_sha256'],'field_map'=>$fieldMap]]);
        $add=static function(string $kind,string $raw,stdClass $loc,?string $nameType=null)use($snapshot): void {
            $canonical=CDCA_C2_Facts::canonical($kind,$raw);
            foreach($snapshot->fact_ledger as $fact){if($fact->kind===$kind&&$fact->canonical===$canonical){if(!in_array($raw,$fact->aliases,true)){$fact->aliases[]=$raw;}$fact->locations[]=$loc;return;}}
            $snapshot->fact_ledger[]=CDCA_C2_JSON::object(['id'=>'F'.(count($snapshot->fact_ledger)+1),'kind'=>$kind,'canonical'=>$canonical,'aliases'=>[$raw],'locations'=>[$loc],'name_type'=>$nameType]);
        };
        foreach(json_decode(file_get_contents(self::directory().'/annotations.json'),true)['annotations'] as $a){if($a['key']!==$key||!isset($indexes[$a['field']])){continue;}$j=$indexes[$a['field']];CDCA_C2_Error::need(mb_substr($v['fields'][$a['field']],$a['start'],$a['end']-$a['start'])===$a['value'],'CONTEXT_INTEGRITY');$add('name',$a['value'],CDCA_C2_JSON::object(['source_id'=>$sid,'pointer'=>'/sources/'.$i.'/fragments/'.$j.'/text','start'=>$a['start'],'end'=>$a['end']]),$a['name_type']??'product');}
        foreach($fragments as $j=>$f){foreach($facts->discover($f['text'],$snapshot->fact_ledger) as $span){$raw=mb_substr($f['text'],$span['start'],$span['end']-$span['start']);$add($span['kind'],$raw,CDCA_C2_JSON::object(['source_id'=>$sid,'pointer'=>'/sources/'.$i.'/fragments/'.$j.'/text','start'=>$span['start'],'end'=>$span['end']]));}}
    }
}
