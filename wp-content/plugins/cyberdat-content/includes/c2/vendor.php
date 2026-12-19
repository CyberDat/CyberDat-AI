<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

/** Source JSON has decimal scores; wire JSON's temperature-only policy is unchanged. */
final class CDCA_C2_Source_JSON {
    public static function decode(string $raw): array {
        CDCA_C2_Error::need(strlen($raw)<=2097152&&!str_starts_with($raw,"\xEF\xBB\xBF"),'EVIDENCE_INSUFFICIENT');
        try{$value=json_decode($raw,true,33,JSON_THROW_ON_ERROR);}catch(JsonException $e){throw new CDCA_C2_Error('EVIDENCE_INSUFFICIENT');}
        $finite=static function($v)use(&$finite): void {if(is_float($v)){CDCA_C2_Error::need(is_finite($v),'EVIDENCE_INSUFFICIENT');}elseif(is_array($v)){foreach($v as $x){$finite($x);}}};$finite($value);
        $i=0;self::scan($raw,$i,0);CDCA_C2_Error::need(is_array($value),'EVIDENCE_INSUFFICIENT');return $value;
    }
    private static function string(string $s,int &$i): string {
        $a=$i++;while(isset($s[$i])){if($s[$i]==='\\'){$i+=2;continue;}if($s[$i++]==='"'){return json_decode(substr($s,$a,$i-$a),true,32,JSON_THROW_ON_ERROR);}}
        throw new CDCA_C2_Error('EVIDENCE_INSUFFICIENT');
    }
    private static function skip(string $s,int &$i): void {while(isset($s[$i])&&str_contains(" \r\n\t",$s[$i])){++$i;}}
    private static function scan(string $s,int &$i,int $depth): void {
        self::skip($s,$i);$c=$s[$i]??'';
        if($c==='{'||$c==='['){CDCA_C2_Error::need($depth<32,'EVIDENCE_INSUFFICIENT');$object=$c==='{';$close=$object?'}':']';++$i;$seen=[];self::skip($s,$i);if(($s[$i]??'')===$close){++$i;return;}
            do{self::skip($s,$i);if($object){$key="k\0".self::string($s,$i);CDCA_C2_Error::need(!isset($seen[$key]),'EVIDENCE_INSUFFICIENT');$seen[$key]=true;self::skip($s,$i);++$i;}self::scan($s,$i,$depth+1);self::skip($s,$i);$next=$s[$i++]??'';}while($next===',');CDCA_C2_Error::need($next===$close,'EVIDENCE_INSUFFICIENT');
        }elseif($c==='"'){self::string($s,$i);}else{while(isset($s[$i])&&!str_contains(",]} \t\r\n",$s[$i])){++$i;}}
    }
}

final class CDCA_C2_PID_Infrastructure extends RuntimeException {public function __construct(public readonly string $reason){parent::__construct('EVIDENCE_INSUFFICIENT');}}
final class CDCA_C2_Vendor {
    public static function hosts(): array {return json_decode(file_get_contents(dirname(__DIR__,2).'/resources/c2/vendor-domains.json'),true,16,JSON_THROW_ON_ERROR)['hosts'];}
    public static function retrievalDecision(array $v): string {
        $p=parse_url($v['url']);$host=strtolower($p['host']??'');
        if(($p['scheme']??'')!=='https'||isset($p['user'])||isset($p['pass'])||($p['port']??443)!==443){return 'URL_REJECTED';}
        if(!in_array($host,self::hosts(),true)){return 'HOST_NOT_ALLOWED';}
        if($host==='msrc.microsoft.com'){return 'link_only';}
        foreach($v['redirects']??[] as $url){$q=parse_url($url);if(($q['scheme']??'')!=='https'||($q['host']??'')!==$host||isset($q['user'])||isset($q['pass'])||($q['port']??443)!==443){return 'REDIRECT_HOST_CHANGED';}}
        if(count($v['redirects']??[])>2){return 'REDIRECT_LIMIT';}
        foreach(['public_dns'=>'SSRF_BLOCKED','robots_allowed'=>'ROBOTS_DENIED'] as $k=>$code){if(!($v[$k]??true)){return $code;}}
        if(($v['bytes']??1000)>2097152){return 'RESPONSE_TOO_LARGE';}if(($v['seconds']??1)>15){return 'REQUEST_TIMEOUT';}if(($v['http']??200)!==200){return 'HTTP_ERROR';}
        foreach(['text_available'=>'TEXT_UNAVAILABLE','identity'=>'SOURCE_IDENTITY_CONFLICT'] as $k=>$code){if(!($v[$k]??true)){return $code;}}
        if($v['truncated']??false){return 'SOURCE_TRUNCATED';}if(!($v['detector_available']??true)){return 'DETECTOR_UNAVAILABLE';}
        if(($v['findings']??0)>0||($v['findings_truncated']??false)){return 'INJECTION_FINDING';}return 'received';
    }
    private static function value(mixed $v): string {if(is_array($v)){$v=$v['Value']??'';}CDCA_C2_Error::need(is_string($v),'EVIDENCE_INSUFFICIENT');return $v;}
    private static function applies(array $row,string $key,array $ids): bool {return isset($row[$key])&&is_array($row[$key])&&$row[$key]&&!array_diff($row[$key],$ids);}
    /** Retain the original types/values in parsed data; never infer a version from a product ID. */
    public static function msrc(array $doc,string $target,string $product,array $reviewedAliases=[]): array {
        try{
            $aliases=array_merge([$product],$reviewedAliases);
            if(isset($doc['Vulnerability'])&&is_array($doc['Vulnerability'])){
                $format='CVRF';$vs=array_values(array_filter($doc['Vulnerability'],static fn($v)=>is_array($v)&&strtoupper($v['CVE']??'')===$target));$products=$doc['ProductTree']['FullProductName']??[];$ids=[];
                $allIds=[];foreach($products as $p){CDCA_C2_Error::need(is_string($p['ProductID']??null)&&!isset($allIds[$p['ProductID']]),'EVIDENCE_INSUFFICIENT');$allIds[$p['ProductID']]=true;if(in_array(self::value($p),$aliases,true)){$ids[]=$p['ProductID'];}}
            }else{
                if(!is_array($doc['document']??null)||!is_array($doc['vulnerabilities']??null)){return ['error'=>'SOURCE_IDENTITY_CONFLICT'];}
                $format='CSAF';$vs=array_values(array_filter($doc['vulnerabilities'],static fn($v)=>is_array($v)&&strtoupper($v['cve']??'')===$target));$ids=[];
                $walk=static function(array $branches,int $depth=0)use(&$walk,&$ids,$aliases): void {CDCA_C2_Error::need($depth<32,'EVIDENCE_INSUFFICIENT');foreach($branches as $b){if(isset($b['product'])&&in_array($b['product']['name']??'', $aliases,true)){$ids[]=$b['product']['product_id'];}if(isset($b['branches'])){$walk($b['branches'],$depth+1);}}};$walk($doc['product_tree']['branches']??[]);
            }
            if(count($vs)!==1||count($ids)!==1){return ['error'=>'SOURCE_IDENTITY_CONFLICT'];}$v=$vs[0];$fixes=[];$workarounds=[];$scores=[];
            if($format==='CVRF'){
                $notes=[self::value($v['Title']??'')];foreach($v['Notes']??[] as $n){$notes[]=self::value($n);}
                $affected=array_values(array_filter($v['ProductStatuses']??[],static fn($r)=>self::applies($r,'ProductID',$ids)));
                $scores=array_values(array_filter($v['CVSSScoreSets']??[],static fn($r)=>self::applies($r,'ProductID',$ids)));
                foreach($v['Remediations']??[] as $r){if(!self::applies($r,'ProductID',$ids)){continue;}if(($r['Type']??null)===2){$fixes[]=self::value($r['Description']??'');}if(($r['Type']??null)===0){$workarounds[]=self::value($r['Description']??'');}}
            }else{
                $notes=[$v['title']??''];foreach($v['notes']??[] as $n){$notes[]=$n['text']??'';}$affected=[];foreach($v['product_status']??[] as $k=>$values){$affected[$k]=array_values(array_intersect($values,$ids));}
                $scores=array_values(array_filter($v['scores']??[],static fn($r)=>self::applies($r,'products',$ids)));
                foreach($v['remediations']??[] as $r){if(!self::applies($r,'product_ids',$ids)){continue;}if(($r['category']??'')==='vendor_fix'){$fixes[]=$r['details']??'';}if(($r['category']??'')==='workaround'){$workarounds[]=$r['details']??'';}}
            }
            $safe=static fn($s)=>is_string($s)&&$s!==''&&!array_diff(CDCA_C2_Scope::cves($s),[$target]);
            return ['format'=>$format,'cve'=>$target,'product_ids'=>$ids,'description'=>array_values(array_filter($notes,$safe)),'affected'=>$affected,'fixes'=>array_values(array_filter($fixes,$safe)),'workarounds'=>array_values(array_filter($workarounds,$safe)),'scores'=>$scores];
        }catch(Throwable $e){return ['error'=>'SOURCE_IDENTITY_CONFLICT'];}
    }
    public static function msrcUpdates(array $doc): array {
        CDCA_C2_Error::need(isset($doc['value'])&&is_array($doc['value'])&&count($doc['value'])>0&&count($doc['value'])<=3&&!isset($doc['@odata.nextLink'])&&(!isset($doc['@odata.count'])||$doc['@odata.count']===count($doc['value'])),'EVIDENCE_INSUFFICIENT');$ids=[];
        foreach($doc['value'] as $row){$id=$row['ID']??'';CDCA_C2_Error::need(is_string($id)&&preg_match('/^[0-9]{4}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/D',$id),'EVIDENCE_INSUFFICIENT');$ids[]=$id;}
        return array_values(array_unique($ids));
    }
    /** Fixed offline engine; stdin only, no shell interpolation or diagnostic excerpts. */
    public static function pid(string $text): array {
        CDCA_C2_Error::need(strlen($text)<=256000,'EVIDENCE_INSUFFICIENT');$root=dirname(__DIR__,2).'/resources/c2';$node=(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&getenv('CDCA_C2_TEST_NODE'))?getenv('CDCA_C2_TEST_NODE'):'/usr/bin/node';
        if(!is_file($node)||!is_executable($node)){throw new CDCA_C2_PID_Infrastructure('PID_NODE_UNAVAILABLE');}if(!is_file($root.'/pid-engine.cjs')||hash_file('sha256',$root.'/pid-engine.cjs')!=='05794e544b7a1185858afbae4d9d3945968c983f8dbaaafce16039f9fa226c8a'){throw new CDCA_C2_PID_Infrastructure('PID_ENGINE_INTEGRITY');}if(!function_exists('proc_open')){throw new CDCA_C2_PID_Infrastructure('PID_PROCESS_UNAVAILABLE');}
        $p=proc_open([$node,'--max-old-space-size=64',$root.'/pid-runner.cjs'],[['pipe','r'],['pipe','w'],['pipe','w']],$pipes,null,['PATH'=>'/usr/bin:/bin']);if(!is_resource($p)){throw new CDCA_C2_PID_Infrastructure('PID_PROCESS_UNAVAILABLE');}
        fwrite($pipes[0],$text);fclose($pipes[0]);stream_set_blocking($pipes[1],false);stream_set_blocking($pipes[2],false);$out='';$start=microtime(true);$exit=-1;
        try{do{$out.=stream_get_contents($pipes[1]);stream_get_contents($pipes[2]);if(strlen($out)>=4096){throw new CDCA_C2_PID_Infrastructure('PID_PROTOCOL_ERROR');}if(microtime(true)-$start>=5){throw new CDCA_C2_PID_Infrastructure('PID_TIMEOUT');}$status=proc_get_status($p);if(!$status['running']){$exit=$status['exitcode'];break;}usleep(10000);}while(true);$out.=stream_get_contents($pipes[1]);}
        finally{foreach([1,2] as $i){fclose($pipes[$i]);}if(proc_get_status($p)['running']){proc_terminate($p,9);}proc_close($p);}
        $r=json_decode($out,true);if($exit!==0){throw new CDCA_C2_PID_Infrastructure('PID_RUNTIME_FAILED');}if(!is_array($r)||($r['engine']??'')!=='1.0.5'||($r['ruleset']??'')!=='2026-11-14.1'||!is_int($r['findings']??null)||$r['findings']<0||!is_bool($r['truncated']??null)){throw new CDCA_C2_PID_Infrastructure('PID_PROTOCOL_ERROR');}CDCA_C2_Error::need($r['findings']===0&&$r['truncated']===false,'EVIDENCE_INSUFFICIENT');
        return ['engine_version'=>'1.0.5','rules_revision'=>'2026-11-14.1','artifact_sha256'=>'05794e544b7a1185858afbae4d9d3945968c983f8dbaaafce16039f9fa226c8a','decision'=>'clear','finding_count'=>0];
    }
}
