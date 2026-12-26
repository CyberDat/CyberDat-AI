<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/image.php';
require_once __DIR__.'/image-health.php';
/** Durable private manifests. All callers lock the existing job row before this filesystem lock. */
final class CDCA_C2_Images {
    private $space;
    public bool $idempotent=false;
    public ?array $infrastructureContext=null;
    public function __construct(public readonly CDCA_Store $store,public readonly string $root,?callable $space=null,private int $globalLimit=2147483648,private int $versionLimit=33554432) {
        $fixture=defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli';
        CDCA_C2_Error::need($fixture||$root==='/var/lib/cyberdat-staging/content-c2/illustrations','CAPACITY_UNAVAILABLE');
        CDCA_C2_Error::need(realpath($root)===$root&&is_dir($root)&&!is_link($root)&&(fileperms($root)&0077)===0,'CAPACITY_UNAVAILABLE');
        $this->space=$space??static fn($r)=>[disk_free_space($r),disk_total_space($r)];
    }
    public static function runtime(CDCA_Store $store): self {return new self($store,'/var/lib/cyberdat-staging/content-c2/illustrations');}
    private function protocol(): string {return $this->store instanceof CDCA_C2_Store?$this->store->schema->protocol():'2.3';}
    private function policy(): string {return $this->store instanceof CDCA_C2_Store?$this->store->imagePolicy:'c2-illustrations/1';}
    private static function uuid(): string {$b=random_bytes(16);$b[6]=chr((ord($b[6])&15)|64);$b[8]=chr((ord($b[8])&63)|128);$h=bin2hex($b);return substr($h,0,8).'-'.substr($h,8,4).'-'.substr($h,12,4).'-'.substr($h,16,4).'-'.substr($h,20);}
    private static function id(string $id): void {CDCA_C2_Error::need(preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/D',$id)===1,'INVALID_SCHEMA');}
    private function locked(callable $f): mixed {
        $file=$this->root.'/.lock';CDCA_C2_Error::need(!is_link($file),'CAPACITY_UNAVAILABLE');$h=fopen($file,'c');CDCA_C2_Error::need($h!==false,'CAPACITY_UNAVAILABLE');chmod($file,0600);
        if(!flock($h,LOCK_EX|LOCK_NB)){fclose($h);throw new CDCA_C2_Error('RATE_LIMITED');}try{return $f();}finally{flock($h,LOCK_UN);fclose($h);}
    }
    private function read(string $path): array {CDCA_C2_Error::need(is_file($path)&&!is_link($path)&&dirname(realpath($path))===$this->root&&filesize($path)<=32768,'INPUT_CHANGED');try{$v=json_decode(file_get_contents($path),true,32,JSON_THROW_ON_ERROR);CDCA_C2_Error::need(is_array($v),'ILLUSTRATION_NOT_READY');return $v;}catch(JsonException $e){throw new CDCA_C2_Error('ILLUSTRATION_NOT_READY');}}
    private function write(string $path,array $v): void {
        CDCA_C2_Error::need(dirname($path)===$this->root&&!is_link($path),'CAPACITY_UNAVAILABLE');$tmp=$this->root.'/.tmp-'.bin2hex(random_bytes(12));$h=fopen($tmp,'x');CDCA_C2_Error::need($h!==false,'IMAGE_STORAGE_CAPACITY');chmod($tmp,0600);
        try{$b=json_encode($v,JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR);$this->quota(strlen($b)*2,0,0);CDCA_C2_Error::need(fwrite($h,$b)===strlen($b)&&fflush($h)&&fsync($h),'IMAGE_STORAGE_CAPACITY');fclose($h);$h=null;CDCA_C2_Error::need(rename($tmp,$path),'IMAGE_STORAGE_CAPACITY');}finally{if(is_resource($h)){fclose($h);}if(is_file($tmp)){unlink($tmp);}}
    }
    public function target(int $job,int $version,string $hash,?string $worker=null,?string $key=null): array {
        $j=$this->store->read($job,true);CDCA_C2_Error::need(in_array($j['status'],['draft_ready','in_review'],true)&&!(int)$j['is_test'],'DRAFT_NOT_READY');
        $v=$this->store->db->get_row($this->store->db->prepare("SELECT * FROM {$this->store->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1 FOR UPDATE",$job),ARRAY_A);
        CDCA_C2_Error::need($v&&(int)$v['version']===$version&&hash_equals($v['document_hash'],$hash),'INPUT_CHANGED');$doc=json_decode($v['document'],true);$q=json_decode($v['quality'],true);CDCA_C2_Error::need(in_array($doc['schema']??'',['cyberdat-content-document/4','cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)&&hash_equals($v['document_hash'],CDCA_C2_JSON::hash(CDCA_C2_JSON::object($doc)))&&($q['server_checks']['facts_valid']??null)===true,'DRAFT_NOT_READY');
        if($worker!==null){CDCA_C2_Error::need(($q['worker_id']??null)===$worker&&($q['key_id']??null)===$key,'WORKER_FORBIDDEN');}$this->infrastructureContext=['job_id'=>$job,'draft_version'=>$version];return [$j,$v];
    }
    private function quota(int $reserve,int $job,int $version): void {
        $total=0;$own=0;foreach(new DirectoryIterator($this->root) as $f){if($f->isDot()){continue;}CDCA_C2_Error::need(!$f->isLink()&&$f->isFile(),'IMAGE_STORAGE_CAPACITY');$n=$f->getSize();$total+=$n;if(str_starts_with($f->getFilename(),'j'.$job.'v'.$version.'-')){$own+=$n;}}
        [$free,$capacity]=call_user_func($this->space,$this->root);CDCA_C2_Error::need(is_numeric($free)&&is_numeric($capacity)&&$free-$reserve>=max(536870912,$capacity*0.1)&&$total+$reserve<=$this->globalLimit&&$own+$reserve<=$this->versionLimit,'IMAGE_STORAGE_CAPACITY');
    }
    private function rate(string $worker,string $op): void {
        $path=$this->root.'/.rate-'.hash('sha256',$worker);$v=is_file($path)?$this->read($path):[];$limit=['prepare'=>3,'upload'=>8,'commit'=>12,'status'=>12][$op];$now=$this->store->now();$times=array_values(array_filter($v[$op]??[],static fn($t)=>$t>$now-60));CDCA_C2_Error::need(count($times)<$limit,'RATE_LIMITED');$times[]=$now;$v[$op]=$times;$this->write($path,$v);
    }
    public function prepare(string $worker,string $key,stdClass $request): stdClass {
        CDCA_C2_Error::need(($request->policy??'c2-illustrations/1')===$this->policy(),'UNSUPPORTED_PROTOCOL');$this->target($request->job_id,$request->draft_version,$request->document_sha256,$worker,$key);
        CDCA_C2_Image_Health::check($this->root);
        return $this->locked(function()use($worker,$key,$request){$this->rate($worker,'prepare');$variants=[];foreach($request->variants as $v){CDCA_C2_Error::need(!isset($variants[$v->variant_id]),'INVALID_SCHEMA');$variants[$v->variant_id]=$v;}
            $input=CDCA_C2_JSON::hash(CDCA_C2_JSON::object(['job_id'=>$request->job_id,'draft_version'=>$request->draft_version,'document_sha256'=>$request->document_sha256,'variants'=>$request->variants]+($this->policy()==='c2-illustrations/1'?[]:['policy'=>$this->policy()])));$found=null;$count=0;
            foreach(glob($this->root.'/batch-*.json') as $path){$b=$this->read($path);if($b['job']===$request->job_id&&$b['version']===$request->draft_version){++$count;if($b['worker']===$worker&&$b['idempotency_key']===$request->idempotency_key){CDCA_C2_Error::need($b['key']===$key&&hash_equals($b['input_hash'],$input),'IDEMPOTENCY_CONFLICT');$found=$b;}}}
            if($found!==null){$this->idempotent=true;$b=$found;CDCA_C2_Error::need($b['expires']>$this->store->now()&&in_array($b['state'],['prepared','uploading','ready'],true),'IMAGE_BATCH_EXPIRED');}
            else{$this->quota((count($variants)*2+1)*CDCA_C2_Image::limit($this->policy())+32768,$request->job_id,$request->draft_version);CDCA_C2_Error::need($count<3,'RATE_LIMITED');$b=['policy'=>$this->policy(),'id'=>self::uuid(),'worker'=>$worker,'key'=>$key,'job'=>$request->job_id,'version'=>$request->draft_version,'hash'=>$request->document_sha256,'input_hash'=>$input,'idempotency_key'=>$request->idempotency_key,'expires'=>$this->store->now()+1800,'created'=>$this->store->now(),'state'=>'prepared','variants'=>json_decode(json_encode($variants),true),'receipts'=>[]];}
            $token=bin2hex(random_bytes(32));$b['token_hash']=hash('sha256',$token);$this->write($this->root.'/batch-'.$b['id'].'.json',$b);
            return CDCA_C2_JSON::object(['schema'=>'cyberdat-content-illustration-prepared/1','protocol'=>$this->protocol(),'request_id'=>$request->request_id,'batch_id'=>$b['id'],'batch_token'=>$token,'expires_at'=>gmdate('Y-m-d\TH:i:s\Z',$b['expires']),'upload_path_template'=>'/wp-json/cyberdat-content/v2/illustrations/blob/{batch_id}/{variant_id}/{rendition}','state'=>'prepared']);
        });
    }
    private function batch(string $id,string $worker,string $key,string $token): array {
        self::id($id);$b=$this->read($this->root.'/batch-'.$id.'.json');CDCA_C2_Error::need(($b['policy']??'c2-illustrations/1')===$this->policy(),'UNSUPPORTED_PROTOCOL');CDCA_C2_Error::need($b['worker']===$worker&&$b['key']===$key&&strlen($token)===64&&hash_equals($b['token_hash'],hash('sha256',$token)),'WORKER_FORBIDDEN');$this->target($b['job'],$b['version'],$b['hash'],$worker,$key);CDCA_C2_Error::need($b['expires']>$this->store->now()&&in_array($b['state'],['prepared','uploading','ready'],true),'IMAGE_BATCH_EXPIRED');return $b;
    }
    public function upload(string $worker,string $key,string $token,string $batch,string $variant,string $rendition,string $bytes,array $headers): stdClass {
        // DB job before global filesystem lock; all writers follow the same lock order.
        $pre=$this->batch($batch,$worker,$key,$token);
        return $this->locked(function()use($worker,$key,$token,$batch,$variant,$rendition,$bytes,$headers){$this->rate($worker,'upload');$b=$this->batch($batch,$worker,$key,$token);self::id($variant);CDCA_C2_Error::need(isset($b['variants'][$variant])&&in_array($rendition,['hero','social'],true),'INVALID_SCHEMA');$m=$b['variants'][$variant][$rendition];CDCA_C2_Error::need(($headers['content-type']??'')===$m['mime'],'IMAGE_MIME');CDCA_C2_Error::need(($headers['x-content-sha256']??'')===$m['sha256'],'IMAGE_HASH');CDCA_C2_Error::need(($headers['content-length']??'')===(string)strlen($bytes)&&in_array($headers['content-encoding']??'',['','identity'],true)&&($headers['transfer-encoding']??'')==='','IMAGE_SIZE');$slot=$variant.'-'.$rendition;
            if(isset($b['receipts'][$slot])){$this->idempotent=true;CDCA_C2_Error::need(hash_equals($b['receipts'][$slot]['original_sha256'],hash('sha256',$bytes)),'IMAGE_SLOT_CONFLICT');return CDCA_C2_JSON::object($b['receipts'][$slot]);}
            CDCA_C2_Error::need($b['state']!=='ready','IMAGE_SLOT_CONFLICT');$this->quota(CDCA_C2_Image::limit($this->policy())*2+32768,$b['job'],$b['version']);$out=CDCA_C2_Image::sanitize($bytes,CDCA_C2_JSON::object($m),policy:$this->policy());
            $path=$this->root.'/j'.$b['job'].'v'.$b['version'].'-'.$b['id'].'-'.$slot.'.pixels';CDCA_C2_Error::need(!is_link($path),'IMAGE_STORAGE_CAPACITY');$tmp=$path.'.'.bin2hex(random_bytes(6)).'.tmp';$h=fopen($tmp,'x');CDCA_C2_Error::need($h!==false,'IMAGE_STORAGE_CAPACITY');chmod($tmp,0600);
            try{CDCA_C2_Error::need(fwrite($h,$out['bytes'])===strlen($out['bytes'])&&fflush($h)&&fsync($h),'IMAGE_STORAGE_CAPACITY');fclose($h);$h=null;CDCA_C2_Error::need(rename($tmp,$path),'IMAGE_STORAGE_CAPACITY');}finally{if(is_resource($h)){fclose($h);}if(is_file($tmp)){unlink($tmp);}}
            $receipt=['variant_id'=>$variant,'rendition'=>$rendition]+$out['receipt'];$b['receipts'][$slot]=$receipt;$b['state']='uploading';$this->write($this->root.'/batch-'.$batch.'.json',$b);return CDCA_C2_JSON::object($receipt);
        });
    }
    private function verify(array $b): void {
        CDCA_C2_Error::need(count($b['receipts'])===2*count($b['variants']),'ILLUSTRATION_NOT_READY');foreach($b['variants'] as $variant=>$v){foreach(['hero','social'] as $r){$receipt=$b['receipts'][$variant.'-'.$r]??null;$file=$this->file($b,$variant,$r);CDCA_C2_Error::need($receipt&&$receipt['metadata_removed']===true&&is_file($file)&&!is_link($file)&&dirname(realpath($file))===$this->root&&hash_equals($receipt['sanitized_sha256'],hash_file('sha256',$file)),'ILLUSTRATION_NOT_READY');}}
    }
    private function file(array $b,string $variant,string $r): string {return $this->root.'/j'.$b['job'].'v'.$b['version'].'-'.$b['id'].'-'.$variant.'-'.$r.'.pixels';}
    public function command(string $op,string $worker,string $key,string $token,stdClass $r): stdClass {
        $this->batch($r->batch_id,$worker,$key,$token);
        return $this->locked(function()use($op,$worker,$key,$token,$r){$this->rate($worker,$op);$b=$this->batch($r->batch_id,$worker,$key,$token);CDCA_C2_Error::need(hash_equals($b['hash'],$r->document_sha256),'INPUT_CHANGED');if($op==='commit'){$this->verify($b);$b['state']='ready';$this->write($this->root.'/batch-'.$b['id'].'.json',$b);}
            $selected=null;$path=$this->root.'/selected-'.$b['job'].'.json';if(is_file($path)){$sel=$this->read($path);if($sel['batch_id']===$b['id']){$selected=$sel['variant_id'];}}
            return CDCA_C2_JSON::object(['schema'=>'cyberdat-content-illustration-status/1','protocol'=>$this->protocol(),'request_id'=>$r->request_id,'batch_id'=>$b['id'],'state'=>$b['state'],'receipts'=>array_values($b['receipts']),'selected_variant_id'=>$selected,'private'=>true,'error_code'=>null]);
        });
    }
    /** Caller is the nonce/capability checked editorial boundary, not a worker route. */
    public function select(stdClass $r): void {
        $this->target($r->job_id,$r->draft_version,$r->document_sha256);self::id($r->batch_id);self::id($r->variant_id);
        $this->locked(function()use($r){$b=$this->read($this->root.'/batch-'.$r->batch_id.'.json');CDCA_C2_Error::need($b['state']==='ready'&&$b['job']===$r->job_id&&$b['version']===$r->draft_version&&hash_equals($b['hash'],$r->document_sha256)&&isset($b['variants'][$r->variant_id]),'ILLUSTRATION_NOT_READY');$this->verify($b);$this->write($this->root.'/selected-'.$r->job_id.'.json',json_decode(json_encode($r),true));});
    }
    public function selected(int $job,int $version,string $hash,bool $forEditor=false): array {
        return $this->locked(function()use($job,$version,$hash,$forEditor){
            $path=$this->root.'/selected-'.$job.'.json';CDCA_C2_Error::need(is_file($path),'ILLUSTRATION_REQUIRED');$sel=$this->read($path);
            if($forEditor&&($sel['schema']??'')==='cyberdat-content-illustration-selection/1'&&($sel['job_id']??null)===$job&&is_int($sel['draft_version']??null)&&$sel['draft_version']>0&&$sel['draft_version']<$version&&is_string($sel['document_sha256']??null)&&preg_match('/^[a-f0-9]{64}$/D',$sel['document_sha256'])){
                // A verified choice for a previous saved version is history, not a choice for this version.
                // Do not delete it or relax the strict selection/approval path used by all other callers.
                self::id($sel['batch_id']??'');self::id($sel['variant_id']??'');
                $old=$this->store->db->get_var($this->store->db->prepare("SELECT document_hash FROM {$this->store->p}versions WHERE job_id=%d AND version=%d",$job,$sel['draft_version']));
                CDCA_C2_Error::need(!$this->store->db->last_error&&is_string($old)&&hash_equals($old,$sel['document_sha256']),'ILLUSTRATION_NOT_READY');
                throw new CDCA_C2_Error('ILLUSTRATION_REQUIRED');
            }
            CDCA_C2_Error::need(($sel['draft_version']??null)===$version&&is_string($sel['document_sha256']??null)&&hash_equals($sel['document_sha256'],$hash),'ILLUSTRATION_NOT_READY');self::id($sel['batch_id']);self::id($sel['variant_id']);$b=$this->read($this->root.'/batch-'.$sel['batch_id'].'.json');CDCA_C2_Error::need($b['state']==='ready'&&$b['job']===$job&&$b['version']===$version&&hash_equals($b['hash'],$hash)&&isset($b['variants'][$sel['variant_id']]),'ILLUSTRATION_NOT_READY');$this->verify($b);return ['batch'=>$b,'selection'=>$sel,'variant'=>$b['variants'][$sel['variant_id']],'hero_path'=>$this->file($b,$sel['variant_id'],'hero'),'social_path'=>$this->file($b,$sel['variant_id'],'social')];
        });
    }
    public function variants(int $job,int $version,string $hash): array {
        return $this->locked(function()use($job,$version,$hash){$out=[];foreach(glob($this->root.'/batch-*.json') as $p){$b=$this->read($p);if($b['state']==='ready'&&$b['job']===$job&&$b['version']===$version&&hash_equals($b['hash'],$hash)){$this->verify($b);foreach($b['variants'] as $id=>$v){$out[]=['batch_id'=>$b['id'],'variant_id'=>$id,'alt'=>$v['alt'],'section_style'=>$v['section_style']];}}}return $out;});
    }
    public function editorFile(int $job,int $version,string $hash,string $batch,string $variant,string $r): array {
        $this->target($job,$version,$hash);self::id($batch);self::id($variant);CDCA_C2_Error::need(in_array($r,['hero','social'],true),'INVALID_SCHEMA');return $this->locked(function()use($job,$version,$hash,$batch,$variant,$r){$b=$this->read($this->root.'/batch-'.$batch.'.json');CDCA_C2_Error::need($b['state']==='ready'&&$b['job']===$job&&$b['version']===$version&&hash_equals($b['hash'],$hash)&&isset($b['variants'][$variant]),'ILLUSTRATION_NOT_READY');$this->verify($b);return ['path'=>$this->file($b,$variant,$r),'mime'=>$b['receipts'][$variant.'-'.$r]['mime']];});
    }
}
