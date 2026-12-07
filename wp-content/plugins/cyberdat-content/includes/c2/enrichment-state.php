<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

/** CLI-only bounded retry metadata; not another queue or a timer. */
final class CDCA_C2_Enrichment_State {
    private $clock;
    public function __construct(private string $directory,private int $job,?callable $clock=null){
        $test=defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST;
        CDCA_C2_Error::need($job>0&&is_dir($directory)&&!is_link($directory)&&($test||$directory==='/var/lib/cyberdat-staging/content-c2/enrichment'),'CAPACITY_UNAVAILABLE');
        $st=stat($directory);CDCA_C2_Error::need(($st['mode']&0022)===0&&($test||$st['uid']===0)&&($test||$clock===null),'CAPACITY_UNAVAILABLE');$this->clock=$clock??static fn()=>time();
    }
    public function run(string $key,callable $operation): array {
        $path=$this->directory.'/.state-'.$this->job.'.json';$lock=$path.'.lock';CDCA_C2_Error::need(!is_link($path)&&!is_link($lock),'CAPACITY_UNAVAILABLE');
        $file=fopen($lock,'c+b');CDCA_C2_Error::need($file!==false&&flock($file,LOCK_EX|LOCK_NB),'CAPACITY_UNAVAILABLE');chmod($lock,0600);
        try{
            $now=($this->clock)();$old=null;
            if(is_file($path)){CDCA_C2_Error::need(filesize($path)<16384,'CAPACITY_UNAVAILABLE');$old=json_decode(file_get_contents($path),true,16,JSON_THROW_ON_ERROR);CDCA_C2_Error::need(is_array($old)&&isset($old['key'],$old['attempts'],$old['next_attempt'],$old['status']),'CAPACITY_UNAVAILABLE');}
            if($old){CDCA_C2_Error::need(hash_equals($old['key'],$key),'INPUT_CHANGED');
                if(in_array($old['status'],['complete','partial'],true)){$a=$old['artifact'];CDCA_C2_Error::need(is_file($a['path'])&&!is_link($a['path'])&&hash_equals(hash_file('sha256',$a['path']),$a['sha256']),'CAPACITY_UNAVAILABLE');return ['cached'=>true,'artifact'=>$a,'status'=>$old['status']];}
                CDCA_C2_Error::need($old['status']!=='blocked'&&$old['attempts']<3&&$old['next_attempt']<=$now&&(int)($old['http_attempts']??0)<6,'CAPACITY_UNAVAILABLE');
            }
            $state=['key'=>$key,'attempts'=>1+(int)($old['attempts']??0),'next_attempt'=>$now+300,'status'=>'pending','http_attempts'=>(int)($old['http_attempts']??0)];$this->write($path,$state);
            // A crash leaves pending+backoff and consumes this bounded attempt.
            $admit=function()use(&$state,$path): void {CDCA_C2_Error::need($state['http_attempts']<6,'CAPACITY_UNAVAILABLE');++$state['http_attempts'];$this->write($path,$state);};
            $result=$operation($admit);$retry=0;foreach($result['errors'] as $error){$retry=max($retry,min(86400,(int)($error['retry_after']??0)));}
            $state['artifact']=$result['artifact'];$state['status']=$retry>0?($state['attempts']<3?'retry_pending':'blocked'):($result['errors']?($result['has_sources']?'partial':'blocked'):'complete');$state['next_attempt']=$now+max($retry,300*2**($state['attempts']-1));$this->write($path,$state);
            return ['cached'=>false,'artifact'=>$result['artifact'],'status'=>$state['status'],'attempts'=>$state['attempts'],'next_attempt'=>$state['next_attempt']];
        }finally{flock($file,LOCK_UN);fclose($file);}
    }
    private function write(string $path,array $data): void {
        $tmp=$path.'.'.bin2hex(random_bytes(6)).'.tmp';$raw=json_encode($data,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);$f=fopen($tmp,'xb');CDCA_C2_Error::need($f!==false,'CAPACITY_UNAVAILABLE');chmod($tmp,0600);
        try{CDCA_C2_Error::need(fwrite($f,$raw)===strlen($raw)&&fflush($f),'CAPACITY_UNAVAILABLE');if(function_exists('fsync')){CDCA_C2_Error::need(fsync($f),'CAPACITY_UNAVAILABLE');}fclose($f);$f=null;CDCA_C2_Error::need(rename($tmp,$path),'CAPACITY_UNAVAILABLE');}finally{if(is_resource($f)){fclose($f);}if(is_file($tmp)){unlink($tmp);}}
    }
}
