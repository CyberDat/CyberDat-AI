<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

/** Fail closed on deployed contract/resource drift. Ordinary QC rejects are never refunded. */
final class CDCA_C2_Guardrails {
    public static function build(): string {
        $files=glob(__DIR__.'/*.php');
        foreach(glob(dirname(__DIR__,2).'/resources/c2/v31/*.json') as $f){$files[]=$f;}
        sort($files);$h=hash_init('sha256');foreach($files as $f){hash_update($h,basename($f).':'.hash_file('sha256',$f).'\n');}
        return substr(hash_final($h),0,40);
    }
    public static function healthy(CDCA_C2_Schema $schema): void {
        if($schema->protocol()!=='2.3'){return;}
        $root=$schema->directory;$manifest=json_decode(file_get_contents($root.'/manifest.json'),true,32,JSON_THROW_ON_ERROR);
        foreach($manifest['files'] as $entry){
            $path=$root.'/'.$entry['path'];
            CDCA_C2_Error::need(!str_contains($entry['path'],'..')&&is_file($path)&&!is_link($path)&&hash_equals($entry['sha256'],hash_file('sha256',$path)),'SYSTEM_ERROR');
        }
        $vectors=json_decode(file_get_contents($root.'/role-selftest.json'),true,32,JSON_THROW_ON_ERROR);
        foreach($vectors['cases'] as $v){CDCA_C2_Error::need(CDCA_C2_Article31::roleAllowed($v['role'],$v['field'],$v['claim'])===$v['allowed'],'SYSTEM_ERROR');}
    }
    public static function alert(int $id,string $code): void {
        $event=['job_id'=>$id,'code'=>$code,'build'=>self::build(),'at'=>gmdate('Y-m-d\TH:i:s\Z')];
        $root='/var/lib/cyberdat-staging/content-c2/alerts';
        if(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli'&&!($code==='CANARY_FAILURE'&&defined('WP_CLI')&&WP_CLI)){return;}
        if(!is_dir($root)||is_link($root)){error_log('CyberDat C2: alert spool unavailable.');return;}
        $key=hash('sha256',$id.':'.$code.':'.self::build().':'.gmdate('Y-m-d'));$file=$root.'/'.$key.'.json';
        if(is_file($file)){return;}if(count(glob($root.'/*.json'))>=1000){error_log('CyberDat C2: alert spool capacity.');return;}
        $handle=@fopen($file,'x');if($handle===false){return;}chmod($file,0660);$body=json_encode($event,JSON_UNESCAPED_SLASHES);
        try{if(fwrite($handle,$body)!==strlen($body)||!fflush($handle)||!fsync($handle)){error_log('CyberDat C2: alert spool write failure.');}}finally{fclose($handle);}
    }
}
