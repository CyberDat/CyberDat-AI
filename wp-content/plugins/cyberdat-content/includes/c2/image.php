<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Bounded binary validation before any native decoder receives untrusted pixels. */
final class CDCA_C2_Image {
    public static function limit(string $policy='c2-illustrations/1'): int {$v=CDCA_C2_Limits::policy()['illustrations_policies'][$policy]['max_file_bytes']??null;CDCA_C2_Error::need(is_int($v),'UNSUPPORTED_PROTOCOL');return $v;}
    public static function assertInertResult(mixed $v,array $secrets=[]): void {
        if(is_string($v)){foreach($secrets as $s){CDCA_C2_Error::need(!is_string($s)||$s===''||!str_contains($v,$s),'CREDENTIAL_LIKE_TEXT');}CDCA_C2_Error::need(!preg_match('/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\bBearer\s+[\"\x27]?(?:(?=\S*\d)[\w.~+\/=-]{16,}|[\w.~+\/=-]{32,})/iu',$v),'CREDENTIAL_LIKE_TEXT');}
        elseif(is_array($v)||is_object($v)){foreach($v as $x){self::assertInertResult($x,$secrets);}}
    }
    public static function container(string $data,bool $encoded=false,?int $limit=null): array {
        $limit??=self::limit();$png=str_starts_with($data,"\x89PNG\r\n\x1a\n");$webp=substr($data,0,4)==='RIFF'&&substr($data,8,4)==='WEBP';CDCA_C2_Error::need($png||$webp,'IMAGE_MIME');$clean=$png?substr($data,0,8):$data;
        if($png){$p=8;$end=false;$ihdr=0;$idat=false;while($p<strlen($data)){
            CDCA_C2_Error::need($p+12<=strlen($data),'IMAGE_DECODE');$n=unpack('N',substr($data,$p,4))[1];CDCA_C2_Error::need($n<=$limit&&$p+12+$n<=strlen($data),'IMAGE_DECODE');$tag=substr($data,$p+4,4);$payload=substr($data,$p+8,$n);CDCA_C2_Error::need(hash('crc32b',$tag.$payload)===bin2hex(substr($data,$p+8+$n,4)),'IMAGE_DECODE');
            $structural=in_array($tag,['IHDR','PLTE','tRNS','IDAT','IEND'],true);CDCA_C2_Error::need($structural||$encoded,'IMAGE_METADATA');if($structural){$clean.=substr($data,$p,$n+12);}if($tag==='IHDR'){CDCA_C2_Error::need($p===8&&$n===13&&++$ihdr===1,'IMAGE_DECODE');}if($tag==='IDAT'){$idat=true;}$p+=12+$n;if($tag==='IEND'){$end=true;CDCA_C2_Error::need($n===0,'IMAGE_DECODE');break;}
        }CDCA_C2_Error::need($end&&$p===strlen($data)&&$ihdr===1&&$idat,'IMAGE_DECODE');}
        else{CDCA_C2_Error::need(strlen($data)>=20&&unpack('V',substr($data,4,4))[1]+8===strlen($data),'IMAGE_DECODE');$p=12;$frames=0;while($p<strlen($data)){
            CDCA_C2_Error::need($p+8<=strlen($data),'IMAGE_DECODE');$tag=substr($data,$p,4);$n=unpack('V',substr($data,$p+4,4))[1];CDCA_C2_Error::need($n<=$limit&&$p+8+$n+($n%2)<=strlen($data),'IMAGE_DECODE');CDCA_C2_Error::need(!in_array($tag,['ANIM','ANMF'],true),'IMAGE_ANIMATION');CDCA_C2_Error::need(in_array($tag,['VP8 ','VP8L','VP8X','ALPH'],true),'IMAGE_METADATA');if($tag==='VP8X'){CDCA_C2_Error::need($n===10&&(ord($data[$p+8])&0x2e)===0,'IMAGE_METADATA');}if(in_array($tag,['VP8 ','VP8L'],true)){++$frames;}$p+=8+$n+($n%2);CDCA_C2_Error::need($p<=strlen($data),'IMAGE_DECODE');
        }CDCA_C2_Error::need($p===strlen($data)&&$frames===1,'IMAGE_DECODE');}
        return [$png?'image/png':'image/webp',$clean];
    }
    public static function sanitize(string $data,stdClass $meta,string $php='/usr/bin/php',string $policy='c2-illustrations/1'): array {
        $limit=self::limit($policy);
        CDCA_C2_Error::need(strlen($data)>0&&strlen($data)<=$limit&&strlen($data)===$meta->bytes,'IMAGE_SIZE');CDCA_C2_Error::need(hash_equals($meta->sha256,hash('sha256',$data)),'IMAGE_HASH');[$mime]=self::container($data,false,$limit);CDCA_C2_Error::need($mime===$meta->mime,'IMAGE_MIME');
        $info=@getimagesizefromstring($data);CDCA_C2_Error::need($info&&$info[0]===$meta->width&&$info[1]===$meta->height&&in_array([$info[0],$info[1]],array_map(static fn($v)=>[$v['width'],$v['height']],CDCA_C2_Limits::policy()['renditions']),true),'IMAGE_DIMENSIONS');
        if($php!=='/usr/bin/php'||!@is_file($php)||!@is_executable($php)||!function_exists('proc_open')){throw new CDCA_C2_Image_Infrastructure('IMAGE_SANITIZER_UNAVAILABLE');}
        $process=@proc_open([$php,'-d','memory_limit=128M','-d','max_execution_time=5',__DIR__.'/image-codec.php','c2-pixels',$mime,(string)$limit],[0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']],$pipes,null,[]);if(!is_resource($process)){throw new CDCA_C2_Image_Infrastructure('IMAGE_SANITIZER_UNAVAILABLE');}$deadline=microtime(true)+5;$sent=0;$output='';$exit=null;
        foreach($pipes as $pipe){stream_set_blocking($pipe,false);}
        try{while(true){
            if(microtime(true)>=$deadline){proc_terminate($process,9);throw new CDCA_C2_Error('IMAGE_DECODE');}
            if(isset($pipes[0])){if($sent<strlen($data)){$n=@fwrite($pipes[0],substr($data,$sent,32768));CDCA_C2_Error::need($n!==false,'IMAGE_DECODE');$sent+=$n;}if($sent===strlen($data)){fclose($pipes[0]);unset($pipes[0]);}}
            $part=fread($pipes[1],32768);CDCA_C2_Error::need(is_string($part),'IMAGE_DECODE');$output.=$part;CDCA_C2_Error::need(strlen($output)<=$limit,'IMAGE_SIZE');$status=proc_get_status($process);
            if(!$status['running']){$exit=$status['exitcode'];$output.=stream_get_contents($pipes[1]);break;}usleep(1000);
        }}finally{foreach($pipes as $pipe){fclose($pipe);}if($exit===null){proc_terminate($process,9);}proc_close($process);}
        if(in_array($exit,[2,3,126,127,255,-1],true)){throw new CDCA_C2_Image_Infrastructure('IMAGE_SANITIZER_UNAVAILABLE');}
        CDCA_C2_Error::need($exit===0&&$output!==''&&strlen($output)<=$limit,'IMAGE_DECODE');[$outMime,$output]=self::container($output,true,$limit);$decoded=@getimagesizefromstring($output);CDCA_C2_Error::need($outMime===$mime&&$decoded&&$decoded[0]===$info[0]&&$decoded[1]===$info[1],'IMAGE_DECODE');self::container($output,false,$limit);
        return ['bytes'=>$output,'receipt'=>['original_sha256'=>$meta->sha256,'sanitized_sha256'=>hash('sha256',$output),'mime'=>$mime,'width'=>$info[0],'height'=>$info[1],'sanitized_bytes'=>strlen($output),'metadata_removed'=>true]];
    }
}
