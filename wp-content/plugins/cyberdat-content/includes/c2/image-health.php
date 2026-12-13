<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/image.php';
/** Executes in the actual caller's UID/INI context; never trusts a root CLI result as an FPM check. */
final class CDCA_C2_Image_Health {
    public static function check(string $root='/var/lib/cyberdat-staging/content-c2/illustrations'): array {
        $fixture=defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli';
        if(!$fixture&&$root!=='/var/lib/cyberdat-staging/content-c2/illustrations'){throw new CDCA_C2_Image_Infrastructure('IMAGE_STORAGE_UNAVAILABLE');}
        if(!is_dir($root)||is_link($root)||realpath($root)!==$root||(fileperms($root)&0077)!==0||fileowner($root)!==posix_geteuid()||!is_writable($root)){throw new CDCA_C2_Image_Infrastructure('IMAGE_STORAGE_UNAVAILABLE');}
        $lock=$root.'/.lock';if(is_link($lock)){throw new CDCA_C2_Image_Infrastructure('IMAGE_STORAGE_UNAVAILABLE');}
        $h=@fopen($lock,'c');if($h===false){throw new CDCA_C2_Image_Infrastructure('IMAGE_STORAGE_UNAVAILABLE');}chmod($lock,0600);
        if(!flock($h,LOCK_EX|LOCK_NB)){fclose($h);throw new CDCA_C2_Error('RATE_LIMITED');}
        $tmp=$root.'/.health-'.bin2hex(random_bytes(12));$renamed=$tmp.'.ready';$f=null;
        try{
            $f=@fopen($tmp,'x');if($f===false){throw new CDCA_C2_Image_Infrastructure('IMAGE_STORAGE_UNAVAILABLE');}chmod($tmp,0600);$body='synthetic-image-health';
            if(fwrite($f,$body)!==strlen($body)||!fflush($f)||!fsync($f)){throw new CDCA_C2_Image_Infrastructure('IMAGE_STORAGE_UNAVAILABLE');}
            fclose($f);$f=null;if(!rename($tmp,$renamed)||file_get_contents($renamed)!==$body){throw new CDCA_C2_Image_Infrastructure('IMAGE_STORAGE_UNAVAILABLE');}
        }finally{if(is_resource($f)){fclose($f);}foreach([$tmp,$renamed] as $path){if(is_file($path)){unlink($path);}}flock($h,LOCK_UN);fclose($h);}
        $receipts=[];
        try{
            if(!function_exists('imagecreatetruecolor')||!function_exists('proc_open')){throw new CDCA_C2_Image_Infrastructure('IMAGE_SANITIZER_UNAVAILABLE');}
            $policy='c2-illustrations/2';$limit=CDCA_C2_Image::limit($policy);
            foreach(CDCA_C2_Limits::policy()['renditions'] as $name=>$size){
                $im=imagecreatetruecolor($size['width'],$size['height']);imagefill($im,0,0,imagecolorallocate($im,20,40,60));ob_start();if($name==='hero'){imagepng($im);$mime='image/png';}else{imagewebp($im,null,IMG_WEBP_LOSSLESS);$mime='image/webp';}$bytes=ob_get_clean();imagedestroy($im);
                // Strip encoder metadata only from this trusted self-generated probe, never from worker input.
                [, $bytes]=CDCA_C2_Image::container($bytes,true,$limit);$meta=(object)['mime'=>$mime,'width'=>$size['width'],'height'=>$size['height'],'bytes'=>strlen($bytes),'sha256'=>hash('sha256',$bytes)];
                $out=CDCA_C2_Image::sanitize($bytes,$meta,policy:$policy);$receipts[$name]=['mime'=>$mime,'width'=>$size['width'],'height'=>$size['height'],'sanitized_bytes'=>$out['receipt']['sanitized_bytes'],'metadata_removed'=>$out['receipt']['metadata_removed']];
            }
        }catch(CDCA_C2_Image_Infrastructure $e){throw $e;}catch(Throwable $e){throw new CDCA_C2_Image_Infrastructure('IMAGE_SANITIZER_UNAVAILABLE');}
        return ['status'=>'PASS','sapi'=>PHP_SAPI,'uid'=>posix_geteuid(),'storage'=>['mode'=>'0700','lock'=>true,'write_fsync_rename'=>true],'sanitizer'=>$receipts];
    }
}
