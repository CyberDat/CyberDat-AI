<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

/** Normative runtime policy, bundled mechanically from the contract. No PHP fallback values. */
final class CDCA_C2_Limits {
    public static function policy(): array {
        static $value=null;
        if($value===null){
            $path=dirname(__DIR__,2).'/resources/c2/v31/runtime-policy.json';
            if(!is_file($path)||is_link($path)){throw new RuntimeException('C2 runtime policy unavailable');}
            $value=json_decode(file_get_contents($path),true,32,JSON_THROW_ON_ERROR);
            if(($value['revision']??'')!=='c2-runtime/1'){throw new RuntimeException('C2 runtime policy revision');}
        }
        return $value;
    }
    public static function get(string $name): int {
        $v=self::policy()['limits'][$name]??null;
        if(!is_int($v)||$v<1){throw new RuntimeException('C2 runtime limit unavailable');}
        return $v;
    }
}
