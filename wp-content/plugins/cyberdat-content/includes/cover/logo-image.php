<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Untrusted logos never reach a browser as SVG. All accepted files become fresh, metadata-free RGBA PNG. */
final class CDCA_Logo_Image {
 public const MAX=1048576;
 /** Expand only literal, single-class fill/stroke color rules; never pass a stylesheet to librsvg. */
 private static function staticColors(DOMDocument $d): void {
  $root=$d->documentElement;if($root->hasAttribute('version')){CDCA_Cover_Policy::need(in_array($root->getAttribute('version'),['1.0','1.1','2.0'],true),'LOGO_SVG_UNSAFE');$root->removeAttribute('version');}
  $rules=[];foreach(iterator_to_array($d->getElementsByTagName('style')) as $style){
   CDCA_Cover_Policy::need($style->attributes->length===0||($style->attributes->length===1&&$style->getAttribute('type')==='text/css'),'LOGO_SVG_UNSAFE');
   foreach($style->childNodes as $child){CDCA_Cover_Policy::need(in_array($child->nodeType,[XML_TEXT_NODE,XML_CDATA_SECTION_NODE],true),'LOGO_SVG_UNSAFE');}
   $css=trim($style->textContent);CDCA_Cover_Policy::need(strlen($css)<=8192,'LOGO_SVG_COMPLEX');
   while($css!==''){
    CDCA_Cover_Policy::need(preg_match('/^\.([A-Za-z_][A-Za-z0-9_-]{0,63})\s*\{([^{}]*)\}\s*/s',$css,$m)===1,'LOGO_SVG_UNSAFE');$name=$m[1];CDCA_Cover_Policy::need(!isset($rules[$name])&&count($rules)<64,'LOGO_SVG_UNSAFE');$props=[];
    foreach(explode(';',$m[2]) as $declaration){if(trim($declaration)===''){continue;}CDCA_Cover_Policy::need(preg_match('/^\s*(fill|stroke)\s*:\s*(#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6}|#[0-9a-fA-F]{8}|none)\s*$/D',$declaration,$p)===1&&!isset($props[$p[1]]),'LOGO_SVG_UNSAFE');$props[$p[1]]=$p[2];}
    CDCA_Cover_Policy::need($props!==[],'LOGO_SVG_UNSAFE');$rules[$name]=$props;$css=substr($css,strlen($m[0]));
   }$style->parentNode->removeChild($style);
  }
  foreach($d->getElementsByTagName('*') as $node){if(!$node->hasAttribute('class')){continue;}$class=$node->getAttribute('class');CDCA_Cover_Policy::need(isset($rules[$class]),'LOGO_SVG_UNSAFE');foreach($rules[$class] as $property=>$value){$node->setAttribute($property,$value);}$node->removeAttribute('class');}
 }
 public static function svg(string $raw): string {
  CDCA_Cover_Policy::need(strlen($raw)<=524288&&!preg_match('/<!DOCTYPE|<!ENTITY|<\?(?!xml\s)/i',$raw),'LOGO_SVG_UNSAFE');$d=new DOMDocument();$old=libxml_use_internal_errors(true);try{$ok=$d->loadXML($raw,LIBXML_NONET|LIBXML_NOBLANKS);}finally{libxml_clear_errors();libxml_use_internal_errors($old);}CDCA_Cover_Policy::need($ok&&$d->documentElement?->localName==='svg','LOGO_SVG_UNSAFE');
  self::staticColors($d);$tags=['svg','g','defs','path','rect','circle','ellipse','line','polyline','polygon','linearGradient','radialGradient','stop','clipPath','title','desc'];$attrs=['xmlns','viewBox','width','height','x','y','x1','y1','x2','y2','cx','cy','r','rx','ry','d','points','fill','stroke','stroke-width','stroke-linecap','stroke-linejoin','fill-rule','clip-rule','opacity','fill-opacity','stroke-opacity','transform','id','offset','stop-color','stop-opacity','gradientUnits','gradientTransform','fx','fy','clip-path','preserveAspectRatio','role','aria-labelledby'];
  $nodes=$d->getElementsByTagName('*');CDCA_Cover_Policy::need($nodes->length<=4000,'LOGO_SVG_COMPLEX');foreach($nodes as $n){CDCA_Cover_Policy::need(in_array($n->localName,$tags,true)&&in_array($n->namespaceURI,['http://www.w3.org/2000/svg',null,''],true),'LOGO_SVG_UNSAFE');foreach(iterator_to_array($n->attributes) as $a){$v=$a->value;CDCA_Cover_Policy::need(in_array($a->name,$attrs,true)&&strlen($v)<=131072&&($a->name==='xmlns'?$v==='http://www.w3.org/2000/svg':!preg_match('/(?:https?:|file:|data:|javascript:|@import|expression|[\x00-\x1f])/i',$v)),'LOGO_SVG_UNSAFE');if(str_contains(strtolower($v),'url')){CDCA_Cover_Policy::need(preg_match('/^url\(#[A-Za-z_][A-Za-z0-9_.-]*\)$/D',$v)===1,'LOGO_SVG_UNSAFE');}}}
  // Processing instructions can reference stylesheets. Keep only the allowlisted element tree.
  return $d->saveXML($d->documentElement);
 }
 public static function child(array $cmd,string $input,int $max=2097152,array $env=[]): string {
  $p=proc_open($cmd,[['pipe','r'],['pipe','w'],['file','/dev/null','w']],$pipes,null,$env);CDCA_Cover_Policy::need(is_resource($p),'LOGO_CODEC_UNAVAILABLE');$end=microtime(true)+5;$sent=0;$out='';$exit=null;foreach($pipes as $pipe){stream_set_blocking($pipe,false);}try{while(true){CDCA_Cover_Policy::need(microtime(true)<$end,'LOGO_CODEC_TIMEOUT');if(isset($pipes[0])){$n=fwrite($pipes[0],substr($input,$sent,32768));CDCA_Cover_Policy::need($n!==false,'LOGO_DECODE');$sent+=$n;if($sent===strlen($input)){fclose($pipes[0]);unset($pipes[0]);}}$out.=fread($pipes[1],32768);CDCA_Cover_Policy::need(strlen($out)<=$max,'LOGO_SIZE');$s=proc_get_status($p);if(!$s['running']){$exit=$s['exitcode'];$out.=stream_get_contents($pipes[1]);break;}usleep(1000);}}finally{foreach($pipes as $pipe){fclose($pipe);}if($exit===null){proc_terminate($p,9);}proc_close($p);}CDCA_Cover_Policy::need($exit===0&&$out!==''&&strlen($out)<=$max,'LOGO_DECODE');return $out;
 }
 public static function clean(string $raw,string $type,?string $rsvg=null,bool $requireTransparent=false): array {
  CDCA_Cover_Policy::need(strlen($raw)>0&&strlen($raw)<=self::MAX,'LOGO_SIZE');$looksSvg=preg_match('/^\s*(?:<\?xml[^>]*>\s*)?<svg\b/i',$raw)===1;
  if($looksSvg){CDCA_Cover_Policy::need(in_array($type,['image/svg+xml','application/xml','text/xml'],true),'LOGO_MIME');$svg=self::svg($raw);$binary='/usr/bin/rsvg-convert';$env=['PATH'=>'/usr/bin:/bin'];if(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli'&&$rsvg!==null){$binary=$rsvg;$env['LD_LIBRARY_PATH']=getenv('CDCA_COVER_TEST_RSVG_LIBS')?:'';}CDCA_Cover_Policy::need(is_executable($binary),'LOGO_RASTERIZER_UNAVAILABLE');$raw=self::child(['/usr/bin/prlimit','--as=268435456','--cpu=3','--',$binary,'--format=png','--width=512','--height=256','--keep-aspect-ratio'],$svg,2097152,$env);$type='image/png';}
  $info=@getimagesizefromstring($raw);CDCA_Cover_Policy::need($info&&in_array($info['mime'],['image/png','image/webp','image/jpeg'],true)&&$info['mime']===$type,'LOGO_MIME');CDCA_Cover_Policy::need($info[0]>=8&&$info[1]>=8&&$info[0]<=2048&&$info[1]<=2048,'LOGO_DIMENSIONS');
  $out=self::child(['/usr/bin/php','-d','memory_limit=128M','-d','max_execution_time=4',__DIR__.'/logo-codec.php'],$raw,2097152,$requireTransparent?['CDCA_LOGO_REQUIRE_ALPHA'=>'1']:[]);CDCA_Cover_Policy::need($out!=='LOGO_NOT_TRANSPARENT','LOGO_NOT_TRANSPARENT');$i=@getimagesizefromstring($out);CDCA_Cover_Policy::need($i&&$i['mime']==='image/png'&&$i[0]===$info[0]&&$i[1]===$info[1],'LOGO_DECODE');return ['bytes'=>$out,'sha256'=>hash('sha256',$out),'mime'=>'image/png','width'=>$i[0],'height'=>$i[1],'metadata_removed'=>true,'transparent_logo'=>$requireTransparent];
 }
}
