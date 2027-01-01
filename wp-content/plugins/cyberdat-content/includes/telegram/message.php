<?php
/**
 * How an article looks in Telegram: the cover with title and subtitle, then the short version and the notes, then the whole article in
 * quotes that open on a press, at the end what happens to it and the buttons. Texts of an article are data: they are escaped, and an
 * address, a name with @ or a path in them does not become something to press on.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_TG_Message {
 /** Telegram counts UTF-16 units: 4096 in a message, 1024 under a picture. The end of the last message has room of its own. */
 private const TEXT=3500,CAPTION=1000,END=500;
 private const JOIN="\u{2060}";

 public static function units(string $t): int {return intdiv(strlen(mb_convert_encoding($t,'UTF-16LE','UTF-8')),2);}
 public static function clip(string $t,int $max): string {if(self::units($t)<=$max){return $t;}$t=mb_substr($t,0,$max-1);while(self::units($t)>$max-1){$t=mb_substr($t,0,-1);}return rtrim($t).'…';}
 /** Words of an article or of a source. */
 public static function plain(string $t): string {
  $t=(string)preg_replace('/[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{FEFF}]/u','',$t);
  $t=(string)preg_replace('~://~u',':'.self::JOIN.'//'.self::JOIN,$t);$t=(string)preg_replace('/(?<=[\p{L}\p{N}_-])\.(?=\p{L}{2})/u','.'.self::JOIN,$t);
  return (string)preg_replace('~(?<![\p{L}\p{N}_/])([@/#$])(?=[\p{L}\p{N}_])~u','$1'.self::JOIN,(string)preg_replace('/@(?=[\p{L}\p{N}])/u','@'.self::JOIN,$t));
 }
 public static function html(string $t): string {return str_replace(['&','<','>','"'],['&amp;','&lt;','&gt;','&quot;'],$t);}
 /** One line of a message: its words, its form (b, i or none), whether it stands in the quote. $lead: a bold beginning. */
 private static function line(string $text,string $form='',bool $quote=false,string $lead=''): array {return ['text'=>$text,'form'=>$form,'quote'=>$quote,'lead'=>$lead];}

 /** The article as lines. $short: only the short version. */
 private static function lines(array $blocks,bool $short): array {
  $out=[];$first=null;$columns=[];$step=0;$in=false;$gap=static function()use(&$out,$short): void {if($out&&!$short){$out[]=self::line('','',true);}};$q=!$short;
  foreach($blocks as $b){
   if($b['kind']==='head'){$is=self::isShort($b['parts'][0]);$in=$is&&$first===null;if($in){$first=true;}}
   if($short!==$in||in_array($b['kind'],['title','dek'],true)){continue;}$p=array_map(self::plain(...),$b['parts']);
   switch($b['kind']){
    case 'head':$step=0;$columns=[];if(!$short){$gap();$out[]=self::line($p[0],'b',$q);}break;
    case 'sub':$gap();$out[]=self::line($p[0],'b',$q);break;
    case 'item':$out[]=self::line('• '.$p[0],'',$q);break;
    case 'step':$step++;$out[]=self::line($p[1]===''?'':' '.$p[1],'',$q,$step.'. '.rtrim($p[0],'.').'.');break;
    case 'columns':$columns=$p;break;
    case 'row':$rest=[];foreach(array_slice($p,1) as $i=>$cell){if($cell!==''){$rest[]=(($columns[$i+1]??'')===''?'':mb_strtolower(mb_substr($columns[$i+1],0,1)).mb_substr($columns[$i+1],1).': ').$cell;}}$out[]=self::line($rest?' — '.implode('; ',$rest):'','',$q,'• '.$p[0]);break;
    case 'fact':$out[]=self::line($p[1]===''?'':' '.$p[1],'',$q,$p[0].':');break;
    case 'note':$out[]=self::line($p[0],'i',$q);break;
    case 'source':$host=(string)parse_url($b['parts'][1],PHP_URL_HOST);$out[]=self::line('• '.$p[0].($host===''||str_contains($b['parts'][0],$host)?'':' ('.self::plain($host).')').(($p[2]??'')===''?'':', '.$p[2]),'',$q);break;
    case 'code':$out[]=self::line($p[0],'',$q);break;
    default:$gap();$out[]=self::line($p[0],'',$q);
   }
  }
  return $out;
 }
 private static function isShort(string $head): bool {return in_array($head,['In 30 seconds','Коротко'],true);}

 private static function render(array $lines): array {
  $html='';$plain=[];$open=false;
  foreach($lines as $i=>$l){
   if($open&&!$l['quote']){$html.='</blockquote>';$open=false;}if($i>0){$html.="\n";}if($l['quote']&&!$open){$html.='<blockquote expandable>';$open=true;}
   $t=self::html($l['text']);$html.=($l['lead']===''?'':'<b>'.self::html($l['lead']).'</b>').($l['form']===''||$t===''?$t:'<'.$l['form'].'>'.$t.'</'.$l['form'].'>');$plain[]=$l['lead'].$l['text'];
  }
  return [$html.($open?'</blockquote>':''),implode("\n",$plain)];
 }
 /** A line longer than a message goes on in the next one, cut at a sentence or at least at a word. */
 private static function pieces(array $line,int $max): array {
  $out=[];while(self::units($line['lead'].$line['text'])>$max){
   $room=$max-self::units($line['lead']);$cut=mb_substr($line['text'],0,$room);while(self::units($cut)>$room){$cut=mb_substr($cut,0,-1);}
   $at=max((int)mb_strrpos($cut,'. ')+1,(int)mb_strrpos($cut,"\n"));if($at<$room/2){$at=(int)mb_strrpos($cut,' ');}if($at<1){$at=mb_strlen($cut);}
   $out[]=['text'=>rtrim(mb_substr($line['text'],0,$at))]+$line;$line=['text'=>ltrim(mb_substr($line['text'],$at)),'lead'=>'']+$line;
  }
  $out[]=$line;return $out;
 }
 /**
  * @param array{blocks:array,photo:string,notes:list<string>,marks:list<string>,source:list<string>,end:list<string>,keys:list,picks:list} $c  picks: the buttons under the cover
  * @return list<array{kind:string,html:string,plain:string,photo:string,keys:list}> in the order of the chat; the buttons are under the last one
  */
 public static function compose(array $c): array {
  $title='';$dek='';foreach($c['blocks'] as $b){if($b['kind']==='title'){$title=self::clip(self::plain($b['parts'][0]),400);}elseif($b['kind']==='dek'&&$dek===''){$dek=self::plain($b['parts'][0]);}}
  $top=[self::line($title,'b')];$fits=self::units($title.$dek)+2<=self::CAPTION;$lines=[];if($dek!==''&&$fits){$top[]=self::line('');$top[]=self::line($dek);}elseif($dek!==''){$lines[]=self::line($dek);$lines[]=self::line('');}
  [$html,$plain]=self::render($top);$out=[['kind'=>$c['photo']===''?'text':'photo','html'=>$html,'plain'=>$plain,'photo'=>$c['photo'],'keys'=>$c['photo']===''?[]:($c['picks']??[])]];
  $block=static function(string $head,array $texts)use(&$lines): void {if(!$texts){return;}if($lines&&end($lines)['text'].end($lines)['lead']!==''){$lines[]=self::line('');}if($head!==''){$lines[]=self::line($head,'b');}foreach($texts as $t){$lines[]=is_array($t)?$t:self::line($t);}};
  $block('',array_map(static fn($t)=>self::line($t,'i'),$c['notes']));$block('Коротко',self::lines($c['blocks'],true));$block('⚠️ Проверьте',$c['marks']);$block('🔄 Источник обновился после написания',$c['source']);
  $all=self::lines($c['blocks'],false);if($all){$block('Статья целиком',$all);}
  $page=[];$size=0;$close=static function()use(&$page,&$out): void {while($page&&end($page)['text'].end($page)['lead']===''){array_pop($page);}if($page){[$h,$p]=self::render($page);$out[]=['kind'=>'text','html'=>$h,'plain'=>$p,'photo'=>'','keys'=>[]];}$page=[];};
  foreach($lines as $line){foreach(self::pieces($line,self::TEXT-1) as $l){
   $n=self::units($l['lead'].$l['text'])+1;if($size+$n>self::TEXT){$close();$size=0;}if(!$page&&$l['text'].$l['lead']===''){continue;}$page[]=$l;$size+=$n;
  }}
  $left=self::END;foreach($c['end'] as $i=>$t){if($left<10){break;}$t=self::clip($t,$left);$left-=self::units($t)+2;if($i===0){$page[]=self::line('');}$page[]=self::line($t,$i===0?'b':'');}
  $close();$out[count($out)-1]['keys']=$c['keys'];return $out;
 }

 // ---- the notes of the server about the article, the same as on the card
 public static function marks(array $doc,array $snapshot): array {
  $marks=array_values(array_filter(CDCA_C2_Page::is($doc)?cdca_page_marks($doc,$snapshot):(class_exists('CDCA_AI_Document',false)&&CDCA_AI_Document::is($doc)?CDCA_AI_Document::marks($doc,$snapshot):[]),static fn($m)=>$m['visible']));
  $out=[];foreach(array_slice($marks,0,6) as $m){$out[]=self::line(' '.self::clip(self::plain(trim($m['wrong'].' '.$m['todo'].(($m['text']??'')===''?'':' «'.self::clip($m['text'],160).'»'))),420),'',false,'• '.cdca_page_mark_place($m['place']).'.');}
  if(count($marks)>6){$out[]=self::line('Ещё '.(count($marks)-6).', они на карточке на сайте.');}return $out;
 }
 public static function source(array $rows): array {
  $out=[];foreach(array_slice($rows,0,5) as $r){$out[]=self::line(self::plain(' '.self::clip((string)$r['was'],160).' → '.self::clip((string)$r['now'],160)),'',false,'• '.$r['what'].($r['cve']!==null?', '.$r['cve']:'').':');}
  if(count($rows)>5){$out[]=self::line('Других изменений: '.(count($rows)-5).'.');}return $out;
 }
}
