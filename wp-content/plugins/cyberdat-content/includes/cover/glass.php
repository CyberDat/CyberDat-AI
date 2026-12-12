<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Native GD compositor: frosted photo, bounded perspective strips and text; no browser, network or executable markup. */
final class CDCA_Cover_Glass {
    private static function font(string $face): string {return dirname(__DIR__,2).'/resources/cover/'.($face==='mono'?'DejaVuSansMono.ttf':'SpaceGrotesk-'.($face==='bold'?'Bold':'Regular').'.ttf');}
    private static function measure(string $s,float $size,string $face='regular'): array {$b=imagettfbbox($size,0,self::font($face),$s);CDCA_Cover_Policy::need(is_array($b),'COVER_FONT_UNAVAILABLE');return ['width'=>max($b[0],$b[2],$b[4],$b[6])-min($b[0],$b[2],$b[4],$b[6]),'height'=>max($b[1],$b[3],$b[5],$b[7])-min($b[1],$b[3],$b[5],$b[7]),'ascent'=>-min($b[1],$b[3],$b[5],$b[7])];}
    private static function color($im,string $hex,int $alpha=0): int {return imagecolorallocatealpha($im,hexdec(substr($hex,0,2)),hexdec(substr($hex,2,2)),hexdec(substr($hex,4,2)),$alpha);}
    private static function canvas(int $w,int $h){$im=imagecreatetruecolor($w,$h);imagealphablending($im,false);imagesavealpha($im,true);imagefill($im,0,0,self::color($im,'000000',127));imagealphablending($im,true);return $im;}
    private static function wrap(string $text,float $size,int $width,string $face='regular',int $limit=8): array {
        if($face==='mono'){$lines=[];$line='';foreach(preg_split('/( +)/u',$text,-1,PREG_SPLIT_DELIM_CAPTURE|PREG_SPLIT_NO_EMPTY) as $token){if(self::measure($line.$token,$size,$face)['width']>$width&&$line!==''){$lines[]=$line;$line='';}foreach(mb_str_split($token) as $ch){if(self::measure($line.$ch,$size,$face)['width']>$width&&$line!==''){$lines[]=$line;$line='';}$line.=$ch;}}if($line!==''){$lines[]=$line;}CDCA_Cover_Policy::need(count($lines)<=$limit,'COVER_PANEL_TEXT_TOO_LONG');return $lines;}
        $lines=[];$line='';foreach(preg_split('/\s+/u',trim($text)) as $word){$next=$line===''?$word:$line.' '.$word;if(self::measure($next,$size,$face)['width']>$width&&$line!==''){$lines[]=$line;$line='';}
            if(self::measure($word,$size,$face)['width']>$width){foreach(mb_str_split($word) as $ch){if(self::measure($line.$ch,$size,$face)['width']>$width&&$line!==''){$lines[]=$line;$line='';}$line.=$ch;}}else{$line=$line===''?$word:$line.' '.$word;}}
        if($line!==''){$lines[]=$line;}CDCA_Cover_Policy::need(count($lines)<=$limit,'COVER_PANEL_TEXT_TOO_LONG');return $lines;
    }
    /** Headings never break a word; caller steps the type size down until <=2 lines. */
    private static function words(string $text,float $size,int $width,int $limit=2): array {
        $lines=[];$line='';foreach(preg_split('/\s+/u',trim($text)) as $word){
            CDCA_Cover_Policy::need(self::measure($word,$size,'bold')['width']<=$width,'COVER_PANEL_TEXT_TOO_LONG');
            $next=$line===''?$word:$line.' '.$word;if(self::measure($next,$size,'bold')['width']>$width){$lines[]=$line;$line=$word;}else{$line=$next;}
        }if($line!==''){$lines[]=$line;}CDCA_Cover_Policy::need(count($lines)<=$limit,'COVER_PANEL_TEXT_TOO_LONG');return $lines;
    }
    private static function heroBox(array $panel,int $w): array {
        $p=30;$y=$p;$nodes=[];self::node($nodes,$panel['title'],27,$p,$y,$w-2*$p,'bold','accent',1);$y+=16;
        if($panel['kind']==='versions'){
            $fixedOnly=$panel['fixed_only']??false;
            if(!$fixedOnly){$hy=$y;self::node($nodes,'VULNERABLE',22,$p,$hy,(int)($w*.55)-$p,'bold','FF8A7C',1);$hy=$y;self::node($nodes,'FIXED',22,(int)($w*.61),$hy,(int)($w*.39)-$p,'bold','5FE3A1',1);$y+=42;}
            foreach($panel['rows'] as $row){
                // The component/branch gets its own row; no combined stable/latest range.
                self::node($nodes,$row['component'],29,$p,$y,$w-2*$p,'bold','D6E4EF',2);$left=$y;$right=$y;
                if(!$fixedOnly){self::node($nodes,$row['vulnerable'],32,$p,$left,(int)($w*.55)-$p,'regular','FF8A7C',2);}
                self::node($nodes,$row['fixed'],32,$fixedOnly?$p:(int)($w*.61),$right,$fixedOnly?$w-2*$p:(int)($w*.39)-$p,'bold','5FE3A1',2);$y=max($left,$right)+12;
            }
        }elseif($panel['kind']==='threat'){
            $impactSize=45;while(true){try{self::wrap($panel['rows'][0]['value'],$impactSize,$w-2*$p,'bold',2);break;}catch(RuntimeException $e){if($e->getMessage()!=='COVER_PANEL_TEXT_TOO_LONG'||$impactSize<=39){throw $e;}$impactSize-=2;}}
            self::node($nodes,$panel['rows'][0]['value'],$impactSize,$p,$y,$w-2*$p,'bold','E9F6F5',2);$y+=18;
            if(!empty($panel['chips'])){self::node($nodes,implode('  ·  ',$panel['chips']),24,$p,$y,$w-2*$p,'bold','FF8A7C',2);$y+=14;}
            foreach($panel['milestones']??[] as $e){self::node($nodes,$e['label'].' · '.$e['date'],23,$p,$y,$w-2*$p,'regular','BBD4DA',1);}
        }elseif($panel['kind']==='model'){
            $col=(int)(($w-2*$p-30)/2);$base=$y;$bottom=$y;
            foreach($panel['rows'] as $i=>$row){$rx=$p+($i%2)*($col+30);$ry=$base;self::node($nodes,$row['label'],23,$rx,$ry,$col,'bold','9AB5BF',1);self::node($nodes,$row['value'],40,$rx,$ry,$col,'regular','E9F6F5',2);$bottom=max($bottom,$ry);if($i%2===1){$base=$bottom+16;}}
            $y=$bottom+8;
        }elseif($panel['kind']==='benchmark'){
            $r=$panel['rows'][0];self::node($nodes,$r['label'],25,$p,$y,$w-2*$p,'bold','9AB5BF',2);self::node($nodes,$r['value'],40,$p,$y,$w-2*$p,'bold','E9F6F5',1);$y+=10;
            $ids=array_values(array_unique(array_column($panel['proof'],'source_id')));self::node($nodes,'Source: '.implode(' · ',$ids),23,$p,$y,$w-2*$p,'regular','9AB5BF',1);
        }else{
            foreach($panel['rows'] as $row){if($row['label']!==''){self::node($nodes,$row['label'],24,$p,$y,$w-2*$p,'bold','9AB5BF',2);}$mono=$panel['mono']??false;self::node($nodes,$row['value'],$mono?33:40,$p,$y,$w-2*$p,$mono?'mono':'regular',$mono?'7FE0D8':'E9F6F5',4);$y+=12;}
        }
        return ['width'=>$w,'height'=>$y+$p,'nodes'=>$nodes,'data'=>$panel];
    }
    private static function node(array &$nodes,string $text,float $size,int $x,int &$y,int $width,string $face='regular',string $color='E9F6F5',int $limit=8): int {
        $lines=self::wrap($text,$size,$width,$face,$limit);$height=(int)ceil($size*1.48);foreach($lines as $line){$nodes[]=['text'=>$line,'size'=>$size,'x'=>$x,'y'=>$y,'face'=>$face,'color'=>$color];$y+=$height;}return count($lines);
    }
    private static function box(array $panel,int $w,bool $social): array {
        $p=$social?24:26;$y=$p;$nodes=[];$accent='accent';self::node($nodes,$panel['title'],$social?28:15,$p,$y,$w-2*$p,'bold','accent',2);$y+=$social?18:12;
        if($panel['kind']==='versions'){
            $hy=$y;self::node($nodes,'VULNERABLE',$social?24:12,$p,$hy,(int)(($w-2*$p)*.57),'bold','FF8A7C',1);$hy=$y;self::node($nodes,'FIXED',$social?24:12,(int)($w*.62),$hy,(int)($w*.35)-$p,'bold','5FE3A1',1);$y+=$social?42:25;
            foreach($panel['rows'] as $row){self::node($nodes,$row['component'],$social?28:17,$p,$y,$w-2*$p,'bold','D6E4EF',2);$left=$y;$right=$y;self::node($nodes,$row['vulnerable'],$social?32:18,$p,$left,(int)(($w-2*$p)*.57),'regular','FF8A7C',4);self::node($nodes,$row['fixed'],$social?32:18,(int)($w*.62),$right,(int)($w*.35)-$p,'bold','5FE3A1',4);$y=max($left,$right)+($social?14:12);}
        }elseif($panel['kind']==='threat'){
            self::node($nodes,$panel['rows'][0]['value'],$social?32:25,$p,$y,$w-2*$p,'bold','E9F6F5',$social?5:3);$y+=$social?16:12;
            if(!empty($panel['chips'])){self::node($nodes,implode('  ·  ',$panel['chips']),$social?25:13,$p,$y,$w-2*$p,'bold','FF8A7C',$social?3:2);$y+=$social?16:12;}
            if(!empty($panel['milestones'])){self::node($nodes,'KNOWN DATES',$social?22:10,$p,$y,$w-2*$p,'bold','9AB5BF',1);$events=$panel['milestones'];usort($events,static fn($a,$b)=>strcmp($a['date'],$b['date']));foreach($events as $e){self::node($nodes,$e['label'].' · '.$e['date'],$social?25:12,$p,$y,$w-2*$p,'regular','BBD4DA',2);}}
        }else{
            foreach($panel['rows'] as $row){if($row['label']!==''){self::node($nodes,$row['label'],$social?24:13,$p,$y,$w-2*$p,'bold','9AB5BF',2);}$face=($panel['mono']??false)?'mono':($panel['kind']==='benchmark'?'bold':'regular');self::node($nodes,$row['value'],$social?32:($face==='mono'?18:22),$p,$y,$w-2*$p,$face,$panel['kind']==='command'?'7FE0D8':'E9F6F5',$social?5:4);$y+=$social?18:12;}
        }
        return ['width'=>$w,'height'=>$y+$p,'nodes'=>$nodes,'data'=>$panel];
    }
    public static function layout(array $facts,string $line,int $w,int $h,string $style,?string $vendor=null): array {
        CDCA_Cover_Policy::line($line);$social=$w===1200;$panels=$social?CDCA_Cover_Panels::social($facts['panels']??[],$style):CDCA_Cover_Panels::hero($facts['panels']??[]);CDCA_Cover_Policy::need($panels!==[],'COVER_GLASS_FACTS_REQUIRED');
        $boxes=[];foreach($panels as $i=>$panel){$width=$social?610:($i===0?790:($i===1?820:740));$box=$social?self::box($panel,$width,true):self::heroBox($panel,$width);$boxes[]=$box;}
        if($social){CDCA_Cover_Policy::need($boxes[0]['height']<=560,'COVER_PANEL_TEXT_TOO_LONG');$boxes[0]+=['x'=>555,'y'=>(int)max(18,(610-$boxes[0]['height'])/2)];}
        else{$total=array_sum(array_column($boxes,'height'))+22*(count($boxes)-1);CDCA_Cover_Policy::need($total<=810,'COVER_PANEL_TEXT_TOO_LONG');$y=(int)((900-$total)/2);foreach($boxes as $i=>&$box){$box+=['x'=>$i===0?780:($i===1?735:815),'y'=>$y,'rotate_y'=>-24,'rotate_x'=>6,'depth'=>[40,120,0][$i]];$y+=$box['height']+22;}unset($box);
            // Shift the complete projected panel group into a safe frame; never crop a perspective corner.
            $quads=array_map([self::class,'quad'],$boxes);$points=array_merge(...$quads);$minX=min(array_column($points,0));$maxX=max(array_column($points,0));$minY=min(array_column($points,1));$maxY=max(array_column($points,1));
            CDCA_Cover_Policy::need($maxX-$minX<=850&&$maxY-$minY<=860,'COVER_PANEL_TEXT_TOO_LONG');$dx=$maxX>1574?1574-$maxX:0;$dy=$minY<20?20-$minY:($maxY>880?880-$maxY:0);
            foreach($boxes as &$box){$box['x']+=(int)floor($dx);$box['y']+=(int)ceil($dy);$box['quad']=self::quad($box);}unset($box);
        }
        $x=$social?40:80;$leftW=$social?490:620;$size=$social?47.0:64.0;$title=null;$logo=null;$subSize=$social?24.0:28.0;
        do{$height=(int)ceil($size*1.5);$reserve=0;$logo=null;if($vendor){$dim=getimagesize($vendor);CDCA_Cover_Policy::need($dim&&$dim['mime']==='image/png','LOGO_MIME');$scale=min($height/$dim[1],$height*1.4/$dim[0],1);$logo=['width'=>(int)round($dim[0]*$scale),'height'=>(int)round($dim[1]*$scale)];$reserve=$logo['width']+18;}
            try{$lines=$social?self::wrap($facts['product'],$size,$leftW-$reserve,'bold',6):self::words($facts['product'],$size,$leftW-$reserve,2);$sub=self::wrap($line,$subSize,$leftW,'regular',2);if(count($sub)===2){$words=explode(' ',$line);$best=PHP_INT_MAX;for($cut=1;$cut<count($words);$cut++){$a=implode(' ',array_slice($words,0,$cut));$b=implode(' ',array_slice($words,$cut));$aw=self::measure($a,$subSize)['width'];$bw=self::measure($b,$subSize)['width'];if(max($aw,$bw)<=$leftW&&abs($aw-$bw)<$best){$sub=[$a,$b];$best=abs($aw-$bw);}}}$total=32+24+count($lines)*$height+22+count($sub)*(int)ceil($subSize*1.5);if($total<=($social?470:610)){$title=['x'=>$x+$reserve,'size'=>$size,'line_height'=>$height,'lines'=>$lines];break;}}catch(RuntimeException $e){if($e->getMessage()!=='COVER_PANEL_TEXT_TOO_LONG'){throw $e;}}$size-=2;
        }while($size>=($social?32:20));CDCA_Cover_Policy::need($title!==null,'COVER_LAYOUT_REQUIRES_EDIT');$top=(int)max(40,($h*.96-$total)/2);$title['y']=$top+56;if($logo){$logo+=['x'=>$x,'y'=>$title['y']];}$eventY=$title['y']+count($title['lines'])*$title['line_height']+22;
        return ['template'=>'glass','revision'=>CDCA_Cover_Policy::REVISION,'rubric'=>['x'=>$x+18,'y'=>$top,'size'=>$social?17:19],'accent'=>['x'=>$x,'y'=>$top,'height'=>27],'title'=>$title,'event'=>['x'=>$x,'y'=>$eventY,'lines'=>$sub,'size'=>$subSize,'line_height'=>(int)ceil($subSize*1.5)],'vendor_logo'=>$logo,'cyberdat_logo'=>['x'=>$x,'y'=>(int)($h*.86),'width'=>$social?150:200,'height'=>$social?48:64],'footer_logos'=>['CyberDat'],'panels'=>$boxes,'social_panel_count'=>count($boxes),'panel_value_size'=>32,'panel_cap_height_at_400'=>self::measure('11.4.14',$social?32:18,'bold')['height']*400/$w];
    }
    private static function drawText($im,array $node,int $scale=1,string $accent='7FE0D8'): void {$m=self::measure($node['text'],$node['size']*$scale,$node['face']);imagettftext($im,$node['size']*$scale,0,$node['x']*$scale,$node['y']*$scale+$m['ascent'],self::color($im,$node['color']==='accent'?$accent:$node['color']),self::font($node['face']),$node['text']);}
    private static function round($im,int $w,int $h,int $r,string $color,int $alpha=0,bool $outline=false): void {
        $c=self::color($im,$color,$alpha);if(!$outline){imagefilledrectangle($im,$r,0,$w-$r-1,$h-1,$c);imagefilledrectangle($im,0,$r,$w-1,$h-$r-1,$c);foreach([[$r,$r],[$w-$r-1,$r],[$r,$h-$r-1],[$w-$r-1,$h-$r-1]] as [$x,$y]){imagefilledellipse($im,$x,$y,2*$r,2*$r,$c);}}
        else{imageline($im,$r,0,$w-$r-1,0,$c);imageline($im,$r,$h-1,$w-$r-1,$h-1,$c);imageline($im,0,$r,0,$h-$r-1,$c);imageline($im,$w-1,$r,$w-1,$h-$r-1,$c);imagearc($im,$r,$r,2*$r,2*$r,180,270,$c);imagearc($im,$w-$r-1,$r,2*$r,2*$r,270,360,$c);imagearc($im,$r,$h-$r-1,2*$r,2*$r,90,180,$c);imagearc($im,$w-$r-1,$h-$r-1,2*$r,2*$r,0,90,$c);}}
    private static function panel($im,array $box,string $accent,bool $social): void {
        if(!$social){self::heroPanel($im,$box,$accent);return;}
        $w=$box['width'];$h=$box['height'];$texture=self::canvas($w*2,$h*2);$small=imagecreatetruecolor(max(1,(int)($w/12)),max(1,(int)($h/12)));imagecopyresampled($small,$im,0,0,$box['x'],$box['y'],imagesx($small),imagesy($small),$w,$h);for($i=0;$i<6;$i++){imagefilter($small,IMG_FILTER_GAUSSIAN_BLUR);}imagecopyresampled($texture,$small,0,0,0,0,$w*2,$h*2,imagesx($small),imagesy($small));imagedestroy($small);imagefilledrectangle($texture,0,0,$w*2-1,$h*2-1,self::color($texture,'09131D',27));
        for($y=0;$y<$h*2;$y++){imageline($texture,0,$y,$w*2-1,$y,self::color($texture,'27404F',100+(int)(25*$y/($h*2))));}foreach($box['nodes'] as $node){self::drawText($texture,$node,2,$accent);}self::round($texture,$w*2,$h*2,30,$accent,65,true);
        // Clear rounded corners before projection; transparent pixels never turn into black rectangles.
        imagealphablending($texture,false);$transparent=self::color($texture,'000000',127);for($y=0;$y<30;$y++){for($x=0;$x<30;$x++){if(($x-30)**2+($y-30)**2>900){foreach([[$x,$y],[$w*2-1-$x,$y],[$x,$h*2-1-$y],[$w*2-1-$x,$h*2-1-$y]] as [$px,$py]){imagesetpixel($texture,$px,$py,$transparent);}}}}imagealphablending($texture,true);
        for($spread=12;$spread>=0;$spread-=2){$shadow=self::canvas($w+2*$spread,$h+2*$spread);imagealphablending($shadow,false);self::round($shadow,$w+2*$spread,$h+2*$spread,18+$spread,'000000',116);imagecopy($im,$shadow,$box['x']+10-$spread,$box['y']+18-$spread,0,0,imagesx($shadow),imagesy($shadow));imagedestroy($shadow);}
        // Weak perspective, baked in pixels. Social uses a smaller angle to keep 400px text readable.
        for($x=0;$x<$w;$x++){$t=$x/max(1,$w-1);$u=$t/(1+.08*(1-$t));$top=(int)round(($social?7:13)*(1-$t));$height=(int)round($h*(1-($social?.025:.045)*$t));imagecopyresampled($im,$texture,$box['x']+$x,$box['y']+$top,(int)($u*($w*2-2)),0,1,$height,2,$h*2);}imagedestroy($texture);
    }
    /** Pinhole camera projection: rotateY -24deg, rotateX 6deg and independent translateZ. */
    public static function quad(array $box): array {
        $a=deg2rad($box['rotate_y']);$b=deg2rad($box['rotate_x']);$w=$box['width'];$h=$box['height'];$out=[];
        foreach([[0,0],[$w,0],[$w,$h],[0,$h]] as [$px,$py]){$x=$px-$w/2;$y=$py-$h/2;$xx=cos($a)*$x;$z=-sin($a)*$x;$yy=cos($b)*$y-sin($b)*$z;$zz=sin($b)*$y+cos($b)*$z;$k=1600/(1600-$zz-$box['depth']);$out[]=[$box['x']+$w/2+$k*$xx,$box['y']+$h/2+$k*$yy];}return $out;
    }
    private static function heroPanel($im,array $box,string $accent): void {
        $w=$box['width'];$h=$box['height'];$quad=self::quad($box);$texture=self::canvas($w*2,$h*2);
        $small=imagecreatetruecolor(max(1,(int)($w/12)),max(1,(int)($h/12)));imagecopyresampled($small,$im,0,0,$box['x'],$box['y'],imagesx($small),imagesy($small),$w,$h);for($i=0;$i<6;$i++){imagefilter($small,IMG_FILTER_GAUSSIAN_BLUR);}imagecopyresampled($texture,$small,0,0,0,0,$w*2,$h*2,imagesx($small),imagesy($small));imagedestroy($small);
        imagefilledrectangle($texture,0,0,$w*2-1,$h*2-1,self::color($texture,'08141E',38));for($y=0;$y<$h*2;$y++){imageline($texture,0,$y,$w*2-1,$y,self::color($texture,'365060',105+(int)(20*$y/($h*2))));}
        foreach($box['nodes'] as $node){self::drawText($texture,$node,2,$accent);}self::round($texture,$w*2,$h*2,34,$accent,45,true);imageline($texture,35,2,$w*2-36,2,self::color($texture,'E7FAFF',97));
        imagealphablending($texture,false);$transparent=self::color($texture,'000000',127);for($y=0;$y<34;$y++){for($x=0;$x<34;$x++){if(($x-34)**2+($y-34)**2>1156){foreach([[$x,$y],[$w*2-1-$x,$y],[$x,$h*2-1-$y],[$w*2-1-$x,$h*2-1-$y]] as [$px,$py]){imagesetpixel($texture,$px,$py,$transparent);}}}}imagealphablending($texture,true);
        // A layered transparent penumbra. GD's RGB-only blur must not leave a hard alpha polygon.
        $cx=array_sum(array_column($quad,0))/4;$cy=array_sum(array_column($quad,1))/4;
        for($spread=28;$spread>=0;$spread-=2){$shadow=self::canvas(1600,900);$points=[];foreach($quad as [$qx,$qy]){$dx=$qx-$cx;$dy=$qy-$cy;$r=max(1,sqrt($dx*$dx+$dy*$dy));$points[]=(int)round($qx+12+$spread*$dx/$r);$points[]=(int)round($qy+20+$spread*$dy/$r);}imagefilledpolygon($shadow,$points,self::color($shadow,'000000',122));imagecopy($im,$shadow,0,0,0,0,1600,900);imagedestroy($shadow);}
        // Unit-square -> projected quadrilateral homography, inverted for hole-free pixel sampling.
        [[$x0,$y0],[$x1,$y1],[$x2,$y2],[$x3,$y3]]=$quad;$dx1=$x1-$x2;$dx2=$x3-$x2;$dx3=$x0-$x1+$x2-$x3;$dy1=$y1-$y2;$dy2=$y3-$y2;$dy3=$y0-$y1+$y2-$y3;$det=$dx1*$dy2-$dx2*$dy1;
        CDCA_Cover_Policy::need(abs($det)>0.001,'COVER_LAYOUT_REQUIRES_EDIT');$g=($dx3*$dy2-$dx2*$dy3)/$det;$j=($dx1*$dy3-$dx3*$dy1)/$det;
        $a=$x1-$x0+$g*$x1;$b=$x3-$x0+$j*$x3;$c=$x0;$d=$y1-$y0+$g*$y1;$e=$y3-$y0+$j*$y3;$f=$y0;
        $A=$e-$f*$j;$B=$c*$j-$b;$C=$b*$f-$c*$e;$D=$f*$g-$d;$E=$a-$c*$g;$F=$c*$d-$a*$f;$G=$d*$j-$e*$g;$H=$b*$g-$a*$j;$I=$a*$e-$b*$d;
        $minX=max(0,(int)floor(min(array_column($quad,0))));$maxX=min(1599,(int)ceil(max(array_column($quad,0))));$minY=max(0,(int)floor(min(array_column($quad,1))));$maxY=min(899,(int)ceil(max(array_column($quad,1))));
        // Project at 2x and area-resample once: smooth text, diagonal borders and rounded corners.
        $pw=$maxX-$minX+1;$ph=$maxY-$minY+1;$projected=self::canvas($pw*2,$ph*2);imagealphablending($projected,false);
        for($sy=0;$sy<$ph*2;$sy++){$y=$minY+($sy+.5)/2;for($sx=0;$sx<$pw*2;$sx++){$x=$minX+($sx+.5)/2;$den=$G*$x+$H*$y+$I;if(abs($den)<1e-8){continue;}$u=($A*$x+$B*$y+$C)/$den;$v=($D*$x+$E*$y+$F)/$den;if($u<0||$u>=1||$v<0||$v>=1){continue;}$pixel=imagecolorat($texture,(int)($u*$w*2),(int)($v*$h*2));imagesetpixel($projected,$sx,$sy,$pixel);}}
        imagecopyresampled($im,$projected,$minX,$minY,0,0,$pw,$ph,$pw*2,$ph*2);imagedestroy($projected);
        imagedestroy($texture);
    }
    private static function logo($im,string $path,array $box): void {$src=imagecreatefrompng($path);imagecopyresampled($im,$src,$box['x'],$box['y'],0,0,$box['width'],$box['height'],imagesx($src),imagesy($src));imagedestroy($src);}
    public static function compose(string $background,array $facts,string $line,string $style,?string $logo): array {
        $raw=file_get_contents($background);$dim=getimagesizefromstring($raw);CDCA_Cover_Policy::need($dim&&in_array([$dim[0],$dim[1]],[[1600,900],[1200,630]],true)&&strlen($raw)<=2097152,'COVER_BACKGROUND');$im=imagecreatefromstring($raw);$w=$dim[0];$h=$dim[1];$l=self::layout($facts,$line,$w,$h,$style,$logo);$accent=$style==='ai_news'?'B49CFF':'7FE0D8';imagealphablending($im,true);
        for($x=0;$x<$w;$x++){$t=$x/$w;$opacity=$t<.29?.90:max(.03,.90*(1-($t-.29)/.6));imageline($im,$x,0,$x,$h,self::color($im,'04080D',(int)(127*(1-$opacity))));}
        foreach($l['panels'] as $box){self::panel($im,$box,$accent,$w===1200);}$a=$l['accent'];imagefilledrectangle($im,$a['x'],$a['y'],$a['x']+4,$a['y']+$a['height'],self::color($im,$accent));$r=$l['rubric'];self::drawText($im,['text'=>$style==='ai_news'?'AI NEWS':'CYBERSECURITY NEWS','size'=>$r['size'],'x'=>$r['x'],'y'=>$r['y'],'face'=>'bold','color'=>$accent]);
        $t=$l['title'];foreach($t['lines'] as $i=>$s){self::drawText($im,['text'=>$s,'size'=>$t['size'],'x'=>$t['x'],'y'=>$t['y']+$i*$t['line_height'],'face'=>'bold','color'=>'F1F6FC']);}if($logo){self::logo($im,$logo,$l['vendor_logo']);}$e=$l['event'];foreach($e['lines'] as $i=>$s){self::drawText($im,['text'=>$s,'size'=>$e['size'],'x'=>$e['x'],'y'=>$e['y']+$i*$e['line_height'],'face'=>'regular','color'=>'D6E4EF']);}self::logo($im,dirname(__DIR__,2).'/resources/cover/cyberdat-3b.png',$l['cyberdat_logo']);ob_start();$ok=imagewebp($im,null,IMG_WEBP_LOSSLESS);$bytes=ob_get_clean();imagedestroy($im);CDCA_Cover_Policy::need($ok&&$bytes!==''&&strlen($bytes)<=8388608,'COVER_ENCODE');return ['bytes'=>$bytes,'sha256'=>hash('sha256',$bytes),'mime'=>'image/webp','width'=>$w,'height'=>$h,'metadata_removed'=>true,'layout'=>$l];
    }
}
