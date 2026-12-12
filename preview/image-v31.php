<?php
/** Generated synthetic pixels for local UI acceptance only; not an illustration asset. */
header('Content-Type: image/png');header('Cache-Control: no-store');
$im=imagecreatetruecolor(1600,900);imagefill($im,0,0,imagecolorallocate($im,7,18,33));
foreach([[40,18,76],[18,39,62],[12,64,78],[24,96,98]] as $i=>$c){$color=imagecolorallocate($im,...$c);imagefilledrectangle($im,$i*400,0,($i+1)*400,900,$color);}
$line=imagecolorallocate($im,110,220,210);$dim=imagecolorallocate($im,44,106,131);$chip=imagecolorallocate($im,156,132,226);
foreach([320,640,960,1280] as $x){imageline($im,$x,180,800,450,$dim);imageline($im,$x,720,800,450,$dim);imagefilledellipse($im,$x,180,32,32,$line);imagefilledellipse($im,$x,720,32,32,$line);}
imagefilledrectangle($im,630,330,970,570,$chip);imagefilledrectangle($im,655,355,945,545,imagecolorallocate($im,10,26,47));
for($i=0;$i<9;$i++){$x=660+$i*33;imageline($im,$x,285,$x,330,$line);imageline($im,$x,570,$x,615,$line);}
imagepng($im);imagedestroy($im);
