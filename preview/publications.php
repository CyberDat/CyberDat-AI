<?php
/** Local acceptance artifact only; no WordPress route and no live queue. */
if(PHP_SAPI!=='cli-server'){http_response_code(404);exit;}
$view=$_GET['view']??'schedule';
$file=$view==='schedule'?'/tmp/c2-publication-ui/schedule.html':($view==='editor'?'/tmp/c2-cover-ui/editor.html':null);
if(!$file||!is_file($file)){http_response_code(404);exit;}
$html=file_get_contents($file);if($view==='editor'&&is_file('/tmp/c2-publication-ui/decision.html')){$html.=file_get_contents('/tmp/c2-publication-ui/decision.html');}
$html=preg_replace_callback('~https://example\.invalid/wp-admin/admin-post\.php\?[^"<> ]+~',static function($m){
    parse_str(parse_url(html_entity_decode($m[0],ENT_QUOTES),PHP_URL_QUERY),$args);
    $asset=($args['action']??'')==='cdca_c2_image'?'background':($args['rendition']??'hero');
    return '/preview/cover-asset.php?asset='.rawurlencode($asset);
},$html);
?><!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Publication slots · isolated acceptance</title>
<link rel="stylesheet" href="/wp-content/themes/cyberdat/assets/css/article-v3.css">
<link rel="stylesheet" href="/wp-content/plugins/cyberdat-content/resources/cover/editor.css">
<link rel="stylesheet" href="/wp-content/plugins/cyberdat-content/assets/publications.css">
<style>body{margin:0;padding:16px;background:#f0f0f1;font:14px/1.5 system-ui;color:#1d2327}main{max-width:1180px;margin:auto}*,*::before,*::after{box-sizing:border-box}button,.button{display:inline-block;padding:8px 12px;border:1px solid #2271b1;border-radius:4px;background:#f6f7f7;color:#135e96}input,select{font:inherit;padding:8px}pre{white-space:pre-wrap;overflow-wrap:anywhere}input[type=hidden]{display:none}</style>
<script defer src="/wp-content/plugins/cyberdat-content/assets/publications.js"></script></head><body class="wp-admin"><main class="cdca-content-review"><p>ISOLATED SYNTHETIC ACCEPTANCE · No staging publication</p><?php echo $html; ?></main></body></html>
