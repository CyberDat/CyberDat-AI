<?php
/** Offline/local screenshot harness. No WordPress load, network, queue or generation. */
define('ABSPATH',__DIR__.'/');
require __DIR__.'/../wp-content/plugins/cyberdat-content/includes/article-render.php';
$data=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.2/example.explained.json'),true,64,JSON_THROW_ON_ERROR);
?>
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CyberDat · synthetic article v3 preview</title>
<link rel="stylesheet" href="../wp-content/themes/cyberdat/assets/css/tokens.css"><link rel="stylesheet" href="../wp-content/themes/cyberdat/assets/css/main.css"><link rel="stylesheet" href="../wp-content/themes/cyberdat/assets/css/article-v3.css">
<style>.preview-brand{box-sizing:border-box;width:min(1180px,100%);max-width:1180px;margin:0 auto;border-bottom:1px solid #22394b;padding:24px 18px;display:flex;gap:24px;align-items:center;justify-content:space-between;flex-wrap:wrap}.preview-brand img{width:158px;height:50px}.preview-brand nav{display:flex;gap:20px;flex-wrap:wrap}.preview-brand a{color:#a9bccb;text-decoration:none;font-size:15px}.preview-note{max-width:1180px;margin:0 auto;padding:10px 18px;font-size:12px;color:#99b2c3}</style>
</head><body class="c2-article-v3"><header class="preview-brand"><img src="../wp-content/themes/cyberdat/assets/branding/3b/cyberdat-3b-horizontal-dark-bg.svg" width="158" height="50" alt="CyberDat"><nav aria-label="Preview navigation"><a href="#article">News</a><a href="#article">Threat Intel</a><a href="#article">AI Security</a><a href="#article">Guides</a><a href="#article">Tools</a></nav></header>
<p class="preview-note">SYNTHETIC TEST DOCUMENT · layout review only · no article published</p><main id="article"><?=cdca_article_render($data['document'],$data['snapshot'],['id'=>'synthetic'])?></main></body></html>
