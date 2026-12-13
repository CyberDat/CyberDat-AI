<?php
defined('ABSPATH') || exit;
// Default-off: source installation alone never enables C2 or migrates a database.
if(!defined('CDCA_C2_CONFIG')){return;}
foreach(['error','json','unicode','schema','facts','config','snapshot','vendor','vendor-http','enrichment','enrichment-state','article-context','article-policy','article-input','context31','article31','input31','image','image-health','image-store','image-api','input','result','store','api','cli'] as $module){require_once __DIR__.'/'.$module.'.php';}
add_action('plugins_loaded',static function(){if(cdca_stage()){add_action('rest_api_init','cdca_c2_routes');add_filter('rest_pre_dispatch','cdca_c2_pre_dispatch',10,3);}});
