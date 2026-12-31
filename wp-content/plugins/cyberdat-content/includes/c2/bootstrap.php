<?php
defined('ABSPATH') || exit;
// Default-off: source installation alone never enables C2 or migrates a database.
if(!defined('CDCA_C2_CONFIG')){return;}
foreach(['error','json','unicode','schema','facts','config','snapshot','vendor','vendor-http','enrichment','enrichment-state','article-context','article-policy','article-input','context31','article31','input31','image','image-health','image-store','image-api','story','editorial-data','story-input','story-enrichment','input','investigation','page','result','store','api','auto-import','rewrite','source-queue','auto-admin','investigation-publishers','investigation-import','investigation-admin','cli'] as $module){require_once __DIR__.'/'.$module.'.php';}
require_once dirname(__DIR__).'/ainews/bootstrap.php';
require_once dirname(__DIR__).'/telegram/bootstrap.php';
add_action('plugins_loaded',static function(){if(cdca_stage()){add_action('rest_api_init','cdca_c2_routes');add_filter('rest_pre_dispatch','cdca_c2_pre_dispatch',10,3);}});

// Research defines the staging predicate during plugin loading. Resolve it after all plugins loaded.
add_action('plugins_loaded',static function(){if(cdca_stage()){require_once dirname(__DIR__).'/story-admin.php';cdca_story_admin_hooks();cdca_auto_hooks();cdca_rewrite_hooks();cdca_investigation_hooks();cdca_ai_hooks();}});
