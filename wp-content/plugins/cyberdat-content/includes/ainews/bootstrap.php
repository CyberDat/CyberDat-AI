<?php
/** AI News in the Content Queue. Loaded with C2, whose keys, covers and frozen inputs it uses; idle until its own commands switch it on. */
defined('ABSPATH') || exit;
foreach(['sources','http','read','store','document','collect','queue','api','render','publish','admin','cli'] as $module){require_once __DIR__.'/'.$module.'.php';}
add_filter('cdan_owner_approved',static fn($yes,$post)=>$yes||CDCA_Publications::publishing((int)$post),10,2);
