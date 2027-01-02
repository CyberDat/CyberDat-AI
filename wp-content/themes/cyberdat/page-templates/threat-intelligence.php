<?php
/** Template Name: CyberDat Threat Intelligence */
defined('ABSPATH') || exit;
if(!cyberdat_is_intelligence_page()){status_header(404);nocache_headers();get_template_part('404');return;}
get_header();
cyberdat_section_hero();
echo '<div class="td-search">';get_template_part('template-parts/home/exposure');echo '</div>';
get_template_part('template-parts/threat-map');get_template_part('template-parts/home/threat-dashboard');get_footer();
