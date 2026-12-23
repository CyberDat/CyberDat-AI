<?php
/**
 * Card texts of the tools (inc/tool-previews.json): the question a reader has, a short invented input with its marked
 * parts, and what the engine returns for it. tests/tool-previews.test.cjs runs the engines and fails when a card shows
 * something the tool does not produce.
 */
defined( 'ABSPATH' ) || exit;

/** question, input (strings and [marked part]), result, note; null for an unknown tool. */
function cyberdat_tool_preview( $slug ) {
	static $previews = null;
	if ( null === $previews ) {
		$previews = json_decode( file_get_contents( __DIR__ . '/tool-previews.json' ), true );
		$previews = is_array( $previews ) ? $previews : array();
	}
	return $previews[ $slug ] ?? null;
}
