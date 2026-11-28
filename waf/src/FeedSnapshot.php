<?php
/**
 * The installed feed, shared by the WAF and scanner without WordPress.
 *
 * @package WordGate
 */

namespace WordGate\Waf;

final class FeedSnapshot {

	const FILE = 'security-feed.json';
	const MAX_BYTES = 1048576;

	/** Prefer the bundled definitions when a plugin update ships a newer revision. */
	public static function covers( array $feed, $bundledFile, $key ) {
		$bundled = is_file( $bundledFile ) ? json_decode( (string) @file_get_contents( $bundledFile ), true ) : null;
		$version = $bundled['version'] ?? null;
		return is_string( $feed[ $key ] ?? null ) &&
			( ! is_string( $version ) || version_compare( $feed[ $key ], $version, '>=' ) );
	}

	public static function read( $dir ) {
		$path = $dir . '/' . self::FILE;
		clearstatcache( true, $path );
		if ( ! is_file( $path ) ) {
			return null;
		}
		$bytes = @file_get_contents( $path, false, null, 0, self::MAX_BYTES + 1 );
		$data  = is_string( $bytes ) && strlen( $bytes ) <= self::MAX_BYTES ? json_decode( $bytes, true ) : null;
		if ( ! is_array( $data ) || 1 !== ( $data['schema'] ?? null ) ||
			! is_int( $data['version'] ?? null ) || $data['version'] < 1 ||
			! is_int( $data['installed_at'] ?? null ) ||
			empty( $data['rules'] ) || ! is_array( $data['rules'] ) ||
			empty( $data['signatures'] ) || ! is_array( $data['signatures'] ) ||
			empty( $data['content_signatures'] ) || ! is_array( $data['content_signatures'] ) ) {
			return null;
		}
		return $data;
	}
}
