<?php
/**
 * Verify and install complete, signed security feed snapshots.
 *
 * @package WordGate
 */

namespace WordGate\Firewall;

use RuntimeException;
use WordGate\Log\EventLog;
use WordGate\Plugin;
use WordGate\Scanner\Signatures;
use WordGate\Waf\FeedSnapshot;
use WordGate\Waf\Rule;

final class SecurityFeed {

	const MAX_DOWNLOAD = 1400000;
	const URL = 'https://github.com/ralton/WordGate/releases/download/security-feed/wordgate-feed.json';

	public static function scheduled() {
		if ( self::configured() ) {
			self::update();
		}
	}

	public static function configured() {
		return function_exists( 'sodium_crypto_sign_verify_detached' ) &&
			! ( defined( 'WORDGATE_DISABLE_FEED' ) && WORDGATE_DISABLE_FEED ) &&
			32 === strlen( self::publicKey() );
	}

	private static function publicKey() {
		$key = trim( (string) @file_get_contents( WORDGATE_DIR . '/includes/Firewall/feed-public-key.txt' ) );
		return (string) base64_decode( $key, true );
	}

	/** @return bool|\WP_Error True if installed, false if already current. */
	public static function update() {
		if ( ! self::configured() ) {
			return new \WP_Error( 'wordgate_feed_disabled', __( 'Signed updates are disabled or unavailable on this site.', 'wordgate' ) );
		}
		try {
			$response = wp_safe_remote_get(
				self::URL,
				array(
					'timeout' => 15,
					'limit_response_size' => self::MAX_DOWNLOAD + 1,
				)
			);
			if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
				throw new RuntimeException( 'Feed download failed.' );
			}
			$storage = Plugin::storage();
			if ( ! $storage->ensureDir() ) {
				throw new RuntimeException( 'Feed directory is not writable.' );
			}
			return self::install( $storage->dir(), wp_remote_retrieve_body( $response ), self::publicKey() );
		} catch ( RuntimeException $e ) {
			EventLog::add( 'feed_update_failed', '', array( 'reason' => $e->getMessage() ), 'medium' );
			return new \WP_Error( 'wordgate_feed_failed', $e->getMessage() );
		}
	}

	/** Verify the exact payload bytes before interpreting any feed data. */
	public static function verify( $download, $publicKey ) {
		$envelope  = strlen( $download ) <= self::MAX_DOWNLOAD ? json_decode( $download, true ) : null;
		$payload   = is_string( $envelope['payload'] ?? null ) ? base64_decode( $envelope['payload'], true ) : false;
		$signature = is_string( $envelope['signature'] ?? null ) ? base64_decode( $envelope['signature'], true ) : false;
		if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ||
			false === $payload || strlen( $payload ) > FeedSnapshot::MAX_BYTES ||
			false === $signature || 64 !== strlen( $signature ) || 32 !== strlen( $publicKey ) ||
			! sodium_crypto_sign_verify_detached( $signature, $payload, $publicKey ) ) {
			throw new RuntimeException( 'Feed signature verification failed.' );
		}
		$data = json_decode( $payload, true );
		if ( ! is_array( $data ) || 1 !== ( $data['schema'] ?? null ) ||
			! is_int( $data['version'] ?? null ) || $data['version'] < 1 ) {
			throw new RuntimeException( 'Unsupported feed schema or version.' );
		}
		return $data;
	}

	public static function install( $dir, $download, $publicKey ) {
		$data = self::verify( $download, $publicKey );
		$lock = @fopen( $dir . '/security-feed.lock', 'c' );
		if ( false === $lock ) {
			throw new RuntimeException( 'Could not open feed update lock.' );
		}
		try {
			if ( ! flock( $lock, LOCK_EX ) ) {
				throw new RuntimeException( 'Could not acquire feed update lock.' );
			}
			$path    = $dir . '/' . FeedSnapshot::FILE;
			$current = FeedSnapshot::read( $dir );
			if ( null === $current && file_exists( $path ) ) {
				throw new RuntimeException( 'Installed feed version could not be read.' );
			}
			if ( null !== $current && $data['version'] <= $current['version'] ) {
				if ( $data['version'] === $current['version'] ) {
					return false;
				}
				throw new RuntimeException( 'Feed downgrade refused.' );
			}

			self::validate( $data );
			$data['installed_at'] = time();
			$bytes = json_encode( $data );
			if ( false === $bytes || strlen( $bytes ) > FeedSnapshot::MAX_BYTES ) {
				throw new RuntimeException( 'Feed snapshot is too large.' );
			}
			// Keep both datasets and the version in one atomic replacement.
			$temp = $path . '.' . bin2hex( random_bytes( 12 ) ) . '.tmp';
			try {
				if ( strlen( $bytes ) !== @file_put_contents( $temp, $bytes ) || ! @rename( $temp, $path ) ) {
					throw new RuntimeException( 'Could not replace the installed feed.' );
				}
			} finally {
				if ( is_file( $temp ) ) {
					@unlink( $temp );
				}
			}
			return true;
		} finally {
			fclose( $lock );
		}
	}

	private static function validate( array $data ) {
		foreach ( array( 'rules_version', 'signatures_version' ) as $key ) {
			if ( ! is_string( $data[ $key ] ?? null ) || ! preg_match( '/\A[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,2}\z/', $data[ $key ] ) ) {
				throw new RuntimeException( 'Invalid definition revision.' );
			}
		}
		$ids = array();
		foreach ( self::entries( $data, 'rules' ) as $rule ) {
			$id = $rule['id'] ?? null;
			if ( ! is_int( $id ) || $id < 1 || isset( $ids[ $id ] ) || 'regex' !== ( $rule['type'] ?? 'regex' ) ) {
				throw new RuntimeException( 'Invalid or unsupported feed rule.' );
			}
			$ids[ $id ] = true;
			self::strings( $rule, array( 'targets', 'transforms', 'paths', 'methods', 'exclude_params' ) );
			foreach ( array( 'category', 'severity', 'action' ) as $field ) {
				if ( array_key_exists( $field, $rule ) && ! is_string( $rule[ $field ] ) ) {
					throw new RuntimeException( 'Invalid feed rule metadata.' );
				}
			}
			if ( ! ( new Rule( $rule ) )->isValid() ) {
				throw new RuntimeException( 'Invalid feed rule pattern.' );
			}
			foreach ( $rule['paths'] ?? array() as $pattern ) {
				self::validateRegex( Rule::compile( $pattern ) );
			}
			foreach ( $rule['exclude_params'] ?? array() as $pattern ) {
				self::validateRegex( Rule::compile( '^(?:' . $pattern . ')$' ) );
			}
		}
		foreach ( array( 'signatures', 'content_signatures' ) as $key ) {
			$entries = self::entries( $data, $key );
			foreach ( $entries as $entry ) {
				if ( ! is_string( $entry['id'] ?? null ) || empty( $entry['id'] ) || ! is_string( $entry['severity'] ?? null ) ) {
					throw new RuntimeException( 'Invalid feed signature metadata.' );
				}
				self::strings( $entry, array( 'types' ) );
			}
			if ( ( new Signatures( $entries ) )->invalid() ) {
				throw new RuntimeException( 'Invalid feed signature pattern.' );
			}
		}
	}

	private static function entries( array $data, $key ) {
		$entries = $data[ $key ] ?? null;
		if ( ! is_array( $entries ) || ! $entries || array_values( $entries ) !== $entries ) {
			throw new RuntimeException( 'Missing feed entries.' );
		}
		foreach ( $entries as $entry ) {
			if ( ! is_array( $entry ) || ! is_string( $entry['name'] ?? null ) || '' === $entry['name'] ||
				! is_string( $entry['pattern'] ?? null ) || '' === $entry['pattern'] ) {
				throw new RuntimeException( 'Invalid feed entry.' );
			}
		}
		return $entries;
	}

	private static function strings( array $entry, array $fields ) {
		foreach ( $fields as $field ) {
			if ( array_key_exists( $field, $entry ) &&
				( ! is_array( $entry[ $field ] ) || array_filter( $entry[ $field ], 'is_string' ) !== $entry[ $field ] ) ) {
				throw new RuntimeException( 'Invalid feed entry list.' );
			}
		}
	}

	private static function validateRegex( $pattern ) {
		if ( false === @preg_match( $pattern, '' ) ) {
			throw new RuntimeException( 'Invalid feed rule filter pattern.' );
		}
	}
}
