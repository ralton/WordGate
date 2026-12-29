<?php
/**
 * Auto-detects reverse-proxy / CDN IP-source misconfigurations and offers
 * curated trusted-proxy presets (Cloudflare, Sucuri, Fastly).
 *
 * @package WordGate
 */

namespace WordGate\Firewall;

use WordGate\Settings;
use WordGate\Waf\IpUtil;

final class ProxyDetector {

	const PROBE_OPTION = 'wordgate_ip_probe_token';

	/**
	 * Built-in CDN / WAF proxy presets.
	 *
	 * @return array<string,array{label:string,header:string,ranges:string[]}>
	 */
	public static function presets() {
		return array(
			'cloudflare' => array(
				'label'  => 'Cloudflare',
				'header' => 'HTTP_CF_CONNECTING_IP',
				'ranges' => array(
					// Official Cloudflare IPv4 ranges.
					'173.245.48.0/20',
					'103.21.244.0/22',
					'103.22.200.0/22',
					'103.31.4.0/22',
					'141.101.64.0/18',
					'108.162.192.0/18',
					'190.93.240.0/20',
					'188.114.96.0/20',
					'197.234.240.0/22',
					'198.41.128.0/17',
					'162.158.0.0/15',
					'104.16.0.0/13',
					'104.24.0.0/14',
					'172.64.0.0/13',
					'131.0.72.0/22',
					// Official Cloudflare IPv6 ranges.
					'2400:cb00::/32',
					'2606:4700::/32',
					'2803:f800::/32',
					'2405:b500::/32',
					'2405:8100::/32',
					'2a06:98c0::/29',
					'2c0f:f248::/32',
				),
			),
			'sucuri'     => array(
				'label'  => 'Sucuri Firewall',
				'header' => 'HTTP_X_SUCURI_CLIENTIP',
				'ranges' => array(
					'192.88.134.0/23',
					'185.93.228.0/22',
					'66.248.200.0/22',
					'208.109.0.0/22',
					'2a02:fe80::/29',
				),
			),
			'fastly'     => array(
				'label'  => 'Fastly',
				'header' => 'HTTP_FASTLY_CLIENT_IP',
				'ranges' => array(
					'23.235.32.0/20',
					'43.249.72.0/22',
					'103.244.50.0/24',
					'103.245.222.0/23',
					'103.245.224.0/24',
					'104.156.80.0/20',
					'140.248.64.0/18',
					'140.248.128.0/17',
					'146.75.0.0/17',
					'151.101.0.0/16',
					'157.52.64.0/18',
					'167.82.0.0/17',
					'167.82.128.0/20',
					'167.82.160.0/20',
					'167.82.224.0/20',
					'172.111.64.0/18',
					'185.31.16.0/22',
					'199.27.72.0/21',
					'199.232.0.0/16',
				),
			),
		);
	}

	/**
	 * Match an IP against bundled CDN presets.
	 *
	 * @return string|null Preset slug ('cloudflare'|'sucuri'|'fastly') or null.
	 */
	public static function matchPreset( $ip ) {
		$ip = trim( (string) $ip );
		if ( ! IpUtil::isValid( $ip ) ) {
			return null;
		}
		foreach ( self::presets() as $slug => $preset ) {
			if ( IpUtil::matchesAny( $ip, $preset['ranges'] ) ) {
				return $slug;
			}
		}
		return null;
	}

	/**
	 * Is the IP a private/reserved/loopback address?
	 */
	public static function isPrivateIp( $ip ) {
		$ip = trim( (string) $ip );
		if ( ! IpUtil::isValid( $ip ) ) {
			return false;
		}
		return false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/**
	 * Pure analysis of observed $_SERVER headers, current config, and recent event IPs.
	 *
	 * @param array    $server         Observed $_SERVER values.
	 * @param string   $currentSource  Current `ip_source` setting.
	 * @param string[] $trustedProxies Current `trusted_proxies` ranges.
	 * @param string[] $recentIps      IPs from recent security events.
	 * @return array{status:string,code:string,preset:?string,recommended_source:?string,recommended_proxies:string[],message:string}
	 */
	public static function analyze( array $server, $currentSource = 'REMOTE_ADDR', array $trustedProxies = array(), array $recentIps = array() ) {
		$remote = isset( $server['REMOTE_ADDR'] ) ? trim( (string) $server['REMOTE_ADDR'] ) : '';
		$remote = IpUtil::isValid( $remote ) ? IpUtil::normalize( $remote ) : '';
		$preset = '' !== $remote ? self::matchPreset( $remote ) : null;
		$all    = self::presets();

		// 1. Header configured without trusted proxy ranges -> WordGate safely ignores header.
		if ( 'REMOTE_ADDR' !== $currentSource && empty( $trustedProxies ) ) {
			return array(
				'status'              => 'warning',
				'code'                => 'missing_trusted_proxies',
				'preset'              => $preset,
				'recommended_source'  => $preset ? $all[ $preset ]['header'] : $currentSource,
				'recommended_proxies' => $preset ? $all[ $preset ]['ranges'] : array(),
				'message'             => sprintf(
					'Client IP source is set to %s, but no trusted proxy IPs are configured. WordGate ignores the header until you list the proxy ranges.',
					$currentSource
				),
			);
		}

		// 2. Peer matches a known CDN preset (Cloudflare / Sucuri / Fastly).
		if ( null !== $preset ) {
			$info        = $all[ $preset ];
			$hasHeader   = ! empty( $server[ $info['header'] ] );
			$sourceRight = $currentSource === $info['header'];
			$proxyRight  = '' !== $remote && IpUtil::matchesAny( $remote, $trustedProxies );

			if ( ! $sourceRight || ! $proxyRight ) {
				return array(
					'status'              => 'warning',
					'code'                => 'cdn_detected',
					'preset'              => $preset,
					'recommended_source'  => $info['header'],
					'recommended_proxies' => $info['ranges'],
					'message'             => $hasHeader
						? sprintf( 'Traffic appears to arrive through %s (%s), but WordGate is not configured to trust %s and its IP ranges.', $info['label'], $remote, $info['header'] )
						: sprintf( 'Traffic appears to arrive through %s (%s). Apply the %s preset to trust the real visitor IP header and proxy ranges.', $info['label'], $remote, $info['label'] ),
				);
			}
		}

		// 3. Forwarding header present while still using REMOTE_ADDR.
		if ( 'REMOTE_ADDR' === $currentSource ) {
			$forwardingHeaders = array(
				'HTTP_CF_CONNECTING_IP',
				'HTTP_X_SUCURI_CLIENTIP',
				'HTTP_FASTLY_CLIENT_IP',
				'HTTP_TRUE_CLIENT_IP',
				'HTTP_X_REAL_IP',
				'HTTP_X_FORWARDED_FOR',
			);
			foreach ( $forwardingHeaders as $h ) {
				if ( ! empty( $server[ $h ] ) ) {
					return array(
						'status'              => 'warning',
						'code'                => 'forwarding_header_unused',
						'preset'              => null,
						'recommended_source'  => $h,
						'recommended_proxies' => '' !== $remote ? array( $remote ) : array(),
						'message'             => sprintf(
							'Requests include the %s header (peer IP: %s), but WordGate is using REMOTE_ADDR. If this site is behind a reverse proxy, set the client IP source and trusted proxy list.',
							$h,
							'' !== $remote ? $remote : 'unknown'
						),
					);
				}
			}
		}

		// 4. All recent events came from a single private/reserved IP -> reverse proxy likely collapsing visitors.
		$cleanIps = array_values( array_filter( array_map( 'trim', $recentIps ), array( IpUtil::class, 'isValid' ) ) );
		if ( count( $cleanIps ) >= 5 ) {
			$unique = array_values( array_unique( array_map( array( IpUtil::class, 'normalize' ), $cleanIps ) ) );
			if ( 1 === count( $unique ) && self::isPrivateIp( $unique[0] ) ) {
				return array(
					'status'              => 'warning',
					'code'                => 'single_private_ip',
					'preset'              => null,
					'recommended_source'  => 'HTTP_X_FORWARDED_FOR',
					'recommended_proxies' => array( $unique[0] ),
					'message'             => sprintf(
						'All %d recent security events share the single private IP %s. A reverse proxy or load balancer is likely hiding real visitor IPs — configure Client IP source and Trusted proxy IPs.',
						count( $cleanIps ),
						$unique[0]
					),
				);
			}
		}

		return array(
			'status'              => 'ok',
			'code'                => 'ok',
			'preset'              => $preset,
			'recommended_source'  => null,
			'recommended_proxies' => array(),
			'message'             => 'IP detection looks properly configured.',
		);
	}

	/**
	 * Register the short-lived loopback probe handler used by selfTest().
	 */
	public static function register() {
		add_action( 'init', array( __CLASS__, 'maybeRespondToProbe' ), 1 );
	}

	public static function maybeRespondToProbe() {
		// phpcs:ignore WordPress.Security.NonceVerification
		if ( empty( $_GET['wordgate_ip_probe'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification
		$token    = sanitize_text_field( wp_unslash( $_GET['wordgate_ip_probe'] ) );
		$expected = (string) get_transient( self::PROBE_OPTION );
		if ( '' === $expected || ! hash_equals( $expected, $token ) ) {
			return;
		}
		$headers = array(
			'REMOTE_ADDR',
			'HTTP_X_FORWARDED_FOR',
			'HTTP_X_REAL_IP',
			'HTTP_CF_CONNECTING_IP',
			'HTTP_TRUE_CLIENT_IP',
			'HTTP_X_SUCURI_CLIENTIP',
			'HTTP_FASTLY_CLIENT_IP',
		);
		$seen = array();
		foreach ( $headers as $h ) {
			if ( ! empty( $_SERVER[ $h ] ) ) {
				$seen[ $h ] = sanitize_text_field( wp_unslash( $_SERVER[ $h ] ) );
			}
		}
		nocache_headers();
		wp_send_json_success( $seen );
	}

	/**
	 * Perform a loopback self-request so scans (even in WP-Cron) can compare
	 * REMOTE_ADDR with forwarding headers seen by the web server.
	 *
	 * @return array|null Observed $_SERVER subset, or null if loopback failed.
	 */
	public static function loopbackProbe() {
		$token = bin2hex( random_bytes( 16 ) );
		set_transient( self::PROBE_OPTION, $token, 30 );
		try {
			$res = wp_remote_get(
				add_query_arg( 'wordgate_ip_probe', $token, home_url( '/' ) ),
				array(
					'timeout'     => 6,
					'redirection' => 0,
				)
			);
		} finally {
			delete_transient( self::PROBE_OPTION );
		}
		if ( is_wp_error( $res ) || 200 !== wp_remote_retrieve_response_code( $res ) ) {
			return null;
		}
		$body = json_decode( wp_remote_retrieve_body( $res ), true );
		return is_array( $body ) && ! empty( $body['success'] ) && is_array( $body['data'] ) ? $body['data'] : null;
	}

	/**
	 * Recent event IPs for the single-private-IP misconfiguration check.
	 *
	 * @return string[]
	 */
	public static function recentEventIps( $limit = 50 ) {
		global $wpdb;
		$table = \WordGate\Log\EventLog::table();
		// phpcs:disable WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
		$ips = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT ip FROM {$table} WHERE ip <> '' AND ip <> 'cli' ORDER BY id DESC LIMIT %d",
				max( 1, (int) $limit )
			)
		);
		// phpcs:enable
		return is_array( $ips ) ? $ips : array();
	}

	/**
	 * Full diagnosis combining current request (or loopback probe) and recent event IPs.
	 */
	public static function diagnose( $useLoopback = false ) {
		$server = $_SERVER; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		if ( $useLoopback || empty( $server['REMOTE_ADDR'] ) ) {
			$probed = self::loopbackProbe();
			if ( is_array( $probed ) ) {
				$server = $probed;
			}
		}
		return self::analyze(
			$server,
			(string) Settings::get( 'ip_source' ),
			Settings::lines( 'trusted_proxies' ),
			self::recentEventIps()
		);
	}

	/**
	 * Apply a named CDN preset (e.g. 'cloudflare', 'sucuri', 'fastly').
	 *
	 * @return true|\WP_Error
	 */
	public static function applyPreset( $slug ) {
		$presets = self::presets();
		if ( ! isset( $presets[ $slug ] ) ) {
			return new \WP_Error( 'wordgate_proxy_preset', __( 'Unknown proxy preset.', 'wordgate' ) );
		}
		$preset = $presets[ $slug ];
		Settings::update(
			array(
				'ip_source'       => $preset['header'],
				'trusted_proxies' => implode( "\n", $preset['ranges'] ),
			)
		);
		return true;
	}
}
