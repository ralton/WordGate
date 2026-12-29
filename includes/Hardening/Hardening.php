<?php
/**
 * WordPress hardening toggles: user enumeration, XML-RPC, version leaks,
 * file editor, security headers.
 *
 * @package WordGate
 */

namespace WordGate\Hardening;

use WordGate\Log\EventLog;
use WordGate\Plugin;
use WordGate\Settings;

final class Hardening {

	/** @var bool Prevents recursion when reverting unauthorized admin grants. */
	private static $reverting = false;

	public static function register() {
		$xmlrpc = Settings::get( 'xmlrpc' );
		if ( 'no_auth' === $xmlrpc ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
		} elseif ( 'off' === $xmlrpc ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array', 999 );
			add_filter( 'wp_headers', array( __CLASS__, 'removePingbackHeader' ) );
			add_filter( 'pings_open', '__return_false', 999 );
		}

		if ( Settings::get( 'block_author_enum' ) ) {
			add_action( 'parse_request', array( __CLASS__, 'blockAuthorScan' ), 1 );
			add_filter( 'oembed_response_data', array( __CLASS__, 'stripOembedAuthor' ) );
			add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'removeUserSitemap' ), 10, 2 );
		}

		if ( Settings::get( 'restrict_rest_users' ) ) {
			add_filter( 'rest_pre_dispatch', array( __CLASS__, 'restrictRestUsers' ), 10, 3 );
		}

		if ( Settings::get( 'hide_wp_version' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
		}

		if ( Settings::get( 'disable_file_editor' ) ) {
			add_filter( 'map_meta_cap', array( __CLASS__, 'disableFileEditor' ), 10, 2 );
		}

		if ( Settings::get( 'block_admin_reg' ) ) {
			add_action( 'user_register', array( __CLASS__, 'blockAdminRegistration' ), 1 );
			add_action( 'set_user_role', array( __CLASS__, 'blockAdminRoleGrant' ), 1, 3 );
			add_action( 'add_user_role', array( __CLASS__, 'blockAdminRoleAdd' ), 1, 2 );
		}

		$app_pw = Settings::get( 'disable_app_passwords' );
		if ( 'all' === $app_pw ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false', 999 );
		} elseif ( 'non_admins' === $app_pw ) {
			add_filter( 'wp_is_application_passwords_available_for_user', array( __CLASS__, 'restrictAppPasswordsForUser' ), 999, 2 );
		}

		if ( Settings::get( 'security_headers' ) ) {
			add_action( 'send_headers', array( __CLASS__, 'securityHeaders' ) );
			add_action( 'admin_init', array( __CLASS__, 'securityHeaders' ) );
			add_action( 'login_init', array( __CLASS__, 'securityHeaders' ) );
		}
	}

	/**
	 * Pure policy check: should granting administrator privileges be refused?
	 *
	 * @param bool $targetIsAdmin   Whether the target account/role grants manage_options.
	 * @param bool $actorCanPromote Whether the current actor holds promote_users.
	 * @param bool $isCli           Whether running under WP-CLI.
	 */
	public static function shouldBlockAdminGrant( $targetIsAdmin, $actorCanPromote, $isCli = false ) {
		return (bool) $targetIsAdmin && ! $actorCanPromote && ! $isCli;
	}

	/**
	 * Pure policy check for application-password availability.
	 *
	 * @param string $mode         'off' | 'non_admins' | 'all'
	 * @param bool   $userIsAdmin  Whether the target user has manage_options.
	 */
	public static function isAppPasswordAllowed( $mode, $userIsAdmin ) {
		if ( 'all' === $mode ) {
			return false;
		}
		if ( 'non_admins' === $mode && ! $userIsAdmin ) {
			return false;
		}
		return true;
	}

	private static function roleIsAdmin( $role ) {
		$r = get_role( (string) $role );
		return $r && $r->has_cap( 'manage_options' );
	}

	private static function safeFallbackRole() {
		$default = (string) get_option( 'default_role', 'subscriber' );
		return ( '' !== $default && ! self::roleIsAdmin( $default ) ) ? $default : 'subscriber';
	}

	public static function blockAdminRegistration( $user_id ) {
		if ( self::$reverting ) {
			return;
		}
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return;
		}
		$is_cli      = defined( 'WP_CLI' ) && WP_CLI;
		$can_promote = current_user_can( 'promote_users' );
		if ( ! self::shouldBlockAdminGrant( user_can( $user, 'manage_options' ), $can_promote, $is_cli ) ) {
			return;
		}
		self::$reverting = true;
		$safe            = self::safeFallbackRole();
		$user->set_role( $safe );
		self::$reverting = false;

		EventLog::add(
			'admin_reg_blocked',
			Plugin::clientIp(),
			array(
				'user_login' => $user->user_login,
				'reason'     => sprintf( 'Unauthorized administrator registration demoted to %s', $safe ),
			),
			'critical'
		);
	}

	public static function blockAdminRoleGrant( $user_id, $role, $old_roles = array() ) {
		if ( self::$reverting ) {
			return;
		}
		$is_cli      = defined( 'WP_CLI' ) && WP_CLI;
		$can_promote = current_user_can( 'promote_users' );
		if ( ! self::shouldBlockAdminGrant( self::roleIsAdmin( $role ), $can_promote, $is_cli ) ) {
			return;
		}
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return;
		}
		self::$reverting = true;
		$safe            = self::safeFallbackRole();
		foreach ( (array) $old_roles as $old ) {
			if ( ! self::roleIsAdmin( $old ) ) {
				$safe = $old;
				break;
			}
		}
		$user->set_role( $safe );
		self::$reverting = false;

		EventLog::add(
			'admin_reg_blocked',
			Plugin::clientIp(),
			array(
				'user_login' => $user->user_login,
				'reason'     => sprintf( 'Unauthorized role change to %s reverted to %s', $role, $safe ),
			),
			'critical'
		);
	}

	public static function blockAdminRoleAdd( $user_id, $role ) {
		if ( self::$reverting ) {
			return;
		}
		$is_cli      = defined( 'WP_CLI' ) && WP_CLI;
		$can_promote = current_user_can( 'promote_users' );
		if ( ! self::shouldBlockAdminGrant( self::roleIsAdmin( $role ), $can_promote, $is_cli ) ) {
			return;
		}
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return;
		}
		self::$reverting = true;
		$user->remove_role( $role );
		self::$reverting = false;

		EventLog::add(
			'admin_reg_blocked',
			Plugin::clientIp(),
			array(
				'user_login' => $user->user_login,
				'reason'     => sprintf( 'Unauthorized addition of administrator role %s blocked', $role ),
			),
			'critical'
		);
	}

	public static function restrictAppPasswordsForUser( $available, $user ) {
		if ( ! $available || ! ( $user instanceof \WP_User ) ) {
			return $available;
		}
		return self::isAppPasswordAllowed( (string) Settings::get( 'disable_app_passwords' ), user_can( $user, 'manage_options' ) );
	}

	public static function removePingbackHeader( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/**
	 * /?author=1 redirects to /author/admin/, leaking login names.
	 *
	 * @param \WP $wp
	 */
	public static function blockAuthorScan( $wp ) {
		if ( is_user_logged_in() || is_admin() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification
		if ( isset( $_GET['author'] ) || ( isset( $wp->query_vars['author'] ) && is_numeric( $wp->query_vars['author'] ) && empty( $wp->query_vars['author_name'] ) ) ) {
			wp_die( esc_html__( 'Forbidden.', 'wordgate' ), '', array( 'response' => 403 ) );
		}
	}

	public static function stripOembedAuthor( $data ) {
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}

	public static function removeUserSitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Hide /wp/v2/users from anonymous visitors.
	 */
	public static function restrictRestUsers( $result, $server, $request ) {
		if ( is_user_logged_in() ) {
			return $result;
		}
		if ( preg_match( '#^/wp/v2/users(?:/|$)#', $request->get_route() ) ) {
			return new \WP_Error( 'rest_forbidden', __( 'Sorry, you are not allowed to list users.', 'wordgate' ), array( 'status' => 401 ) );
		}
		return $result;
	}

	public static function disableFileEditor( $caps, $cap ) {
		if ( in_array( $cap, array( 'edit_plugins', 'edit_themes', 'edit_files' ), true ) ) {
			return array( 'do_not_allow' );
		}
		return $caps;
	}

	public static function securityHeaders() {
		if ( headers_sent() ) {
			return;
		}
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		header( 'Permissions-Policy: camera=(), microphone=(), geolocation=()' );
		if ( is_ssl() ) {
			header( 'Strict-Transport-Security: max-age=31536000' );
		}
	}
}
