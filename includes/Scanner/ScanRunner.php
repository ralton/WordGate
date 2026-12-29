<?php
/**
 * Resumable, time-boxed security scan.
 *
 * Shared hosts kill PHP after 30–60 seconds, so the scan is a state machine
 * persisted in an option. Each step() works for a few seconds and returns;
 * the admin UI (AJAX), WP-Cron or WP-CLI keep calling it until done.
 *
 * Phases:
 *   core     Compare WordPress core files with official checksums; find unknown files in core dirs.
 *   plugins  Compare wordpress.org plugins with official checksums.
 *   vulns    Look up installed plugin/theme versions in the open WPVulnerability database.
 *   index    List files that still need signature scanning (everything not verified above).
 *   files    Malware signature scan + PHP files in uploads.
 *   checks   Configuration checks (updates, debug mode, admin username, ...).
 *   finish   Resolve issues that have disappeared, notify.
 *
 * @package WordGate
 */

namespace WordGate\Scanner;

use WordGate\Log\EventLog;
use WordGate\Notifications;
use WordGate\Plugin;
use WordGate\Settings;

final class ScanRunner {

	const STATE  = 'wordgate_scan_state';
	const LAST   = 'wordgate_last_scan';
	const PHASES = array( 'core', 'plugins', 'vulns', 'index', 'files', 'database', 'checks', 'finish' );

	/** @var array */
	private static $state;
	/** @var array<string,bool>|null */
	private static $verified;
	/** @var Signatures|null */
	private static $signatures;
	/** @var Signatures|null */
	private static $contentSignatures;

	public static function register() {
		add_action( 'wordgate_daily', array( __CLASS__, 'maybeScheduled' ) );
		add_action( 'wordgate_scan_continue', array( __CLASS__, 'cronStep' ) );
		add_action( 'wordgate_delete_waf_stub', array( \WordGate\Firewall\WafInstaller::class, 'deleteStub' ) );
		add_action( 'wp_ajax_wordgate_scan_start', array( __CLASS__, 'ajaxStart' ) );
		add_action( 'wp_ajax_wordgate_scan_step', array( __CLASS__, 'ajaxStep' ) );
	}

	/* ---------------------------------------------------------------------
	 * Public API
	 * ------------------------------------------------------------------- */

	public static function state() {
		$s = get_option( self::STATE );
		return is_array( $s ) ? $s : array( 'status' => 'idle' );
	}

	public static function isRunning() {
		$s = self::state();
		// A scan untouched for 15 minutes is considered dead and may be restarted.
		return 'running' === $s['status'] && time() - (int) $s['updated'] < 15 * MINUTE_IN_SECONDS;
	}

	public static function start( $source = 'manual' ) {
		if ( self::isRunning() ) {
			return self::state();
		}
		self::cleanupTemp();
		self::$state = array(
			'id'      => time(),
			'status'  => 'running',
			'source'  => $source,
			'phase'   => 'core',
			'cursor'  => 0,
			'started' => time(),
			'updated' => time(),
			'stats'   => array(
				'files_total'      => 0,
				'files_scanned'    => 0,
				'issues'           => 0,
				'new_issues'       => 0,
				'new_issue_titles' => array(),
			),
			'notes'   => array(),
		);
		self::save();
		EventLog::add( 'scan_started', '', array( 'reason' => $source ) );
		return self::$state;
	}

	/**
	 * Run the scan for up to $budget seconds.
	 */
	public static function step( $budget = null ) {
		if ( get_transient( 'wordgate_scan_lock' ) ) {
			return self::state();
		}
		set_transient( 'wordgate_scan_lock', 1, 120 );

		self::$state = self::state();
		if ( 'running' !== self::$state['status'] ) {
			delete_transient( 'wordgate_scan_lock' );
			return self::$state;
		}

		$deadline = microtime( true ) + ( null === $budget ? self::defaultBudget() : (float) $budget );
		try {
			while ( 'running' === self::$state['status'] && microtime( true ) < $deadline ) {
				$phase = self::$state['phase'];
				$done  = call_user_func( array( __CLASS__, 'phase' . ucfirst( $phase ) ), $deadline );
				if ( $done ) {
					$next                  = array_search( $phase, self::PHASES, true ) + 1;
					self::$state['phase']  = isset( self::PHASES[ $next ] ) ? self::PHASES[ $next ] : 'finish';
					self::$state['cursor'] = 0;
				}
				self::$state['updated'] = time();
				self::save();
			}
		} catch ( \Throwable $e ) {
			self::$state['status'] = 'failed';
			self::$state['notes'][] = 'Scan failed: ' . $e->getMessage();
			self::save();
		}
		delete_transient( 'wordgate_scan_lock' );
		return self::$state;
	}

	public static function runToCompletion( ?callable $progress = null ) {
		self::start( 'cli' );
		do {
			$s = self::step( 25 );
			if ( $progress ) {
				$progress( $s );
			}
		} while ( 'running' === $s['status'] );
		return $s;
	}

	public static function maybeScheduled() {
		$schedule = Settings::get( 'scan_schedule' );
		if ( 'off' === $schedule ) {
			return;
		}
		$last     = get_option( self::LAST );
		$interval = 'weekly' === $schedule ? WEEK_IN_SECONDS : DAY_IN_SECONDS;
		if ( is_array( $last ) && time() - (int) $last['finished'] < $interval - HOUR_IN_SECONDS ) {
			return;
		}
		self::start( 'scheduled' );
		wp_schedule_single_event( time() + 5, 'wordgate_scan_continue' );
	}

	public static function cronStep() {
		$s = self::step( min( 20, self::defaultBudget() ) );
		if ( 'running' === $s['status'] ) {
			wp_schedule_single_event( time() + 5, 'wordgate_scan_continue' );
		}
	}

	public static function ajaxStart() {
		check_ajax_referer( 'wordgate_scan', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		self::start( 'manual' );
		wp_send_json_success( self::publicState( self::step( 8 ) ) );
	}

	public static function ajaxStep() {
		check_ajax_referer( 'wordgate_scan', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		wp_send_json_success( self::publicState( self::step( 10 ) ) );
	}

	public static function publicState( array $s ) {
		$labels = array(
			'core'     => __( 'Checking WordPress core files', 'wordgate' ),
			'plugins'  => __( 'Checking plugin files', 'wordgate' ),
			'vulns'    => __( 'Checking for known vulnerabilities', 'wordgate' ),
			'index'    => __( 'Indexing files', 'wordgate' ),
			'files'    => __( 'Scanning files for malware', 'wordgate' ),
			'database' => __( 'Scanning database content', 'wordgate' ),
			'checks'   => __( 'Checking configuration', 'wordgate' ),
			'finish'   => __( 'Finishing', 'wordgate' ),
		);
		return array(
			'status' => $s['status'],
			'phase'  => isset( $s['phase'], $labels[ $s['phase'] ] ) ? $labels[ $s['phase'] ] : '',
			'index'  => isset( $s['phase'] ) ? array_search( $s['phase'], self::PHASES, true ) : 0,
			'total'  => count( self::PHASES ),
			'stats'  => isset( $s['stats'] ) ? $s['stats'] : array(),
			'notes'  => isset( $s['notes'] ) ? $s['notes'] : array(),
		);
	}

	/* ---------------------------------------------------------------------
	 * Phases — each returns true when complete.
	 * ------------------------------------------------------------------- */

	private static function phaseCore( $deadline ) {
		global $wp_version;
		$checksums = self::coreChecksums( $wp_version, get_locale() );
		if ( ! $checksums ) {
			self::note( __( 'Could not download WordPress core checksums; core integrity was not checked.', 'wordgate' ) );
			return true;
		}

		$skip_missing = array( 'readme.html', 'license.txt', 'wp-config-sample.php', 'wp-admin/install.php' );
		$verified     = array();
		foreach ( $checksums as $rel => $md5 ) {
			$path = ABSPATH . $rel;
			if ( 0 === strpos( $rel, 'wp-content/' ) ) {
				$path = WP_CONTENT_DIR . substr( $rel, 10 );
				if ( is_file( $path ) && md5_file( $path ) === $md5 ) {
					$verified[] = $path;
				}
				continue;
			}
			if ( ! is_file( $path ) ) {
				if ( ! in_array( $rel, $skip_missing, true ) ) {
					self::issue( 'core_missing', 'low', sprintf( __( 'WordPress core file missing: %s', 'wordgate' ), $rel ), __( 'A file that ships with WordPress is missing. Reinstalling WordPress from Dashboard → Updates restores it.', 'wordgate' ), $path );
				}
				continue;
			}
			if ( md5_file( $path ) !== $md5 ) {
				self::issue(
					'core_modified',
					'high',
					/* translators: %s: file path */
					sprintf( __( 'WordPress core file modified: %s', 'wordgate' ), $rel ),
					__( 'This file differs from the official WordPress release. Core files should never be edited; modifications are a common sign of compromise. Review the change, then restore the original.', 'wordgate' ),
					$path,
					array(
						'rel'     => $rel,
						'md5'     => $md5,
						'version' => $wp_version,
						'repair'  => 'core',
					)
				);
				continue;
			}
			$verified[] = $path;
		}
		self::addVerified( $verified );

		// Files in wp-admin / wp-includes that are not part of WordPress.
		$skip_names = array( 'error_log', '.DS_Store', 'php_errorlog' );
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			foreach ( self::walk( ABSPATH . $dir ) as $path ) {
				$rel  = substr( $path, strlen( ABSPATH ) );
				$base = basename( $path );
				if ( isset( $checksums[ $rel ] ) || in_array( $base, $skip_names, true ) ) {
					continue;
				}
				// Allow a benign wp-admin/.htaccess (e.g. HTTP auth), but flag
				// .htaccess in wp-includes or any PHP-execution directives.
				if ( '.htaccess' === $base && 'wp-admin' === $dir ) {
					$ht = (string) @file_get_contents( $path, false, null, 0, 16384 ); // phpcs:ignore
					if ( ! preg_match( '/\b(?:AddType|AddHandler|SetHandler|php_value|auto_prepend_file|auto_append_file)\b/i', $ht ) ) {
						continue;
					}
				}
				$is_code = self::isExecutable( $path ) || '.htaccess' === $base;
				self::issue(
					'core_unknown',
					$is_code ? 'high' : 'medium',
					/* translators: %s: file path */
					sprintf( __( 'Unknown file in WordPress core directory: %s', 'wordgate' ), $rel ),
					__( 'This file is not part of WordPress but sits in a core directory, a favourite hiding place for backdoors. If you did not put it there, delete it.', 'wordgate' ),
					$path,
					array( 'repair' => 'delete' )
				);
			}
		}

		// Unknown PHP files in the site root (e.g. "wp-l0gin.php").
		$root_ok = array( 'wp-config.php', 'wordgate-waf.php' );
		foreach ( (array) glob( ABSPATH . '*.php' ) as $path ) {
			$rel = basename( $path );
			if ( ! isset( $checksums[ $rel ] ) && ! in_array( $rel, $root_ok, true ) ) {
				// Low on its own: hosts and other apps often put files here. If the file
				// also matches a malware signature, the files phase reports that separately.
				self::issue(
					'root_unknown',
					'low',
					/* translators: %s: file name */
					sprintf( __( 'Unknown PHP file in site root: %s', 'wordgate' ), $rel ),
					__( 'This PHP file is not part of WordPress. Hosting companies and other applications sometimes place files here, so it may be harmless — but attackers also drop backdoors in the site root. If you do not recognise it, open it and check, or ask your host. Its fingerprint (SHA-256) lets you compare it with the same file on your other sites.', 'wordgate' ),
					$path,
					array(
						'repair' => 'delete',
						'size'   => (int) filesize( $path ),
						'mtime'  => (int) filemtime( $path ),
						'sha256' => (string) hash_file( 'sha256', $path ),
					)
				);
			}
		}
		return true;
	}

	private static function phasePlugins( $deadline ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins = array_keys( get_plugins() );
		$all     = get_plugins();
		while ( self::$state['cursor'] < count( $plugins ) ) {
			if ( microtime( true ) > $deadline ) {
				return false;
			}
			$file = $plugins[ self::$state['cursor']++ ];
			$slug = dirname( $file );
			if ( '.' === $slug ) {
				continue;
			}
			$version   = $all[ $file ]['Version'];
			$checksums = self::pluginChecksums( $slug, $version );
			if ( null === $checksums ) {
				continue; // Not on wordpress.org (premium/custom) — covered by the malware scan.
			}
			$base     = WP_PLUGIN_DIR . '/' . $slug . '/';
			$verified = array();
			foreach ( $checksums as $rel => $hashes ) {
				$path = $base . $rel;
				if ( ! is_file( $path ) ) {
					continue;
				}
				$expected = isset( $hashes['md5'] ) ? (array) $hashes['md5'] : array();
				if ( in_array( md5_file( $path ), $expected, true ) ) {
					$verified[] = $path;
				} elseif ( self::isExecutable( $path ) || preg_match( '/\.(js|html?)$/i', $path ) ) {
					self::issue(
						'plugin_modified',
						'high',
						/* translators: 1: plugin name, 2: file */
						sprintf( __( 'Plugin file modified: %1$s — %2$s', 'wordgate' ), $all[ $file ]['Name'], $rel ),
						__( 'This file differs from the version published on wordpress.org. Unless you edited it yourself, it may have been tampered with. Restore the original or reinstall the plugin.', 'wordgate' ),
						$path,
						array(
							'slug'    => $slug,
							'version' => $version,
							'rel'     => $rel,
							'md5'     => $expected,
							'repair'  => 'plugin',
						)
					);
				}
			}
			self::addVerified( $verified );
		}
		return true;
	}

	private static function phaseVulns( $deadline ) {
		if ( ! Settings::get( 'vuln_check' ) ) {
			return true;
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( 0 === (int) self::$state['cursor'] ) {
			self::refreshUpdateData();
		}
		$latest = self::latestVersions();
		$items  = array();
		foreach ( get_plugins() as $file => $p ) {
			$slug = dirname( $file );
			if ( '.' !== $slug ) {
				$items[] = array( 'plugin', $slug, $p['Version'], $p['Name'], is_plugin_active( $file ) );
			}
		}
		foreach ( wp_get_themes() as $slug => $theme ) {
			$items[] = array( 'theme', $slug, $theme->get( 'Version' ), $theme->get( 'Name' ), get_stylesheet() === $slug || get_template() === $slug );
		}

		while ( self::$state['cursor'] < count( $items ) ) {
			if ( microtime( true ) > $deadline ) {
				return false;
			}
			list( $kind, $slug, $version, $name, $active ) = $items[ self::$state['cursor']++ ];
			$data = Vulnerabilities::lookup( $kind, $slug );
			if ( ! $data ) {
				continue;
			}
			$summary = Vulnerabilities::summarize( $data, $version, isset( $latest[ $kind ][ $slug ] ) ? $latest[ $kind ][ $slug ] : '' );
			if ( $summary ) {
				$n = $summary['count'];
				if ( 1 === $n ) {
					/* translators: 1: plugin/theme name, 2: version, 3: vulnerability title */
					$title = sprintf( __( '%1$s %2$s has a known vulnerability: %3$s', 'wordgate' ), $name, $version, $summary['items'][0]['title'] );
				} else {
					/* translators: 1: plugin/theme name, 2: version, 3: count */
					$title = sprintf( __( '%1$s %2$s has %3$d known vulnerabilities', 'wordgate' ), $name, $version, $n );
				}
				if ( $summary['fixed_in'] ) {
					/* translators: %s: version */
					$advice = sprintf( __( 'Update to version %s or later.', 'wordgate' ), $summary['fixed_in'] );
				} elseif ( $summary['newer_than'] ) {
					/* translators: %s: version */
					$advice = sprintf( __( 'Update to the latest version (newer than %s).', 'wordgate' ), $summary['newer_than'] );
				} else {
					$advice = __( 'No fixed version is available. Consider removing it and finding an alternative.', 'wordgate' );
				}
				if ( $summary['unfixed'] && ( $summary['fixed_in'] || $summary['newer_than'] ) ) {
					$advice .= ' ' . __( 'Some of these have no fix yet; consider replacing this component.', 'wordgate' );
				}
				if ( ! $active ) {
					$advice .= ' ' . __( 'It is inactive, but its files can still be attacked directly — delete it if you do not use it.', 'wordgate' );
				}
				self::issue(
					'vulnerable_' . $kind,
					$summary['severity'],
					$title,
					$advice,
					'',
					array(
						'kind'            => $kind,
						'slug'            => $slug,
						'version'         => $version,
						'fixed_in'        => $summary['fixed_in'],
						'vulnerabilities' => $summary['items'],
					),
					$kind . ':' . $slug
				);
			}
			if ( 'plugin' === $kind && ! empty( $data['closed'] ) ) {
				self::issue(
					'abandoned_plugin',
					'medium',
					/* translators: %s: plugin name */
					sprintf( __( 'Plugin removed from wordpress.org: %s', 'wordgate' ), $name ),
					__( 'This plugin has been closed on wordpress.org and will not receive security updates. Reason given:', 'wordgate' ) . ' ' . ( ! empty( $data['closed_reason'] ) ? $data['closed_reason'] : __( 'unknown', 'wordgate' ) ),
					'',
					array( 'slug' => $slug ),
					'abandoned:' . $slug
				);
			}
		}
		return true;
	}

	private static function phaseIndex( $deadline ) {
		$list = self::tempFile( 'scan-files.php' );
		$fp   = fopen( $list, 'w' ); // phpcs:ignore
		fwrite( $fp, "<?php exit; // WordGate scan index ?>\n" ); // phpcs:ignore
		$verified     = self::verified();
		$exts         = array_flip( array_merge( self::signatures()->extensions(), array( 'php', 'phtml', 'php5', 'php7', 'phar' ) ) );
		$skip         = array( realpath( WORDGATE_DATA_DIR ), realpath( WP_CONTENT_DIR . '/upgrade' ) );
		$roots        = array( ABSPATH );
		$abs_real     = realpath( ABSPATH );
		$content_real = realpath( WP_CONTENT_DIR );
		if ( $content_real && ( ! $abs_real || 0 !== strpos( rtrim( $content_real, '/' ) . '/', rtrim( $abs_real, '/' ) . '/' ) ) ) {
			$roots[] = WP_CONTENT_DIR;
		}
		$uploads = wp_get_upload_dir();
		$count   = 0;
		foreach ( $roots as $root ) {
			foreach ( self::walk( $root, $skip ) as $path ) {
				if ( isset( $verified[ $path ] ) ) {
					continue;
				}
				$ext = strtolower( pathinfo( $path, PATHINFO_EXTENSION ) );
				if ( ! isset( $exts[ $ext ] ) ) {
					continue;
				}
				if ( ! Settings::get( 'scan_uploads' ) && 0 === strpos( $path, $uploads['basedir'] ) && ! self::isExecutable( $path ) ) {
					continue;
				}
				fwrite( $fp, $path . "\n" ); // phpcs:ignore
				++$count;
			}
		}
		fclose( $fp ); // phpcs:ignore
		self::$state['stats']['files_total'] = $count;
		return true;
	}

	private static function phaseFiles( $deadline ) {
		$list = self::tempFile( 'scan-files.php' );
		if ( ! file_exists( $list ) ) {
			return true;
		}
		$fp = fopen( $list, 'r' ); // phpcs:ignore
		fseek( $fp, (int) self::$state['cursor'] );
		$max     = max( 64, (int) Settings::get( 'scan_max_file_kb' ) ) * 1024;
		$uploads = wp_get_upload_dir();
		$sigs    = self::signatures();

		while ( false !== ( $line = fgets( $fp ) ) ) { // phpcs:ignore
			$path = rtrim( $line, "\n" );
			if ( '' === $path || 0 === strpos( $path, '<?php' ) ) {
				continue;
			}
			++self::$state['stats']['files_scanned'];

			if ( is_file( $path ) && is_readable( $path ) ) {
				$ext = strtolower( pathinfo( $path, PATHINFO_EXTENSION ) );
				if ( self::isExecutable( $path ) && 0 === strpos( $path, trailingslashit( $uploads['basedir'] ) ) ) {
					self::issue(
						'uploads_php',
						'high',
						/* translators: %s: file */
						sprintf( __( 'PHP file in uploads directory: %s', 'wordgate' ), self::rel( $path ) ),
						__( 'The uploads directory should contain media, not executable code. PHP files here are almost always backdoors uploaded through a vulnerable plugin.', 'wordgate' ),
						$path,
						array( 'repair' => 'delete' )
					);
				}
				$size = filesize( $path );
				if ( $size > 0 && $size <= $max ) {
					$hits = $sigs->scan( (string) file_get_contents( $path ), $ext ); // phpcs:ignore
					foreach ( $hits as $hit ) {
						self::issue(
							'malware',
							$hit['severity'],
							/* translators: 1: file, 2: signature name */
							sprintf( __( 'Possible malware in %1$s: %2$s', 'wordgate' ), self::rel( $path ), $hit['name'] ),
							__( 'This file matches a known malicious code pattern. Review it carefully: if you do not recognise it, delete it or restore a clean copy, then change all passwords.', 'wordgate' ),
							$path,
							array(
								'signature' => $hit['id'],
								'matched'   => $hit['matched'],
								'offset'    => $hit['offset'],
								'repair'    => 'delete',
							),
							$path . '|' . $hit['id']
						);
					}
				}
			}

			if ( microtime( true ) > $deadline ) {
				self::$state['cursor'] = ftell( $fp );
				fclose( $fp ); // phpcs:ignore
				return false;
			}
		}
		fclose( $fp ); // phpcs:ignore
		return true;
	}

	/**
	 * Resumable database content scan: wp_options (siteurl/home tampering +
	 * widgets/theme_mods/autoloaded options), wp_posts (public types + latest
	 * revisions), and wp_comments (content + author URL). Uses indexed ID
	 * cursors so 100k+ row sites complete within shared-hosting time budgets.
	 */
	private static function phaseDatabase( $deadline ) {
		global $wpdb;
		$sigs = self::contentSignatures();
		if ( ! isset( self::$state['db'] ) || ! is_array( self::$state['db'] ) ) {
			self::$state['db'] = array(
				'stage'  => 'options_urls',
				'cursor' => 0,
			);
		}
		$db =& self::$state['db'];

		// Stage 1: siteurl & home tampering check.
		if ( 'options_urls' === $db['stage'] ) {
			// phpcs:disable WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
			$raw_urls = $wpdb->get_results(
				"SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name IN ('siteurl','home')",
				ARRAY_A
			);
			// phpcs:enable
			$current = array( 'siteurl' => '', 'home' => '' );
			foreach ( (array) $raw_urls as $r ) {
				$current[ $r['option_name'] ] = (string) $r['option_value'];
			}
			$prev      = get_option( DatabaseAudit::URLS_OPTION, null );
			$constants = array();
			if ( defined( 'WP_SITEURL' ) && WP_SITEURL ) {
				$constants['siteurl'] = (string) WP_SITEURL;
			}
			if ( defined( 'WP_HOME' ) && WP_HOME ) {
				$constants['home'] = (string) WP_HOME;
			}
			$url_findings = DatabaseAudit::checkSiteUrls( $current, is_array( $prev ) ? $prev : null, $constants );
			foreach ( $url_findings as $f ) {
				self::issue( $f['type'], $f['severity'], $f['title'], $f['description'], '', $f['data'], $f['subject'] );
			}
			if ( null === $prev || empty( $url_findings ) ) {
				update_option( DatabaseAudit::URLS_OPTION, $current, false );
			}
			$db['stage']  = 'options';
			$db['cursor'] = 0;
		}

		// Stage 2: widgets, theme_mods, and suspicious autoloaded wp_options.
		if ( 'options' === $db['stage'] ) {
			while ( microtime( true ) < $deadline ) {
				// phpcs:disable WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
				$rows = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT option_id, option_name, option_value
						 FROM {$wpdb->options}
						 WHERE option_id > %d
						   AND option_name NOT LIKE %s
						   AND option_name NOT LIKE %s
						   AND option_name NOT LIKE %s
						   AND (
						     option_name LIKE %s
						     OR option_name LIKE %s
						     OR (
						       autoload IN ('yes','on','auto','auto-on')
						       AND (
						         option_value LIKE %s
						         OR option_value LIKE %s
						         OR option_value LIKE %s
						         OR option_value LIKE %s
						         OR option_value LIKE %s
						         OR option_value LIKE %s
						       )
						     )
						   )
						 ORDER BY option_id ASC
						 LIMIT 100",
						(int) $db['cursor'],
						'wordgate\_%',
						'\_transient\_%',
						'\_site\_transient\_%',
						'widget\_%',
						'theme\_mods\_%',
						'%<script%',
						'%eval(%',
						'%base64\_decode(%',
						'%fromCharCode%',
						'%<iframe%',
						'%<?php%'
					),
					ARRAY_A
				);
				// phpcs:enable
				if ( ! $rows ) {
					$db['stage']  = 'posts';
					$db['cursor'] = 0;
					break;
				}
				foreach ( $rows as $row ) {
					$db['cursor'] = (int) $row['option_id'];
					$val          = (string) $row['option_value'];
					if ( '' === $val || strlen( $val ) > 512 * 1024 ) {
						continue;
					}
					foreach ( $sigs->scan( $val, 'option' ) as $hit ) {
						self::issue(
							'db_option',
							$hit['severity'],
							/* translators: 1: option name, 2: signature name */
							sprintf( __( 'Suspicious content in option "%1$s": %2$s', 'wordgate' ), $row['option_name'], $hit['name'] ),
							__( 'This wp_options value matches a known malicious injection pattern. Inspect the option in your database or widgets/customizer settings and remove injected code.', 'wordgate' ),
							'',
							array(
								'db_type'   => 'option',
								'option'    => $row['option_name'],
								'signature' => $hit['id'],
								'matched'   => $hit['matched'],
							),
							'db_option:' . $row['option_name'] . ':' . $hit['id']
						);
					}
				}
			}
			if ( 'options' === $db['stage'] ) {
				return false;
			}
		}

		// Stage 3: wp_posts (all public post types + latest revision per post).
		if ( 'posts' === $db['stage'] ) {
			$public_types = array_values( get_post_types( array( 'public' => true ) ) );
			if ( ! $public_types ) {
				$public_types = array( 'post', 'page' );
			}
			$placeholders = implode( ',', array_fill( 0, count( $public_types ), '%s' ) );

			while ( microtime( true ) < $deadline ) {
				$params = array_merge( array( (int) $db['cursor'] ), $public_types );
				// phpcs:disable WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
				$rows = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT ID, post_title, post_type, post_parent, post_content
						 FROM {$wpdb->posts}
						 WHERE ID > %d
						   AND post_status NOT IN ('auto-draft','trash')
						   AND (
						     post_type IN ({$placeholders})
						     OR (
						       post_type = 'revision'
						       AND ID = (
						         SELECT MAX(r.ID) FROM {$wpdb->posts} r
						         WHERE r.post_parent = {$wpdb->posts}.post_parent AND r.post_type = 'revision'
						       )
						     )
						   )
						 ORDER BY ID ASC
						 LIMIT 200",
						$params
					),
					ARRAY_A
				);
				// phpcs:enable
				if ( ! $rows ) {
					$db['stage']  = 'comments';
					$db['cursor'] = 0;
					break;
				}
				foreach ( $rows as $row ) {
					$db['cursor'] = (int) $row['ID'];
					$content      = (string) $row['post_content'];
					if ( '' === $content ) {
						continue;
					}
					foreach ( $sigs->scan( $content, 'post' ) as $hit ) {
						$edit_id = 'revision' === $row['post_type'] && ! empty( $row['post_parent'] ) ? (int) $row['post_parent'] : (int) $row['ID'];
						$label   = '' !== trim( (string) $row['post_title'] ) ? $row['post_title'] : '#' . $edit_id;
						self::issue(
							'db_post',
							$hit['severity'],
							/* translators: 1: post type, 2: post title, 3: signature name */
							sprintf( __( 'Suspicious content in %1$s "%2$s": %3$s', 'wordgate' ), $row['post_type'], $label, $hit['name'] ),
							__( 'This post contains a pattern commonly used by injected scripts, redirects, or SEO spam. Open it in the editor to review and clean up any unexpected code.', 'wordgate' ),
							'',
							array(
								'db_type'   => 'post',
								'object_id' => $edit_id,
								'post_type' => $row['post_type'],
								'signature' => $hit['id'],
								'matched'   => $hit['matched'],
							),
							'db_post:' . $row['ID'] . ':' . $hit['id']
						);
					}
				}
			}
			if ( 'posts' === $db['stage'] ) {
				return false;
			}
		}

		// Stage 4: wp_comments (comment_content + comment_author_url).
		if ( 'comments' === $db['stage'] ) {
			while ( microtime( true ) < $deadline ) {
				// phpcs:disable WordPress.DB.PreparedSQL, WordPress.DB.DirectDatabaseQuery
				$rows = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT comment_ID, comment_post_ID, comment_author, comment_author_url, comment_content
						 FROM {$wpdb->comments}
						 WHERE comment_ID > %d
						   AND comment_approved NOT IN ('trash','spam','post-trashed')
						 ORDER BY comment_ID ASC
						 LIMIT 200",
						(int) $db['cursor']
					),
					ARRAY_A
				);
				// phpcs:enable
				if ( ! $rows ) {
					unset( self::$state['db'] );
					return true;
				}
				foreach ( $rows as $row ) {
					$db['cursor'] = (int) $row['comment_ID'];
					$haystack     = (string) $row['comment_content'] . "\n" . (string) $row['comment_author_url'];
					if ( '' === trim( $haystack ) ) {
						continue;
					}
					foreach ( $sigs->scan( $haystack, 'comment' ) as $hit ) {
						self::issue(
							'db_comment',
							$hit['severity'],
							/* translators: 1: comment ID, 2: signature name */
							sprintf( __( 'Suspicious content in comment #%1$d: %2$s', 'wordgate' ), (int) $row['comment_ID'], $hit['name'] ),
							__( 'This comment contains a script injection or malicious markup pattern. Review it in the comment editor and delete or mark it as spam.', 'wordgate' ),
							'',
							array(
								'db_type'   => 'comment',
								'object_id' => (int) $row['comment_ID'],
								'post_id'   => (int) $row['comment_post_ID'],
								'signature' => $hit['id'],
								'matched'   => $hit['matched'],
							),
							'db_comment:' . $row['comment_ID'] . ':' . $hit['id']
						);
					}
				}
			}
			return false;
		}

		unset( self::$state['db'] );
		return true;
	}

	private static function phaseChecks( $deadline ) {
		global $wp_version;

		$freshness = self::refreshUpdateData();
		if ( ! $freshness['ok'] ) {
			self::issue(
				'update_check_failed',
				'medium',
				__( 'WordPress cannot check for plugin and theme updates', 'wordgate' ),
				__( 'Update information is missing or more than two days old, so outdated components may go unreported. Your host may be blocking connections to api.wordpress.org, or WP-Cron may not be running. Visit Dashboard → Updates and click "Check again"; if that fails, contact your host.', 'wordgate' ),
				'',
				$freshness,
				'update_check_failed'
			);
		}

		$core = get_site_transient( 'update_core' );
		if ( isset( $core->updates[0]->response ) && 'upgrade' === $core->updates[0]->response ) {
			self::issue( 'core_update', 'high', sprintf( __( 'WordPress %1$s is available (you have %2$s)', 'wordgate' ), $core->updates[0]->current, $wp_version ), __( 'Core updates frequently include security fixes. Update from Dashboard → Updates.', 'wordgate' ), '', array(), 'core_update' );
		}

		$plugins = get_site_transient( 'update_plugins' );
		if ( ! empty( $plugins->response ) ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$all = get_plugins();
			foreach ( $plugins->response as $file => $update ) {
				if ( isset( $all[ $file ] ) ) {
					self::issue( 'plugin_update', 'medium', sprintf( __( 'Update available for %1$s (%2$s → %3$s)', 'wordgate' ), $all[ $file ]['Name'], $all[ $file ]['Version'], $update->new_version ), __( 'Outdated plugins are the #1 cause of hacked WordPress sites.', 'wordgate' ), '', array(), 'plugin_update:' . $file . ':' . $update->new_version );
				}
			}
		}

		$themes = get_site_transient( 'update_themes' );
		if ( ! empty( $themes->response ) ) {
			foreach ( $themes->response as $slug => $update ) {
				$theme = wp_get_theme( $slug );
				self::issue( 'theme_update', 'medium', sprintf( __( 'Update available for theme %1$s (%2$s → %3$s)', 'wordgate' ), $theme->get( 'Name' ), $theme->get( 'Version' ), $update['new_version'] ), __( 'Keep themes up to date, including inactive ones.', 'wordgate' ), '', array(), 'theme_update:' . $slug . ':' . $update['new_version'] );
			}
		}

		if ( version_compare( PHP_VERSION, '8.2', '<' ) ) {
			self::issue( 'php_eol', 'medium', sprintf( __( 'PHP %s no longer receives security updates', 'wordgate' ), PHP_VERSION ), __( 'Ask your host to upgrade to a supported PHP version (8.2 or newer).', 'wordgate' ), '', array(), 'php_eol' );
		}

		if ( defined( 'WP_DEBUG' ) && WP_DEBUG && defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY !== false && 'production' === wp_get_environment_type() ) {
			self::issue( 'debug_display', 'medium', __( 'Debug output is shown to visitors', 'wordgate' ), __( 'WP_DEBUG_DISPLAY exposes file paths and errors to attackers. Set WP_DEBUG_DISPLAY to false in wp-config.php on live sites.', 'wordgate' ), '', array(), 'debug_display' );
		}

		$log = WP_CONTENT_DIR . '/debug.log';
		if ( file_exists( $log ) && filesize( $log ) > 0 ) {
			self::issue( 'debug_log', 'medium', __( 'debug.log is present in wp-content', 'wordgate' ), __( 'This file is often publicly downloadable and can leak paths, queries and sometimes credentials. Delete it, or point WP_DEBUG_LOG at a path outside the web root.', 'wordgate' ), $log, array( 'repair' => 'delete' ), 'debug_log' );
		}

		$admin = get_user_by( 'login', 'admin' );
		if ( $admin && user_can( $admin, 'manage_options' ) ) {
			self::issue( 'admin_username', 'low', __( 'An administrator uses the username "admin"', 'wordgate' ), __( '"admin" is the first username bots try. Create a new administrator with a unique name and delete this one (attributing content to the new user).', 'wordgate' ), '', array(), 'admin_username' );
		}

		$config = file_exists( ABSPATH . 'wp-config.php' ) ? ABSPATH . 'wp-config.php' : dirname( ABSPATH ) . '/wp-config.php';
		if ( file_exists( $config ) && ( fileperms( $config ) & 0x0004 ) && DIRECTORY_SEPARATOR === '/' ) {
			self::issue( 'config_perms', 'medium', __( 'wp-config.php is world-readable', 'wordgate' ), __( 'Other accounts on the same server may be able to read your database password. Set permissions to 600 or 640.', 'wordgate' ), $config, array(), 'config_perms' );
		}

		if ( ! is_ssl() && 0 !== strpos( home_url(), 'https://' ) ) {
			self::issue( 'no_https', 'medium', __( 'Site is not served over HTTPS', 'wordgate' ), __( 'Passwords and cookies are sent in clear text. Enable HTTPS (free certificates are available from Let\'s Encrypt via most hosts).', 'wordgate' ), '', array(), 'no_https' );
		}

		$roles = (array) Settings::get( 'tfa_required_roles' );
		if ( ! in_array( 'administrator', $roles, true ) ) {
			$without = 0;
			foreach ( get_users( array( 'role' => 'administrator', 'fields' => array( 'ID' ) ) ) as $u ) {
				if ( ! \WordGate\Login\TwoFactor::isEnabled( $u->ID ) ) {
					++$without;
				}
			}
			if ( $without ) {
				self::issue( 'admins_no_2fa', 'low', sprintf( _n( '%d administrator has no two-factor authentication', '%d administrators have no two-factor authentication', $without, 'wordgate' ), $without ), __( 'Two-factor authentication stops account takeover even when a password is stolen. Require it for administrators under WordGate → Login Security.', 'wordgate' ), '', array(), 'admins_no_2fa' );
			}
		}

		// Suspicious administrator accounts & hidden-user hooks.
		$stored_snap = get_option( AdminAudit::SNAPSHOT_OPTION, null );
		$previous    = is_array( $stored_snap ) && isset( $stored_snap['admins'] ) && is_array( $stored_snap['admins'] ) ? $stored_snap['admins'] : null;
		$snap_since  = is_array( $stored_snap ) && ! empty( $stored_snap['updated'] ) ? (int) $stored_snap['updated'] : 0;
		$current_adm = AdminAudit::collectFromDatabase();
		$visible_ids = array_map(
			'intval',
			get_users(
				array(
					'role'   => 'administrator',
					'fields' => 'ID',
				)
			)
		);
		// Only compare against get_users() for users who actually hold the administrator role.
		$role_admins = array_filter(
			$current_adm,
			static function ( $a ) {
				return in_array( 'administrator', (array) $a['roles'], true );
			}
		);
		$visible_for_check = array();
		foreach ( $current_adm as $aid => $a ) {
			if ( ! isset( $role_admins[ $aid ] ) || in_array( (int) $aid, $visible_ids, true ) ) {
				$visible_for_check[] = (int) $aid;
			}
		}
		$logged = null !== $previous ? AdminAudit::recentLoggedCreations( max( 0, $snap_since - HOUR_IN_SECONDS ) ) : array();
		$audit  = AdminAudit::audit( $previous, $current_adm, $logged, $visible_for_check );
		foreach ( $audit['findings'] as $f ) {
			self::issue( $f['type'], $f['severity'], $f['title'], $f['description'], '', $f['data'], $f['subject'] );
		}
		foreach ( AdminAudit::inspectPreUserQueryHooks() as $hook ) {
			self::issue(
				'hidden_user_hook',
				'high',
				/* translators: %s: callback name */
				sprintf( __( 'Active pre_user_query filter detected: %s', 'wordgate' ), $hook['name'] ),
				__( 'A plugin or theme is hooking pre_user_query, which malware commonly uses to hide backdoor administrator accounts from the Users screen. Verify that this hook belongs to a legitimate plugin.', 'wordgate' ),
				$hook['file'],
				$hook,
				'pre_user_query:' . $hook['name']
			);
		}
		// Persist baseline (preserving untrusted new admins as open until trusted or removed).
		$ignored_ids = array();
		foreach ( Issues::all( 'ignored' ) as $ign ) {
			if ( in_array( $ign['type'], array( 'suspicious_admin', 'admin_added' ), true ) && ! empty( $ign['data']['user_id'] ) ) {
				$ignored_ids[] = (int) $ign['data']['user_id'];
			}
		}
		$next_snap = AdminAudit::nextSnapshot( $previous, $current_adm, $ignored_ids );
		update_option(
			AdminAudit::SNAPSHOT_OPTION,
			array(
				'updated' => time(),
				'admins'  => $next_snap,
			),
			false
		);

		// Verify WordGate's data directory and .user.ini are not publicly downloadable (e.g. Nginx without deny rules).
		$data_real    = realpath( WORDGATE_DATA_DIR );
		$content_real = realpath( WP_CONTENT_DIR );
		if ( $data_real && $content_real && 0 === strpos( $data_real, rtrim( $content_real, '/' ) . '/' ) && file_exists( WORDGATE_DATA_DIR . '/.htaccess' ) ) {
			$rel_data = ltrim( substr( $data_real, strlen( rtrim( $content_real, '/' ) ) ), '/' );
			$probe    = wp_remote_get( content_url( $rel_data . '/.htaccess' ), array( 'timeout' => 5, 'redirection' => 0 ) );
			if ( ! is_wp_error( $probe ) && 200 === wp_remote_retrieve_response_code( $probe ) && false !== strpos( wp_remote_retrieve_body( $probe ), 'Require all denied' ) ) {
				self::issue(
					'data_dir_exposed',
					'high',
					__( 'WordGate data directory is publicly accessible over HTTP', 'wordgate' ),
					__( 'Your web server (likely Nginx) is ignoring .htaccess in wp-content/wordgate/, allowing direct downloads of non-PHP files such as attack-log.jsonl. Add a server deny rule for wp-content/wordgate/ (see WordGate → Firewall).', 'wordgate' ),
					WORDGATE_DATA_DIR,
					array(),
					'data_dir_exposed'
				);
			}
		}
		if ( file_exists( ABSPATH . '.user.ini' ) ) {
			$probe = wp_remote_get( home_url( '/.user.ini' ), array( 'timeout' => 5, 'redirection' => 0 ) );
			if ( ! is_wp_error( $probe ) && 200 === wp_remote_retrieve_response_code( $probe ) && false !== strpos( wp_remote_retrieve_body( $probe ), 'auto_prepend_file' ) ) {
				self::issue(
					'user_ini_exposed',
					'medium',
					__( '.user.ini is publicly accessible over HTTP', 'wordgate' ),
					__( 'Your web server is serving /.user.ini directly, revealing server file paths. Block access to .user.ini in your web server configuration (see WordGate → Firewall).', 'wordgate' ),
					ABSPATH . '.user.ini',
					array(),
					'user_ini_exposed'
				);
			}
		}

		// Auto-detect IP source / proxy misconfiguration via loopback probe & recent event IPs.
		$proxy_diag = \WordGate\Firewall\ProxyDetector::diagnose( true );
		if ( 'warning' === $proxy_diag['status'] ) {
			self::issue(
				'proxy_misconfigured',
				'medium',
				__( 'Client IP / proxy detection may be misconfigured', 'wordgate' ),
				$proxy_diag['message'] . ' ' . __( 'Review WordGate → Firewall → Client IP source and Trusted proxy IPs.', 'wordgate' ),
				'',
				array(
					'code'               => $proxy_diag['code'],
					'preset'             => $proxy_diag['preset'],
					'recommended_source' => $proxy_diag['recommended_source'],
				),
				'proxy_misconfigured:' . $proxy_diag['code']
			);
		}
		return true;
	}

	private static function phaseFinish( $deadline ) {
		$resolved = Issues::resolveStale( self::$state['id'] );
		self::cleanupTemp();
		self::$state['status']   = 'done';
		self::$state['finished'] = time();
		$summary                 = array(
			'id'               => self::$state['id'],
			'started'          => self::$state['started'],
			'finished'         => time(),
			'source'           => self::$state['source'],
			'files_scanned'    => self::$state['stats']['files_scanned'],
			'issues'           => self::$state['stats']['issues'],
			'new_issues'       => self::$state['stats']['new_issues'],
			'new_issue_titles' => self::$state['stats']['new_issue_titles'],
			'resolved'         => $resolved,
			'notes'            => self::$state['notes'],
		);
		update_option( self::LAST, $summary, false );
		EventLog::add(
			'scan_finished',
			'',
			array(
				'reason'  => sprintf( '%d issues (%d new), %d files', $summary['issues'], $summary['new_issues'], $summary['files_scanned'] ),
				'details' => array( 'duration' => $summary['finished'] - $summary['started'] ),
			)
		);
		Notifications::scanComplete( $summary );
		return true;
	}

	/* ---------------------------------------------------------------------
	 * Helpers
	 * ------------------------------------------------------------------- */

	private static function issue( $type, $severity, $title, $description, $file = '', array $data = array(), $subject = null ) {
		$is_new = Issues::report( self::$state['id'], $type, $severity, $title, $description, $file, $data, $subject );
		++self::$state['stats']['issues'];
		if ( $is_new ) {
			++self::$state['stats']['new_issues'];
			if ( count( self::$state['stats']['new_issue_titles'] ) < 50 ) {
				self::$state['stats']['new_issue_titles'][] = $title;
			}
		}
	}

	/**
	 * Make sure WordPress's update data is reasonably fresh before we rely on it.
	 * The scanner used to read the transients as-is and silently reported nothing
	 * when they were missing or stale (issue #35).
	 *
	 * @return array{ok:bool,plugins_checked:int,themes_checked:int}
	 */
	public static function refreshUpdateData() {
		$stale = static function ( $t ) {
			return ! is_object( $t ) || empty( $t->last_checked ) || time() - (int) $t->last_checked > 12 * HOUR_IN_SECONDS;
		};
		if ( ! function_exists( 'wp_update_plugins' ) ) {
			require_once ABSPATH . WPINC . '/update.php';
		}
		if ( $stale( get_site_transient( 'update_plugins' ) ) ) {
			wp_update_plugins();
		}
		if ( $stale( get_site_transient( 'update_themes' ) ) ) {
			wp_update_themes();
		}
		$p   = get_site_transient( 'update_plugins' );
		$t   = get_site_transient( 'update_themes' );
		$pc  = is_object( $p ) && ! empty( $p->last_checked ) ? (int) $p->last_checked : 0;
		$tc  = is_object( $t ) && ! empty( $t->last_checked ) ? (int) $t->last_checked : 0;
		$max = 2 * DAY_IN_SECONDS;
		return array(
			'ok'              => $pc > time() - $max && $tc > time() - $max,
			'plugins_checked' => $pc,
			'themes_checked'  => $tc,
		);
	}

	/**
	 * Latest published version of each wordpress.org plugin/theme, from WordPress's
	 * own update data ("response" = update available, "no_update" = already latest).
	 *
	 * @return array{plugin:array<string,string>,theme:array<string,string>}
	 */
	public static function latestVersions() {
		$out = array(
			'plugin' => array(),
			'theme'  => array(),
		);
		$p = get_site_transient( 'update_plugins' );
		foreach ( array( 'no_update', 'response' ) as $bucket ) {
			if ( is_object( $p ) && ! empty( $p->$bucket ) ) {
				foreach ( (array) $p->$bucket as $file => $info ) {
					$info = (object) $info;
					if ( ! empty( $info->new_version ) ) {
						$out['plugin'][ dirname( $file ) ] = (string) $info->new_version;
					}
				}
			}
		}
		$t = get_site_transient( 'update_themes' );
		foreach ( array( 'no_update', 'response' ) as $bucket ) {
			if ( is_object( $t ) && ! empty( $t->$bucket ) ) {
				foreach ( (array) $t->$bucket as $slug => $info ) {
					$info = (array) $info;
					if ( ! empty( $info['new_version'] ) ) {
						$out['theme'][ $slug ] = (string) $info['new_version'];
					}
				}
			}
		}
		return $out;
	}

	private static function note( $text ) {
		self::$state['notes'][] = $text;
	}

	private static function save() {
		update_option( self::STATE, self::$state, false );
	}

	private static function defaultBudget() {
		$max = (int) ini_get( 'max_execution_time' );
		return $max > 0 ? max( 5, min( 20, $max / 2 ) ) : 20;
	}

	private static function signatures() {
		if ( null === self::$signatures ) {
			self::$signatures = self::loadSignatures( 'signatures' );
		}
		return self::$signatures;
	}

	private static function contentSignatures() {
		if ( null === self::$contentSignatures ) {
			self::$contentSignatures = self::loadSignatures( 'content_signatures' );
		}
		return self::$contentSignatures;
	}

	private static function loadSignatures( $key ) {
		$bundled = WORDGATE_DIR . '/includes/Scanner/signatures.json';
		$feed    = \WordGate\Waf\FeedSnapshot::read( WORDGATE_DATA_DIR );
		if ( null !== $feed && \WordGate\Waf\FeedSnapshot::covers( $feed, $bundled, 'signatures_version' ) ) {
			return new Signatures( $feed[ $key ] );
		}
		$custom = WORDGATE_DATA_DIR . '/signatures.json';
		return Signatures::fromFile( file_exists( $custom ) ? $custom : $bundled, $key );
	}

	public static function isExecutable( $path ) {
		return (bool) preg_match( '/\.(?:php\d?|phtml|phar|pht|phps)$/i', $path ) || (bool) preg_match( '/\.php\d?\./i', basename( $path ) );
	}

	public static function rel( $path ) {
		return 0 === strpos( $path, ABSPATH ) ? substr( $path, strlen( ABSPATH ) ) : $path;
	}

	/**
	 * Recursively list files, without following symlinked directories.
	 *
	 * @param string[] $skip Real paths of directories to skip.
	 * @return \Generator<string>
	 */
	private static function walk( $dir, array $skip = array() ) {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		$skip = array_filter( $skip );
		$it   = new \RecursiveIteratorIterator(
			new \RecursiveCallbackFilterIterator(
				new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::UNIX_PATHS ),
				static function ( \SplFileInfo $f ) use ( $skip ) {
					if ( $f->isDir() ) {
						if ( $f->isLink() || in_array( $f->getFilename(), array( '.git', 'node_modules', '.svn' ), true ) ) {
							return false;
						}
						return ! in_array( $f->getRealPath(), $skip, true );
					}
					return true;
				}
			),
			\RecursiveIteratorIterator::LEAVES_ONLY,
			\RecursiveIteratorIterator::CATCH_GET_CHILD
		);
		foreach ( $it as $file ) {
			if ( $file->isFile() ) {
				yield $file->getPathname();
			}
		}
	}

	private static function tempFile( $name ) {
		Plugin::storage()->ensureDir();
		return WORDGATE_DATA_DIR . '/' . $name;
	}

	private static function verified() {
		if ( null === self::$verified ) {
			self::$verified = array();
			$file           = self::tempFile( 'scan-verified.php' );
			if ( file_exists( $file ) ) {
				foreach ( file( $file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) as $p ) {
					if ( 0 !== strpos( $p, '<?php' ) ) {
						self::$verified[ $p ] = true;
					}
				}
			}
		}
		return self::$verified;
	}

	private static function addVerified( array $paths ) {
		if ( $paths ) {
			$file = self::tempFile( 'scan-verified.php' );
			$head = ! file_exists( $file ) ? "<?php exit; // WordGate verified index ?>\n" : '';
			file_put_contents( $file, $head . implode( "\n", $paths ) . "\n", FILE_APPEND | LOCK_EX ); // phpcs:ignore
			self::$verified = null;
		}
	}

	private static function cleanupTemp() {
		foreach ( array( 'scan-files.php', 'scan-verified.php', 'scan-files.txt', 'scan-verified.txt' ) as $f ) {
			if ( file_exists( WORDGATE_DATA_DIR . '/' . $f ) ) {
				@unlink( WORDGATE_DATA_DIR . '/' . $f ); // phpcs:ignore
			}
		}
		self::$verified = null;
	}

	/**
	 * @return array<string,string>|null rel path => md5
	 */
	public static function coreChecksums( $version, $locale ) {
		$key    = 'wordgate_core_sums_' . md5( $version . $locale );
		$cached = get_site_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		foreach ( array_unique( array( $locale, 'en_US' ) ) as $loc ) {
			$res  = wp_remote_get( add_query_arg( array( 'version' => $version, 'locale' => $loc ), 'https://api.wordpress.org/core/checksums/1.0/' ), array( 'timeout' => 20 ) );
			$body = json_decode( wp_remote_retrieve_body( $res ), true );
			if ( ! empty( $body['checksums'] ) && is_array( $body['checksums'] ) ) {
				set_site_transient( $key, $body['checksums'], DAY_IN_SECONDS );
				return $body['checksums'];
			}
		}
		return null;
	}

	/**
	 * @return array|null rel path => ['md5' => string|string[], 'sha256' => ...], or null if unavailable.
	 */
	public static function pluginChecksums( $slug, $version ) {
		$key    = 'wordgate_plugin_sums_' . md5( $slug . $version );
		$cached = get_site_transient( $key );
		if ( false !== $cached ) {
			return is_array( $cached ) ? $cached : null;
		}
		$res  = wp_remote_get( sprintf( 'https://downloads.wordpress.org/plugin-checksums/%s/%s.json', rawurlencode( $slug ), rawurlencode( $version ) ), array( 'timeout' => 15 ) );
		$code = wp_remote_retrieve_response_code( $res );
		$body = json_decode( wp_remote_retrieve_body( $res ), true );
		$sums = 200 === $code && ! empty( $body['files'] ) ? $body['files'] : null;
		if ( ! is_wp_error( $res ) ) {
			set_site_transient( $key, null === $sums ? 'none' : $sums, DAY_IN_SECONDS );
		}
		return $sums;
	}
}
