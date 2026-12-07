<?php
/**
 * Server rules that add the headers to pages WordPress does not generate itself.
 *
 * @package VDisain\SecurityHeaders
 */

namespace VDisain\SecurityHeaders;

defined( 'ABSPATH' ) || exit;

/**
 * Keeps one marked block in .htaccess in step with the settings.
 *
 * Page caches answer before plugins load, so Headers never runs for them and a CDN then stores the page
 * without the headers. Apache adds them to those responses instead.
 */
class Htaccess {

	public const OPTION_NAME = 'vsh_htaccess';
	public const CRON_HOOK   = 'vsh_sync_htaccess';

	private const MARKER       = 'vDisain Security Headers';
	private const LOCK         = 'vsh_htaccess';
	private const MAX_ATTEMPTS = 3;

	/**
	 * Whether sync() already ran in this request.
	 *
	 * @var bool
	 */
	private static $synced = false;

	/**
	 * Work to undo if PHP stops between writing .htaccess and checking the site.
	 *
	 * @var array{path: string, content: string, written: string, existed: bool}|null
	 */
	private static $undo = null;

	/**
	 * Register hooks. An update runs no activation hook, so each request compares a fingerprint.
	 */
	public static function init(): void {
		add_action( 'wp_loaded', array( self::class, 'maybe_schedule' ) );
		add_action( 'admin_init', array( self::class, 'maybe_sync' ) );
		add_action( self::CRON_HOOK, array( self::class, 'maybe_sync' ) );
	}

	/**
	 * Let cron do the work when nobody opens the admin after an automatic update.
	 */
	public static function maybe_schedule(): void {
		if ( self::needs_sync() && ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_single_event( time(), self::CRON_HOOK );
		}
	}

	/**
	 * Sync once after an update, a settings change, or a move to another server.
	 */
	public static function maybe_sync(): void {
		if ( ! wp_doing_ajax() && self::needs_sync() ) {
			self::sync();
		}
	}

	/**
	 * Bring .htaccess in line with the settings and remember the result.
	 */
	public static function sync(): void {
		if ( self::$synced ) {
			return;
		}

		self::$synced = true;

		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

		if ( ! \WP_Upgrader::create_lock( self::LOCK, 2 * MINUTE_IN_SECONDS ) ) {
			return;
		}

		$previous = self::state();
		$current  = self::fingerprint();
		$attempts = $previous['fingerprint'] === $current ? $previous['attempts'] + 1 : 1;

		// Counted before the work starts, so a server that kills PHP midway is not tried forever.
		self::remember( $current, 'unverified', $attempts );

		try {
			$status = self::apply();
		} finally {
			self::undo();
			\WP_Upgrader::release_lock( self::LOCK );
		}

		self::remember( $current, $status, $attempts );
	}

	/**
	 * Store the result of a sync.
	 */
	private static function remember( string $fingerprint, string $status, int $attempts ): void {
		update_option(
			self::OPTION_NAME,
			array(
				'fingerprint' => $fingerprint,
				'status'      => $status,
				'attempts'    => $attempts,
				'checked'     => time(),
			)
		);
	}

	/**
	 * Remove the block when the plugin is deactivated.
	 */
	public static function deactivate(): void {
		require_once ABSPATH . 'wp-admin/includes/file.php';

		wp_clear_scheduled_hook( self::CRON_HOOK );
		delete_option( self::OPTION_NAME );

		if ( ! is_multisite() ) {
			self::remove();
		}
	}

	/**
	 * @return string Last result: active, server, off, custom, multisite, unwritable, unverified, ignored, rejected, or pending.
	 */
	public static function status(): string {
		return self::needs_sync() ? 'pending' : self::state()['status'];
	}

	/**
	 * Equivalent directives for nginx, which does not read .htaccess.
	 */
	public static function nginx_rules(): string {
		$lines = array();

		foreach ( Headers::collect( true ) as $name => $value ) {
			$lines[] = sprintf( 'add_header %s "%s";', $name, addcslashes( $value, '"\\' ) );
		}

		return implode( "\n", $lines );
	}

	/**
	 * Write the block, check the site, and take it back out if anything is off.
	 */
	private static function apply(): string {
		if ( is_multisite() ) {
			return 'multisite';
		}

		// HSTS is always included here. Its rule checks for HTTPS on each request.
		$headers = Headers::collect( true );

		if ( array() === $headers || ! self::allowed() ) {
			self::remove();

			return array() === $headers ? 'off' : 'custom';
		}

		$path     = self::path();
		$existed  = is_file( $path );
		$original = $existed ? self::read( $path ) : '';

		if ( null === $original || ! wp_is_writable( $existed ? $path : dirname( $path ) ) ) {
			return 'unwritable';
		}

		$rules    = self::rules( $headers );
		$clean    = self::replace_block( $original, '' );
		$next     = self::replace_block( $original, $rules );
		$required = self::required( $headers );
		$plain    = Probe::headers( 'plain' );
		$php      = null === $plain ? null : Probe::headers( 'php' );

		// Without a way to check the result, only rules that were checked earlier may stay.
		if ( null === $plain || null === $php ) {
			if ( $next !== $original && $clean !== $original ) {
				self::remove();
			}

			return 'unverified';
		}

		if ( $clean === $original && self::has_all( $plain, $required ) ) {
			return 'server';
		}

		if ( $next !== $original ) {
			if ( ! Probe::accepts_rules( $rules ) ) {
				self::remove();

				return 'rejected';
			}

			self::$undo = array(
				'path'    => $path,
				'content' => $clean,
				'written' => $next,
				'existed' => $existed,
			);

			ignore_user_abort( true );
			register_shutdown_function( array( self::class, 'undo' ) );

			if ( ! self::write( $path, $next ) ) {
				return 'unwritable';
			}
		}

		$plain_after = Probe::headers( 'plain' );
		$php_after   = null === $plain_after ? null : Probe::headers( 'php' );
		$result      = 'active';

		// With the block already in place, the first check shows its own effect and is no baseline.
		$baseline = $clean === $original ? $php : array();

		if ( null === $plain_after || null === $php_after || self::adds_duplicates( $baseline, $php_after, $headers ) ) {
			$result = 'rejected';
		} elseif ( ! self::has_all( $plain_after, $required ) ) {
			$result = 'ignored';
		}

		if ( 'active' !== $result ) {
			if ( null === self::$undo ) {
				self::remove();
			}

			return $result;
		}

		self::$undo = null;

		if ( $next !== $original ) {
			self::purge_cdn();
		}

		return 'active';
	}

	/**
	 * Put .htaccess back unless the new rules were confirmed. Public only for the shutdown handler.
	 */
	public static function undo(): void {
		if ( null === self::$undo ) {
			return;
		}

		$undo       = self::$undo;
		self::$undo = null;
		$current    = self::read( $undo['path'] );

		$current    = null === $current ? '' : $current;

		// A cut-off write is only the start of the new file. Otherwise begin with the file as it is now,
		// because another plugin may have written its own rules meanwhile.
		$cut_off = $current !== $undo['written'] && str_starts_with( $undo['written'], $current );
		$content = $cut_off ? $undo['content'] : self::replace_block( $current, '' );

		if ( ! $undo['existed'] && '' === $content ) {
			wp_delete_file( $undo['path'] );

			return;
		}

		self::write( $undo['path'], $content );
	}

	/**
	 * Remove the block and leave everything else as it was.
	 */
	private static function remove(): void {
		$path     = self::path();
		$original = is_file( $path ) ? self::read( $path ) : null;

		if ( null === $original ) {
			return;
		}

		$clean = self::replace_block( $original, '' );

		if ( $clean !== $original && wp_is_writable( $path ) && self::write( $path, $clean ) ) {
			self::purge_cdn();
		}
	}

	/**
	 * Ask the CDN to drop pages it stored with the old headers.
	 *
	 * FlyingPress purges FlyingCDN, Cloudflare, and host caches on this action. The cached HTML files
	 * on the server stay, because Apache adds the headers to them.
	 */
	private static function purge_cdn(): void {
		if ( class_exists( '\FlyingPress\Purge' ) ) {
			// phpcs:ignore WordPress.NamingConventions -- FlyingPress hook name.
			do_action( 'flying_press_purge_pages:before' );
		}

		/**
		 * Fires after the server rules changed, so other caches in front of the site can be purged.
		 */
		do_action( 'vdisain_security_headers_rules_changed' );
	}

	/**
	 * Custom code may vary headers per page. Fixed server rules cannot, so they need an explicit opt-in.
	 */
	private static function allowed(): bool {
		$default = ! has_filter( 'vdisain_security_headers' ) && ! has_filter( 'vdisain_security_headers_enabled' );

		return (bool) apply_filters( 'vdisain_security_headers_htaccess', $default );
	}

	/**
	 * @param array<string, string> $headers Header map.
	 */
	private static function rules( array $headers ): string {
		$not_admin = '%{REQUEST_URI} !~ m#/wp-admin/#';
		$https     = "( %{HTTPS} == 'on' || req_novary('X-Forwarded-Proto') == 'https' )";
		$lines     = array(
			'# BEGIN ' . self::MARKER,
			'# Managed by the plugin. Adds the headers to cached pages. Existing headers are kept.',
			'<IfModule mod_headers.c>',
			'<FilesMatch "(^index\.php|\.html([._](gz|gzip|br))?)$">',
		);

		// Not "setifempty": it misses headers from PHP-FPM, which Apache keeps in a second table, and doubles them.
		foreach ( $headers as $name => $value ) {
			$lines[] = sprintf(
				'Header set %1$s "%2$s" "expr=-z resp(\'%1$s\') && %3$s"',
				$name,
				str_replace( array( '\\', '"', '%' ), array( '\\\\', '\\"', '%%' ), $value ),
				'strict-transport-security' === strtolower( $name ) ? $https . ' && ' . $not_admin : $not_admin
			);
		}

		$lines[] = '</FilesMatch>';
		$lines[] = '</IfModule>';
		$lines[] = '# END ' . self::MARKER;

		return implode( "\n", $lines );
	}

	/**
	 * Replace, add, or (with empty rules) remove the block. Adding and removing restores the same bytes.
	 */
	private static function replace_block( string $content, string $rules ): string {
		$marker  = preg_quote( self::MARKER, '/' );
		$pattern = '/(\r?\n)?# BEGIN ' . $marker . '\b(?:(?!# BEGIN ).)*?# END ' . $marker . '(\r?\n)?/s';

		if ( 1 !== preg_match( $pattern, $content, $match, PREG_OFFSET_CAPTURE ) ) {
			return '' === $rules ? $content : $content . "\n" . $rules . "\n";
		}

		$before = substr( $content, 0, $match[0][1] );
		$after  = substr( $content, $match[0][1] + strlen( $match[0][0] ) );

		if ( '' !== $rules ) {
			return $before . "\n" . $rules . "\n" . $after;
		}

		// Never join the last line before the block with the first line after it.
		$glue = '' !== $before && '' !== $after && "\n" !== substr( $before, -1 ) ? "\n" : '';

		return $before . $glue . $after;
	}

	/**
	 * HSTS depends on how a proxy reports HTTPS, so it only counts when it is the only header.
	 *
	 * @param array<string, string> $headers Header map.
	 * @return string[]
	 */
	private static function required( array $headers ): array {
		$names = array_map( 'strtolower', array_keys( $headers ) );
		$other = array_values( array_diff( $names, array( 'strict-transport-security' ) ) );

		return array() === $other ? $names : $other;
	}

	/**
	 * @param array<string, int> $sent  Header counts from a self-check.
	 * @param string[]           $names Lowercase header names.
	 */
	private static function has_all( array $sent, array $names ): bool {
		return array() === array_diff( $names, array_keys( $sent ) );
	}

	/**
	 * @param array<string, int>    $before  Counts without the rules.
	 * @param array<string, int>    $after   Counts with the rules.
	 * @param array<string, string> $headers Header map.
	 */
	private static function adds_duplicates( array $before, array $after, array $headers ): bool {
		foreach ( array_keys( $headers ) as $name ) {
			$name = strtolower( $name );

			if ( ( $after[ $name ] ?? 0 ) > max( 1, $before[ $name ] ?? 0 ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * True after an update, a settings change, or a move, and for a few retries if a check failed.
	 */
	private static function needs_sync(): bool {
		$state = self::state();

		if ( $state['fingerprint'] !== self::fingerprint() ) {
			return true;
		}

		return 'unverified' === $state['status']
			&& $state['attempts'] < self::MAX_ATTEMPTS
			&& $state['checked'] + HOUR_IN_SECONDS < time();
	}

	/**
	 * Everything that decides what the block contains and where it lives.
	 */
	private static function fingerprint(): string {
		return md5( (string) wp_json_encode( array( VSH_VERSION, ABSPATH, Headers::is_disabled(), Settings::get() ) ) );
	}

	/**
	 * @return array{fingerprint: string, status: string, attempts: int, checked: int}
	 */
	private static function state(): array {
		$stored = get_option( self::OPTION_NAME );
		$stored = is_array( $stored ) ? $stored : array();

		return array(
			'fingerprint' => (string) ( $stored['fingerprint'] ?? '' ),
			'status'      => (string) ( $stored['status'] ?? 'pending' ),
			'attempts'    => (int) ( $stored['attempts'] ?? 0 ),
			'checked'     => (int) ( $stored['checked'] ?? 0 ),
		);
	}

	/**
	 * The .htaccess next to the index.php that serves the site.
	 */
	private static function path(): string {
		$home = get_home_path();

		return ( is_file( $home . 'index.php' ) ? $home : ABSPATH ) . '.htaccess';
	}

	/**
	 * @return string|null Null when the file cannot be read.
	 */
	private static function read( string $path ): ?string {
		clearstatcache( true, $path );

		// phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- Local file.
		$content = is_readable( $path ) ? @file_get_contents( $path ) : false;

		return false === $content ? null : $content;
	}

	/**
	 * @return bool True when every byte was written.
	 */
	private static function write( string $path, string $content ): bool {
		// phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- Local file, needs a lock.
		return strlen( $content ) === @file_put_contents( $path, $content, LOCK_EX );
	}
}
