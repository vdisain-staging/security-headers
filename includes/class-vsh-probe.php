<?php
/**
 * Requests the site makes to itself to see what the web server really does.
 *
 * @package VDisain\SecurityHeaders
 */

namespace VDisain\SecurityHeaders;

defined( 'ABSPATH' ) || exit;

/**
 * Answers and sends the self-check requests used before and after .htaccess is changed.
 */
class Probe {

	private const TOKEN_ARG = 'vsh-check';
	private const MODE_ARG  = 'vsh-mode';

	/**
	 * Answer a self-check with a tiny response, before themes or page caches get involved.
	 *
	 * In "plain" mode PHP sends none of our headers, like a page-cache hit. In "php" mode it sends all
	 * of them, like a normal page, which shows whether the server would send any header twice.
	 */
	public static function maybe_respond(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only, no state change.
		$token = isset( $_GET[ self::TOKEN_ARG ] ) && is_string( $_GET[ self::TOKEN_ARG ] ) ? $_GET[ self::TOKEN_ARG ] : '';
		$mode  = isset( $_GET[ self::MODE_ARG ] ) ? $_GET[ self::MODE_ARG ] : '';
		// phpcs:enable

		if ( 1 !== preg_match( '/\A[a-f0-9]{32}\z/', $token ) || headers_sent() ) {
			return;
		}

		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true );
		}

		nocache_headers();
		header( 'Content-Type: text/plain; charset=utf-8' );
		header( 'X-VSH-Check: ' . $token );

		if ( 'php' === $mode ) {
			foreach ( Headers::collect() as $name => $value ) {
				header( $name . ': ' . $value );
			}
		}

		echo 'ok';
		exit;
	}

	/**
	 * Ask the site for a self-check response.
	 *
	 * @param string $mode "plain" or "php".
	 * @return array<string, int>|null How often each header was sent, or null when WordPress did not answer.
	 */
	public static function headers( string $mode ): ?array {
		$token = self::token();
		$url   = add_query_arg(
			array(
				self::TOKEN_ARG => $token,
				self::MODE_ARG  => $mode,
			),
			home_url( '/' )
		);

		// The token proves the answer came from this site now, not from a CDN copy or an error page.
		foreach ( array( false, true ) as $direct ) {
			$response = self::get( $url, $direct );

			if ( null !== $response && wp_remote_retrieve_header( $response, 'x-vsh-check' ) === $token ) {
				$counts = array();

				foreach ( wp_remote_retrieve_headers( $response ) as $name => $value ) {
					$counts[ strtolower( (string) $name ) ] = is_array( $value ) ? count( $value ) : 1;
				}

				return $counts;
			}
		}

		return null;
	}

	/**
	 * Try the rules in a throwaway folder first, so a server that rejects them never breaks the site.
	 *
	 * @param string $rules .htaccess content.
	 * @return bool False only when the server answers with an error because of the rules.
	 */
	public static function accepts_rules( string $rules ): bool {
		$name = 'vsh-check-' . self::token();
		$dir  = WP_CONTENT_DIR . '/' . $name;

		// phpcs:disable WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- Temporary files.
		if ( ! @mkdir( $dir, 0755 ) ) {
			return true;
		}

		$cleanup = static function () use ( $dir ): void {
			foreach ( array( '/.htaccess', '/check.html' ) as $file ) {
				if ( is_file( $dir . $file ) ) {
					@unlink( $dir . $file );
				}
			}

			if ( is_dir( $dir ) ) {
				@rmdir( $dir );
			}
		};

		register_shutdown_function( $cleanup );

		$accepted = true;

		if ( false !== @file_put_contents( $dir . '/check.html', 'ok' ) && false !== @file_put_contents( $dir . '/.htaccess', $rules ) ) {
			$url = content_url( $name . '/check.html' );

			foreach ( array( false, true ) as $direct ) {
				$response = self::get( $url, $direct );

				if ( null !== $response && wp_remote_retrieve_response_code( $response ) >= 500 ) {
					$accepted = false;
					break;
				}
			}
		}
		// phpcs:enable

		$cleanup();

		return $accepted;
	}

	/**
	 * @param string $url    Address on this site.
	 * @param bool   $direct Connect to this server's own IP address, past a CDN or firewall.
	 * @return array<string, mixed>|null
	 */
	private static function get( string $url, bool $direct ): ?array {
		$resolve = null;

		if ( $direct ) {
			$host    = (string) wp_parse_url( $url, PHP_URL_HOST );
			$port    = (int) ( wp_parse_url( $url, PHP_URL_PORT ) ?: ( 'https' === wp_parse_url( $url, PHP_URL_SCHEME ) ? 443 : 80 ) );
			$address = isset( $_SERVER['SERVER_ADDR'] ) ? (string) wp_unslash( $_SERVER['SERVER_ADDR'] ) : '';

			if ( '' === $host || ! filter_var( $address, FILTER_VALIDATE_IP ) || ! defined( 'CURLOPT_RESOLVE' ) ) {
				return null;
			}

			$resolve = static function ( $handle ) use ( $host, $port, $address ): void {
				// phpcs:ignore WordPress.WP.AlternativeFunctions -- The HTTP API has no option for this.
				curl_setopt( $handle, CURLOPT_RESOLVE, array( $host . ':' . $port . ':' . $address ) );
			};

			add_action( 'http_api_curl', $resolve );
		}

		$response = wp_remote_get(
			$url,
			array(
				'timeout'   => 10,
				'sslverify' => false,
				'headers'   => array( 'Cache-Control' => 'no-cache' ),
			)
		);

		if ( null !== $resolve ) {
			remove_action( 'http_api_curl', $resolve );
		}

		return is_array( $response ) ? $response : null;
	}

	/**
	 * @return string 32 hexadecimal characters.
	 */
	private static function token(): string {
		return bin2hex( random_bytes( 16 ) );
	}
}
