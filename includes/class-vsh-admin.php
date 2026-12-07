<?php
/**
 * Settings screen.
 *
 * @package VDisain\SecurityHeaders
 */

namespace VDisain\SecurityHeaders;

defined( 'ABSPATH' ) || exit;

/**
 * One settings page with five checkboxes.
 */
class Admin {

	private const PAGE = 'vdisain-security-headers';

	/**
	 * Register admin hooks.
	 */
	public static function init(): void {
		add_action( 'admin_menu', array( self::class, 'register_menu' ) );
		add_action( 'admin_init', array( self::class, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( self::class, 'enqueue_assets' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( VSH_PLUGIN_FILE ), array( self::class, 'action_links' ) );
	}

	/**
	 * Add the settings page under Settings.
	 */
	public static function register_menu(): void {
		$hook_suffix = add_options_page(
			__( 'vDisain Security Headers', 'vdisain-security-headers' ),
			__( 'vDisain Security Headers', 'vdisain-security-headers' ),
			'manage_options',
			self::PAGE,
			array( self::class, 'render_page' )
		);

		add_action( 'load-' . $hook_suffix, array( self::class, 'sync_after_save' ) );
	}

	/**
	 * Saving always checks the server rules again, even when no checkbox changed.
	 */
	public static function sync_after_save(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Set by options.php after its own check.
		if ( current_user_can( 'manage_options' ) && isset( $_GET['settings-updated'] ) ) {
			Htaccess::sync();
		}
	}

	/**
	 * Register the option and checkbox fields.
	 */
	public static function register_settings(): void {
		register_setting(
			'vsh_settings_group',
			Settings::OPTION_NAME,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( Settings::class, 'sanitize' ),
				'default'           => Settings::defaults(),
				'show_in_rest'      => false,
			)
		);

	}

	/**
	 * Load the settings stylesheet only on this screen.
	 *
	 * @param string $hook_suffix Current admin page.
	 */
	public static function enqueue_assets( string $hook_suffix ): void {
		if ( 'settings_page_' . self::PAGE !== $hook_suffix ) {
			return;
		}

		$css_path = VSH_PLUGIN_DIR . 'assets/css/admin.css';

		wp_enqueue_style(
			'vsh-admin',
			VSH_PLUGIN_URL . 'assets/css/admin.css',
			array(),
			VSH_VERSION . '.' . (string) filemtime( $css_path )
		);
	}

	/**
	 * @param string[] $links Existing links.
	 * @return string[]
	 */
	public static function action_links( array $links ): array {
		$url = admin_url( 'options-general.php?page=' . self::PAGE );

		array_unshift(
			$links,
			'<a href="' . esc_url( $url ) . '">' . esc_html__( 'Settings', 'vdisain-security-headers' ) . '</a>'
		);

		return $links;
	}

	/**
	 * Render the settings page.
	 */
	public static function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$fields = array(
			'x_content_type_options' => array( 'X-Content-Type-Options', 'nosniff', '' ),
			'referrer_policy'        => array( 'Referrer-Policy', 'strict-origin-when-cross-origin', '' ),
			'x_frame_options'        => array( 'X-Frame-Options', 'SAMEORIGIN', '' ),
			'hsts'                   => array( 'HSTS', 'max-age=31536000', __( 'Sent only on HTTPS.', 'vdisain-security-headers' ) ),
			'permissions_policy'     => array( 'Permissions-Policy', 'camera=(), microphone=()', '' ),
		);
		$settings = Settings::get();

		echo '<div class="wrap">';
		echo '<h1>' . esc_html__( 'vDisain Security Headers', 'vdisain-security-headers' ) . '</h1>';
		echo '<form class="vsh-settings" action="options.php" method="post">';
		settings_fields( 'vsh_settings_group' );

		foreach ( $fields as $key => $field ) {
			echo '<label class="vsh-settings__row">';
			echo '<input type="hidden" name="vsh_settings[' . esc_attr( $key ) . ']" value="0" />';
			echo '<input type="checkbox" name="vsh_settings[' . esc_attr( $key ) . ']" value="1" ' . checked( ! empty( $settings[ $key ] ), true, false ) . ' />';
			echo '<span class="vsh-settings__text"><span class="vsh-settings__title">' . esc_html( $field[0] ) . '</span>';

			if ( '' !== $field[2] ) {
				echo '<span class="vsh-settings__note">' . esc_html( $field[2] ) . '</span>';
			}

			echo '</span><code class="vsh-settings__value">' . esc_html( $field[1] ) . '</code></label>';
		}

		self::render_status();

		echo '<div class="vsh-settings__footer">';
		submit_button( null, 'primary', 'submit', false );
		echo '<p class="vsh-settings__version">' . esc_html__( 'Plugin version:', 'vdisain-security-headers' ) . ' ' . esc_html( VSH_VERSION ) . '</p>';
		echo '</div></form></div>';
	}

	/**
	 * Say whether cached pages get the headers too, and what to do if they do not.
	 */
	private static function render_status(): void {
		$status   = Htaccess::status();
		$messages = array(
			'active'     => __( 'Cached pages get these headers too. The server adds them through .htaccess.', 'vdisain-security-headers' ),
			'server'     => __( 'The server already sends these headers, so .htaccess was not changed.', 'vdisain-security-headers' ),
			'off'        => __( 'No headers are enabled.', 'vdisain-security-headers' ),
			'pending'    => __( 'The server has not been checked yet. Save the settings to check it now.', 'vdisain-security-headers' ),
			'custom'     => __( 'Custom code on this site changes the headers, so .htaccess was not changed. Cached pages may be missing headers.', 'vdisain-security-headers' ),
			'multisite'  => __( 'On multisite, .htaccess is not changed. Cached pages may be missing headers.', 'vdisain-security-headers' ),
			'unwritable' => __( 'The .htaccess file cannot be written. Cached pages may be missing headers. Make the file writable, then save the settings.', 'vdisain-security-headers' ),
			'unverified' => __( 'The site could not open itself to check the result, so .htaccess was not changed. Cached pages may be missing headers. Save the settings to try again.', 'vdisain-security-headers' ),
			'rejected'   => __( 'The server did not accept the .htaccess rules, so they were removed. Cached pages may be missing headers.', 'vdisain-security-headers' ),
			'ignored'    => __( 'This server does not use .htaccess. If it runs nginx, add these lines where nginx serves the cached pages:', 'vdisain-security-headers' ),
		);
		$ok       = in_array( $status, array( 'active', 'server' ), true );
		$neutral  = in_array( $status, array( 'off', 'pending' ), true );
		$icon     = $ok ? 'yes-alt' : ( $neutral ? 'info' : 'warning' );

		echo '<div class="vsh-settings__status' . ( $ok ? ' is-ok' : ( $neutral ? '' : ' is-warning' ) ) . '">';
		echo '<span class="dashicons dashicons-' . esc_attr( $icon ) . '" aria-hidden="true"></span>';
		echo '<div class="vsh-settings__text"><span class="vsh-settings__title">' . esc_html__( 'Page cache and CDN', 'vdisain-security-headers' ) . '</span>';
		echo '<span class="vsh-settings__note">' . esc_html( $messages[ $status ] ?? $messages['pending'] ) . '</span>';

		if ( 'ignored' === $status ) {
			echo '<pre class="vsh-settings__code">' . esc_html( Htaccess::nginx_rules() ) . '</pre>';
		}

		echo '</div></div>';
	}
}
