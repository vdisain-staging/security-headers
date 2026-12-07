<?php
/**
 * Plugin Name: vDisain Security Headers
 * Description: Adds a few common HTTP security headers, also to cached pages and behind a CDN. Does not change permalinks or redirects.
 * Version: 1.1.0
 * Requires at least: 6.0
 * Requires PHP: 8.0
 * Author: vDisain | Denis Melamed
 * Author URI: https://vdisain.ee
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: vdisain-security-headers
 *
 * @package VDisain\SecurityHeaders
 */

defined( 'ABSPATH' ) || exit;

define( 'VSH_VERSION', '1.1.0' );
define( 'VSH_PLUGIN_FILE', __FILE__ );
define( 'VSH_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'VSH_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

require_once VSH_PLUGIN_DIR . 'includes/class-vsh-settings.php';
require_once VSH_PLUGIN_DIR . 'includes/class-vsh-headers.php';
require_once VSH_PLUGIN_DIR . 'includes/class-vsh-probe.php';
require_once VSH_PLUGIN_DIR . 'includes/class-vsh-htaccess.php';
require_once VSH_PLUGIN_DIR . 'includes/class-vsh-admin.php';
require_once VSH_PLUGIN_DIR . 'includes/class-vsh-updater.php';

register_activation_hook( VSH_PLUGIN_FILE, array( '\VDisain\SecurityHeaders\Settings', 'activate' ) );
register_deactivation_hook( VSH_PLUGIN_FILE, array( '\VDisain\SecurityHeaders\Htaccess', 'deactivate' ) );

add_action(
	'plugins_loaded',
	static function () {
		\VDisain\SecurityHeaders\Probe::maybe_respond();
		\VDisain\SecurityHeaders\Settings::maybe_upgrade();
		\VDisain\SecurityHeaders\Headers::init();
		\VDisain\SecurityHeaders\Htaccess::init();
		\VDisain\SecurityHeaders\Updater::init();

		if ( is_admin() ) {
			\VDisain\SecurityHeaders\Admin::init();
		}
	}
);
