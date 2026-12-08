<?php
/**
 * WordPress login screen branding (Penalis logo, home URL, and site title).
 *
 * Replaces the default WordPress mark on the login screen with the configured
 * WordPress Site Icon, falling back to the bundled Penalis SVG icon when no
 * Site Icon is set.
 *
 * @package PenalisLogin
 */

declare(strict_types=1);

namespace PenalisLogin;

/**
 * Class LoginBranding
 */
final class LoginBranding {

	/**
	 * Registers WordPress login screen branding hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'login_enqueue_scripts', [ $this, 'renderLogoStyles' ] );
		add_filter( 'login_headerurl', [ $this, 'filterHeaderUrl' ] );
		add_filter( 'login_headertext', [ $this, 'filterHeaderText' ] );
	}

	/**
	 * Resolves the login logo URL (Site Icon first, bundled Penalis SVG fallback).
	 *
	 * @return string
	 */
	public function resolveLogoUrl(): string {
		$logo_url = (string) get_site_icon_url( 192 );

		if ( '' === $logo_url ) {
			$logo_url = PENALIS_LOGIN_URL . 'assets/penalis-icon.svg';
		}

		/**
		 * Filters the logo image URL rendered on the WordPress login screen.
		 *
		 * @param string $logo_url Resolved logo URL.
		 */
		$filtered = (string) apply_filters( 'penalis_login_logo_url', $logo_url );

		return esc_url_raw( $filtered );
	}

	/**
	 * Outputs minimal inline CSS to display the Penalis icon on the login screen.
	 *
	 * @return void
	 */
	public function renderLogoStyles(): void {
		$logo_url = $this->resolveLogoUrl();
		if ( '' === $logo_url ) {
			return;
		}
		?>
		<style id="penalis-login-branding">
			body.login div#login h1 a {
				background-image: url("<?php echo esc_url( $logo_url ); ?>");
				background-size: contain;
				background-position: center;
				background-repeat: no-repeat;
				width: 84px;
				height: 84px;
				margin: 0 auto 20px;
			}
		</style>
		<?php
	}

	/**
	 * Points the login logo link to the site homepage instead of wordpress.org.
	 *
	 * @return string
	 */
	public function filterHeaderUrl(): string {
		return home_url( '/' );
	}

	/**
	 * Sets the login logo accessible text to the site name.
	 *
	 * @return string
	 */
	public function filterHeaderText(): string {
		$name = trim( (string) get_bloginfo( 'name' ) );
		return '' !== $name ? $name : 'Penalis';
	}
}
