<?php
/**
 * WordPress login screen branding & editorial styling.
 *
 * Replaces the default WordPress login styling with Penalis's card-based UI
 * (Plus Jakarta Sans, purple primary accent, Site Icon with Penalis SVG
 * fallback, automatic Light/Dark mode sync with `penalis_theme`, and clean
 * browser tab title without the default WordPress suffix).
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
	 * Registers WordPress login screen branding and styling hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'login_head', [ $this, 'renderDarkModeBootstrap' ], 1 );
		add_action( 'login_enqueue_scripts', [ $this, 'enqueueLoginAssets' ] );
		add_filter( 'login_headerurl', [ $this, 'filterHeaderUrl' ] );
		add_filter( 'login_headertext', [ $this, 'filterHeaderText' ] );
		add_filter( 'login_title', [ $this, 'filterLoginTitle' ], 10, 2 );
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
	 * Outputs a tiny FOUC-free head script that syncs Light/Dark mode with
	 * Penalis Theme's `penalis_theme` localStorage preference and OS setting.
	 *
	 * @return void
	 */
	public function renderDarkModeBootstrap(): void {
		?>
		<script id="penalis-login-theme-init">
		(function(){try{var s=window.localStorage.getItem('penalis_theme');var d=s?s==='dark':(window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches);if(d){document.documentElement.setAttribute('data-theme','dark');}}catch(e){}})();
		</script>
		<?php
	}

	/**
	 * Enqueues Plus Jakarta Sans, `assets/login.css`, and the resolved logo URL variable.
	 *
	 * @return void
	 */
	public function enqueueLoginAssets(): void {
		wp_enqueue_style(
			'penalis-login-fonts',
			'https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap',
			[],
			null
		);

		$css_path = PENALIS_LOGIN_DIR . 'assets/login.css';
		$css_ver  = is_readable( $css_path ) ? (string) filemtime( $css_path ) : PENALIS_LOGIN_VERSION;

		wp_enqueue_style(
			'penalis-login-screen',
			PENALIS_LOGIN_URL . 'assets/login.css',
			[ 'login', 'penalis-login-fonts' ],
			$css_ver
		);

		$logo_url = $this->resolveLogoUrl();
		if ( '' !== $logo_url ) {
			wp_add_inline_style(
				'penalis-login-screen',
				':root { --penalis-login-logo: url("' . esc_url( $logo_url ) . '"); }'
			);
		}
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

	/**
	 * Removes the default "— WordPress" suffix from the login page browser title.
	 *
	 * @param string $login_title Default formatted login title.
	 * @param string $title       Action-specific title (e.g. "Log In", "Lost Password").
	 * @return string
	 */
	public function filterLoginTitle( string $login_title, string $title ): string {
		$site_name = $this->filterHeaderText();
		$clean     = trim( wp_strip_all_tags( $title ) );

		if ( '' === $clean ) {
			return $site_name;
		}

		return sprintf( '%s — %s', $clean, $site_name );
	}
}
