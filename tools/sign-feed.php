<?php
/**
 * Build a signed feed envelope from the generated rules and signatures.
 * Usage: WORDGATE_FEED_SEED=... php tools/sign-feed.php VERSION OUTPUT
 */

require_once __DIR__ . '/../waf/src/Rule.php';
require_once __DIR__ . '/../waf/src/FeedSnapshot.php';
require_once __DIR__ . '/../includes/Scanner/Signatures.php';
require_once __DIR__ . '/../includes/Firewall/SecurityFeed.php';

use WordGate\Firewall\SecurityFeed;

$version = filter_var( $argv[1] ?? '', FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 1 ) ) );
$output  = $argv[2] ?? '';
$seed    = base64_decode( (string) getenv( 'WORDGATE_FEED_SEED' ), true );
if ( ! $version || '' === $output || ! is_string( $seed ) || SODIUM_CRYPTO_SIGN_SEEDBYTES !== strlen( $seed ) ) {
	throw new RuntimeException( 'A positive version, output path and base64 Ed25519 seed are required.' );
}
$pair = sodium_crypto_sign_seed_keypair( $seed );
sodium_memzero( $seed );
$key = sodium_crypto_sign_publickey( $pair );
$expected = trim( (string) file_get_contents( __DIR__ . '/../includes/Firewall/feed-public-key.txt' ) );
if ( ! hash_equals( $expected, base64_encode( $key ) ) ) {
	throw new RuntimeException( 'Signing seed does not match the bundled public key.' );
}

$rules = json_decode( file_get_contents( __DIR__ . '/../waf/rules/default.json' ), true, 512, JSON_THROW_ON_ERROR );
$sigs  = json_decode( file_get_contents( __DIR__ . '/../includes/Scanner/signatures.json' ), true, 512, JSON_THROW_ON_ERROR );
$payload = json_encode(
	array(
		'schema' => 1,
		'version' => $version,
		'rules_version' => $rules['version'],
		'signatures_version' => $sigs['version'],
		// Schema 1 clients can only load regex rules. The plugin bundles tokenizer rules.
		'rules' => array_values( array_filter( $rules['rules'], static function ( $rule ) {
			return 'sqli' !== ( $rule['type'] ?? 'regex' );
		} ) ),
		'signatures' => $sigs['signatures'],
		'content_signatures' => $sigs['content_signatures'],
	),
	JSON_THROW_ON_ERROR
);
$secret = sodium_crypto_sign_secretkey( $pair );
sodium_memzero( $pair );
$download = json_encode(
	array(
		'payload' => base64_encode( $payload ),
		'signature' => base64_encode( sodium_crypto_sign_detached( $payload, $secret ) ),
	),
	JSON_THROW_ON_ERROR
);
sodium_memzero( $secret );

// Exercise the same validation and installation that sites will run.
$dir = sys_get_temp_dir() . '/wordgate-feed-' . bin2hex( random_bytes( 12 ) );
if ( ! mkdir( $dir, 0700 ) ) {
	throw new RuntimeException( 'Could not create signing validation directory.' );
}
try {
	SecurityFeed::install( $dir, $download, $key );
} finally {
	foreach ( glob( $dir . '/*' ) as $file ) {
		unlink( $file );
	}
	rmdir( $dir );
}
if ( file_put_contents( $output, $download ) !== strlen( $download ) ) {
	throw new RuntimeException( 'Could not write signed feed.' );
}
