<?php

namespace WordGate\Tests\Unit;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use WordGate\Firewall\SecurityFeed;
use WordGate\Waf\FeedSnapshot;
use WordGate\Waf\Storage;

final class SecurityFeedTest extends TestCase {

	public function testOnlyAValidatedNewerSnapshotReplacesTheActiveFeed() {
		$pair = sodium_crypto_sign_keypair();
		$key  = sodium_crypto_sign_publickey( $pair );
		$dir  = WORDGATE_TEST_DATA_DIR . '/feed';
		mkdir( $dir );
		$entry = array( 'id' => 'sample', 'name' => 'Sample signature', 'pattern' => 'sample', 'severity' => 'low' );
		$data  = array(
			'schema' => 1,
			'version' => 2,
			'rules_version' => '2026.11.28',
			'signatures_version' => '2026.11.28',
			'rules' => array( array( 'id' => 123, 'name' => 'Feed rule', 'pattern' => 'sample' ) ),
			'signatures' => array( $entry ),
			'content_signatures' => array( $entry ),
		);
		$sign = static function ( $data ) use ( $pair ) {
			$payload = json_encode( $data );
			return json_encode(
				array(
					'payload' => base64_encode( $payload ),
					'signature' => base64_encode( sodium_crypto_sign_detached( $payload, sodium_crypto_sign_secretkey( $pair ) ) ),
				)
			);
		};
		$signed = $sign( $data );
		$this->assertTrue( SecurityFeed::install( $dir, $signed, $key ) );
		$this->assertFalse( SecurityFeed::install( $dir, $signed, $key ) );
		$active = FeedSnapshot::read( $dir );
		$this->assertSame( 2, $active['version'] );
		$this->assertSame( $entry, $active['content_signatures'][0] );
		$this->assertSame( 123, ( new Storage( $dir ) )->loadRules( '/unused' )[0]->id );
		$bundled = $dir . '/bundled.json';
		file_put_contents( $bundled, json_encode( array(
			'version' => '2026.11.29',
			'rules' => array( array( 'id' => 456, 'name' => 'New bundled rule', 'pattern' => 'sample' ) ),
		) ) );
		$this->assertSame( 456, ( new Storage( $dir ) )->loadRules( $bundled )[0]->id );
		file_put_contents( $bundled, json_encode( array(
			'version' => $data['rules_version'],
			'rules' => array( array( 'id' => 1006, 'name' => 'Tokenizer', 'type' => 'sqli' ) ),
		) ) );
		$this->assertSame( array( 123, 1006 ), array_column( ( new Storage( $dir ) )->loadRules( $bundled ), 'id' ) );

		$older = array_replace( $data, array( 'version' => 1 ) );
		$newer = array_replace( $data, array( 'version' => 3 ) );
		$tampered = json_decode( $signed, true );
		$tampered['payload'] = base64_encode( json_encode( $newer ) );

		$badRule = $newer;
		$badRule['rules'][0]['exclude_params'] = array( '[' );
		$badSig = $newer;
		$badSig['signatures'][0]['pattern'] = '[';
		foreach ( array(
			array( json_encode( $tampered ), 'Feed signature verification failed.' ),
			array( '{}', 'Feed signature verification failed.' ),
			array( $sign( $older ), 'Feed downgrade refused.' ),
			array( $sign( $badRule ), 'Invalid feed rule filter pattern.' ),
			array( $sign( $badSig ), 'Invalid feed signature pattern.' ),
		) as list( $candidate, $message ) ) {
			try {
				SecurityFeed::install( $dir, $candidate, $key );
				$this->fail( 'An invalid feed was accepted.' );
			} catch ( RuntimeException $e ) {
				$this->assertSame( $message, $e->getMessage() );
			}
			$this->assertSame( $active, FeedSnapshot::read( $dir ) );
		}
		$this->assertTrue( SecurityFeed::install( $dir, $sign( $newer ), $key ) );
		$this->assertSame( 3, FeedSnapshot::read( $dir )['version'] );
	}
}
