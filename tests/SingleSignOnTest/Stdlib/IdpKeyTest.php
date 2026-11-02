<?php declare(strict_types=1);

namespace SingleSignOnTest\Stdlib;

use PHPUnit\Framework\TestCase;
use SingleSignOn\Stdlib\IdpKey;

class IdpKeyTest extends TestCase
{
    protected function googleIdps(): array
    {
        return [
            'https://accounts.google.com/o/saml2?idpid=C01aaa' => [
                'entity_id' => 'https://accounts.google.com/o/saml2?idpid=C01aaa',
                'entity_short_id' => 'accounts.google.com',
            ],
            'https://accounts.google.com/o/saml2?idpid=C02bbb' => [
                'entity_id' => 'https://accounts.google.com/o/saml2?idpid=C02bbb',
                'entity_short_id' => 'accounts.google.com',
            ],
            'https://idp.example.org/idp/shibboleth' => [
                'entity_id' => 'https://idp.example.org/idp/shibboleth',
                'entity_short_id' => 'idp.example.org',
            ],
        ];
    }

    public function testHostIsKeptWhenUnique(): void
    {
        $keys = IdpKey::map($this->googleIdps());
        $this->assertSame('idp.example.org', $keys['https://idp.example.org/idp/shibboleth']);
    }

    public function testIdpsSharingAHostGetDistinctKeys(): void
    {
        $keys = IdpKey::map($this->googleIdps());
        $this->assertSame('accounts.google.com-o-saml2-idpid-C01aaa', $keys['https://accounts.google.com/o/saml2?idpid=C01aaa']);
        $this->assertSame('accounts.google.com-o-saml2-idpid-C02bbb', $keys['https://accounts.google.com/o/saml2?idpid=C02bbb']);
        $this->assertCount(3, array_unique($keys));
    }

    public function testKeysDoNotDependOnOrder(): void
    {
        $idps = $this->googleIdps();
        $this->assertEquals(IdpKey::map($idps), IdpKey::map(array_reverse($idps, true)));
    }

    public function testKeysAreValidInRoute(): void
    {
        $idps = $this->googleIdps() + [
            'urn:example:idp' => ['entity_id' => 'urn:example:idp'],
            'https://idp.example.org/other path/é' => ['entity_id' => 'https://idp.example.org/other path/é'],
        ];
        foreach (IdpKey::map($idps) as $key) {
            // Same constraint than the route "sso".
            $this->assertMatchesRegularExpression('~^[a-zA-Z0-9_.:-]+$~', $key);
        }
    }
}
