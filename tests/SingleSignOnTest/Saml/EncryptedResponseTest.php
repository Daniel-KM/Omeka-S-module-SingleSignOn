<?php declare(strict_types=1);

namespace SingleSignOnTest\Saml;

use DOMDocument;
use DOMElement;
use DOMNode;
use DOMXPath;
use OneLogin\Saml2\Response;
use OneLogin\Saml2\Settings;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Responses signed and encrypted like the main idps, checked by php-saml.
 */
class EncryptedResponseTest extends TestCase
{
    protected const SP = 'https://sp.example.org/sso';

    protected const IDP = 'https://idp.example.org/idp';

    protected static array $idp;

    protected static array $sp;

    public static function setUpBeforeClass(): void
    {
        static::$idp = static::keyPair('idp.example.org');
        static::$sp = static::keyPair('sp.example.org');
    }

    public function setUp(): void
    {
        $_SERVER['HTTP_HOST'] = 'sp.example.org';
        $_SERVER['HTTPS'] = 'on';
        $_SERVER['SERVER_PORT'] = 443;
        $_SERVER['REQUEST_URI'] = '/sso/acs';
    }

    public function responseProvider(): array
    {
        $data = [];
        foreach ([true, false] as $signAssertion) {
            foreach ([true, false] as $encryptAssertion) {
                foreach ([true, false] as $encryptNameId) {
                    $label = sprintf(
                        'assertion %s, %s, nameid %s',
                        $signAssertion ? 'signed' : 'unsigned',
                        $encryptAssertion ? 'encrypted' : 'clear',
                        $encryptNameId ? 'encrypted' : 'clear'
                    );
                    $data[$label] = [$signAssertion, $encryptAssertion, $encryptNameId];
                }
            }
        }
        return $data;
    }

    /**
     * The signature of an encrypted assertion covers its encrypted NameID.
     *
     * @dataProvider responseProvider
     */
    public function testSignedResponseIsValid(bool $signAssertion, bool $encryptAssertion, bool $encryptNameId): void
    {
        $xml = $this->buildResponse($signAssertion, $encryptAssertion, $encryptNameId);
        $response = new Response($this->settings($encryptAssertion, $encryptNameId), base64_encode($xml));

        $this->assertTrue($response->isValid(), (string) $response->getError());
        $this->assertSame('abc', $response->getNameId());
        $this->assertSame(['alice@example.org'], $response->getAttributes()['mail'] ?? null);
    }

    public function testModifiedAssertionIsRejected(): void
    {
        $xml = $this->buildResponse(true, true, true, true);
        $response = new Response($this->settings(true, true), base64_encode($xml));

        $this->assertFalse($response->isValid());
    }

    protected static function keyPair(string $commonName): array
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048]);
        $cert = openssl_csr_sign(openssl_csr_new(['commonName' => $commonName], $key), null, $key, 30);
        openssl_x509_export($cert, $certPem);
        openssl_pkey_export($key, $keyPem);
        return ['key' => $keyPem, 'cert' => $certPem];
    }

    protected function settings(bool $encryptAssertion, bool $encryptNameId): Settings
    {
        return new Settings([
            'strict' => true,
            'sp' => [
                'entityId' => static::SP,
                'assertionConsumerService' => ['url' => static::SP . '/acs'],
                'NameIDFormat' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient',
                'x509cert' => $this->certBody(static::$sp['cert']),
                'privateKey' => static::$sp['key'],
            ],
            'idp' => [
                'entityId' => static::IDP,
                'singleSignOnService' => ['url' => static::IDP . '/sso'],
                'x509cert' => $this->certBody(static::$idp['cert']),
            ],
            'security' => [
                'wantMessagesSigned' => true,
                'wantAssertionsEncrypted' => $encryptAssertion,
                'wantNameId' => true,
                'wantNameIdEncrypted' => $encryptNameId,
            ],
        ], true);
    }

    protected function certBody(string $pem): string
    {
        return preg_replace('~-----[^-]+-----|\s~', '', $pem);
    }

    /**
     * Build a signed response, like Shibboleth or SimpleSAMLphp.
     *
     * The NameID is encrypted first, then the assertion is signed, then
     * encrypted, then the response is signed.
     */
    protected function buildResponse(bool $signAssertion, bool $encryptAssertion, bool $encryptNameId, bool $tamper = false): string
    {
        $sp = static::SP;
        $idp = static::IDP;
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $later = gmdate('Y-m-d\TH:i:s\Z', time() + 300);
        $doc = new DOMDocument();
        $doc->loadXML(<<<XML
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" IssueInstant="$now" Destination="$sp/acs">
            <saml:Issuer>$idp</saml:Issuer>
            <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
            <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="_assertion" Version="2.0" IssueInstant="$now">
            <saml:Issuer>$idp</saml:Issuer>
            <saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient">abc</saml:NameID>
            <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="$later" Recipient="$sp/acs"/></saml:SubjectConfirmation></saml:Subject>
            <saml:Conditions NotBefore="$now" NotOnOrAfter="$later"><saml:AudienceRestriction><saml:Audience>$sp</saml:Audience></saml:AudienceRestriction></saml:Conditions>
            <saml:AuthnStatement AuthnInstant="$now" SessionIndex="_session"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
            <saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue xsi:type="xs:string">alice@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
            </saml:Assertion>
            </samlp:Response>
            XML);
        $xpath = new DOMXPath($doc);
        $xpath->registerNamespace('saml', 'urn:oasis:names:tc:SAML:2.0:assertion');
        $xpath->registerNamespace('samlp', 'urn:oasis:names:tc:SAML:2.0:protocol');
        $assertion = $xpath->query('/samlp:Response/saml:Assertion')->item(0);

        if ($encryptNameId) {
            $this->encrypt($xpath->query('saml:Subject/saml:NameID', $assertion)->item(0), 'saml:EncryptedID');
        }
        if ($signAssertion) {
            $this->sign($assertion, $xpath->query('saml:Subject', $assertion)->item(0));
        }
        if ($tamper) {
            $xpath->query('.//saml:AttributeValue', $assertion)->item(0)->nodeValue = 'mallory@example.org';
        }
        if ($encryptAssertion) {
            $this->encrypt($assertion, 'saml:EncryptedAssertion');
        }
        $response = $doc->documentElement;
        $this->sign($response, $xpath->query('samlp:Status', $response)->item(0));

        return $doc->saveXML();
    }

    protected function sign(DOMElement $node, ?DOMNode $before): void
    {
        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReference(
            $node,
            XMLSecurityDSig::SHA256,
            ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
            ['id_name' => 'ID', 'overwrite' => false]
        );
        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, ['type' => 'private']);
        $key->loadKey(static::$idp['key']);
        $dsig->sign($key);
        $dsig->add509Cert(static::$idp['cert']);
        $dsig->insertSignature($node, $before);
    }

    protected function encrypt(DOMElement $node, string $wrapperName): void
    {
        $enc = new XMLSecEnc();
        $enc->setNode($node);
        $enc->type = XMLSecEnc::Element;
        $symmetricKey = new XMLSecurityKey(XMLSecurityKey::AES256_CBC);
        $symmetricKey->generateSessionKey();
        $publicKey = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, ['type' => 'public']);
        $publicKey->loadKey(static::$sp['cert']);
        $enc->encryptKey($publicKey, $symmetricKey);
        $encryptedData = $enc->encryptNode($symmetricKey, false);

        $doc = $node->ownerDocument;
        $wrapper = $doc->createElementNS('urn:oasis:names:tc:SAML:2.0:assertion', $wrapperName);
        $wrapper->appendChild($doc->importNode($encryptedData, true));
        $node->parentNode->replaceChild($wrapper, $node);
    }
}
