<?php declare(strict_types=1);

namespace SingleSignOnTest\Controller;

use CommonTest\AbstractHttpControllerTestCase;
use Laminas\Stdlib\Parameters;
use SingleSignOn\Controller\SsoController;
use SingleSignOnTest\SingleSignOnTestTrait;

/**
 * Tests the selection of the idp when several idps share a host, for example
 * two tenants of Google Workspace.
 */
class MultipleIdpTest extends AbstractHttpControllerTestCase
{
    use SingleSignOnTestTrait;

    protected bool $requiresLogin = false;

    protected $tenantA = 'https://accounts.google.com/o/saml2?idpid=C01aaa';

    protected $tenantB = 'https://accounts.google.com/o/saml2?idpid=C02bbb';

    public function setUp(): void
    {
        parent::setUp();
        $this->setSetting('singlesignon_idps', [
            $this->tenantA => $this->googleIdp($this->tenantA, 'Tenant A'),
            $this->tenantB => $this->googleIdp($this->tenantB, 'Tenant B', true),
        ]);
        $this->logoutUser();
    }

    protected function googleIdp(string $entityId, string $name, bool $specificUrls = false): array
    {
        return $this->createTestIdpConfig([
            'metadata_url' => '',
            'entity_id' => $entityId,
            'entity_name' => $name,
            'entity_short_id' => 'accounts.google.com',
            'host' => 'accounts.google.com',
            'sso_url' => 'https://accounts.google.com/o/saml2/idp?idpid=' . substr($entityId, -6),
            'slo_url' => '',
            'sp_urls_specific' => $specificUrls,
        ]);
    }

    /**
     * Get the controller with the request of the last dispatch.
     */
    protected function controller(): SsoController
    {
        $this->dispatch('/sso/metadata');
        $controller = $this->getApplication()->getServiceManager()
            ->get('ControllerManager')->get(SsoController::class);
        $controller->setEvent($this->getApplication()->getMvcEvent());
        return $controller;
    }

    protected function invoke(SsoController $controller, string $method, ...$args)
    {
        $reflection = new \ReflectionMethod($controller, $method);
        $reflection->setAccessible(true);
        return $reflection->invoke($controller, ...$args);
    }

    protected function samlResponse(string $issuer): string
    {
        return '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">'
            . '<saml:Issuer>' . htmlspecialchars($issuer, ENT_XML1) . '</saml:Issuer>'
            . '</samlp:Response>';
    }

    public function testIssuerOfPostedResponseSelectsTheIdp(): void
    {
        $controller = $this->controller();
        $controller->getRequest()->setPost(new Parameters([
            'SAMLResponse' => base64_encode($this->samlResponse($this->tenantB)),
        ]));
        $this->assertSame($this->tenantB, $this->invoke($controller, 'idpEntityIdFromSamlMessage'));
    }

    public function testIssuerOfDeflatedMessageSelectsTheIdp(): void
    {
        $controller = $this->controller();
        $controller->getRequest()->setQuery(new Parameters([
            'SAMLResponse' => base64_encode(gzdeflate($this->samlResponse($this->tenantA))),
        ]));
        $this->assertSame($this->tenantA, $this->invoke($controller, 'idpEntityIdFromSamlMessage'));
    }

    public function testUnknownIssuerOrDoctypeIsIgnored(): void
    {
        $controller = $this->controller();
        $controller->getRequest()->setPost(new Parameters([
            'SAMLResponse' => base64_encode($this->samlResponse('https://unknown.example.org')),
        ]));
        $this->assertNull($this->invoke($controller, 'idpEntityIdFromSamlMessage'));

        $controller->getRequest()->setPost(new Parameters([
            'SAMLResponse' => base64_encode('<!DOCTYPE x [<!ENTITY e "' . $this->tenantA . '">]>' . $this->samlResponse('&e;')),
        ]));
        $this->assertNull($this->invoke($controller, 'idpEntityIdFromSamlMessage'));
    }

    public function testSharedHostIsAmbiguousButKeysAreNot(): void
    {
        $controller = $this->controller();
        $this->assertNull($this->invoke($controller, 'idpEntityIdFromIdpName', 'accounts.google.com'));
        $this->assertSame($this->tenantA, $this->invoke($controller, 'idpEntityIdFromIdpName', 'accounts.google.com-o-saml2-idpid-C01aaa'));
        $this->assertSame($this->tenantB, $this->invoke($controller, 'idpEntityIdFromIdpName', 'accounts.google.com-o-saml2-idpid-C02bbb'));
    }

    public function testSpecificUrlsOfTheSp(): void
    {
        $controller = $this->controller();
        $configA = $this->invoke($controller, 'configSso', $this->tenantA);
        $configB = $this->invoke($controller, 'configSso', $this->tenantB);
        $this->assertStringEndsWith('/sso/acs', $configA['sp']['assertionConsumerService']['url']);
        $this->assertStringEndsWith('/sso/acs/accounts.google.com-o-saml2-idpid-C02bbb', $configB['sp']['assertionConsumerService']['url']);
        $this->assertStringEndsWith('/sso/sls/accounts.google.com-o-saml2-idpid-C02bbb', $configB['sp']['singleLogoutService']['url']);
    }

    public function testLoginLinksUseUniqueKeys(): void
    {
        $this->dispatch('/login');
        $html = (string) $this->getApplication()->getServiceManager()
            ->get('ViewHelperManager')->get('ssoLoginLinks')(['selector' => 'link']);
        $html = html_entity_decode($html, ENT_QUOTES | ENT_HTML5);
        $this->assertStringContainsString('/sso/login/accounts.google.com-o-saml2-idpid-C01aaa', $html);
        $this->assertStringContainsString('/sso/login/accounts.google.com-o-saml2-idpid-C02bbb', $html);
    }
}
