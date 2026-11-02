<?php declare(strict_types=1);

namespace SingleSignOn\Stdlib;

/**
 * Short keys of the idps, unique among them, used in the urls of the module.
 *
 * The key is the host of the entity id. When several idps share a host, for
 * example two Google Workspace tenants, the key is built from the full entity
 * id, so it does not depend on the order of the idps.
 */
class IdpKey
{
    /**
     * @return array<string, string> Entity id => key.
     */
    public static function map(array $idps): array
    {
        $hosts = [];
        foreach ($idps as $entityId => $idp) {
            $entityId = (string) ($idp['entity_id'] ?? '') ?: (string) $entityId;
            if ($entityId !== '') {
                $hosts[$entityId] = (string) ($idp['entity_short_id'] ?? '') ?: static::host($entityId);
            }
        }

        $countHosts = array_count_values($hosts);
        $keys = [];
        foreach ($hosts as $entityId => $host) {
            $keys[$entityId] = $countHosts[$host] > 1 ? static::fullKey($entityId) : $host;
        }

        // Entity ids that differ only by characters not allowed in a key.
        $countKeys = array_count_values($keys);
        foreach ($keys as $entityId => $key) {
            if ($countKeys[$key] > 1) {
                $keys[$entityId] = $key . '-' . substr(md5($entityId), 0, 8);
            }
        }

        return $keys;
    }

    public static function host(string $entityId): string
    {
        $url = substr($entityId, 0, 4) === 'http' ? $entityId : 'http://' . $entityId;
        return parse_url($url, PHP_URL_HOST) ?: $entityId;
    }

    /**
     * Convert an entity id into a key valid in a route (see module config).
     */
    protected static function fullKey(string $entityId): string
    {
        $key = preg_replace('~^[a-z][a-z0-9+.-]*://~i', '', $entityId);
        return trim(preg_replace('~[^a-zA-Z0-9_.:-]+~', '-', $key), '-.:');
    }
}
