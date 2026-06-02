"""
Built-in OSINT enrichers for common entity types.
Includes DNS, WHOIS, IP geolocation, subdomain enumeration, and more.
All enrichers use free/public APIs and require no API keys.
"""

import socket
import json
import time
import re
import urllib.request
import urllib.error
from typing import Optional
from urllib.parse import urlparse

from .models import Entity, Relation, EntityType, RelationType
from .enricher_base import BaseEnricher, EnrichResult


def _http_get(url: str, timeout: int = 10) -> Optional[dict]:
    """Make an HTTP GET request and return parsed JSON."""
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "ReconGraph-CLI/1.0 (OSINT Research Tool)",
            "Accept": "application/json",
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


class DNSResolverEnricher(BaseEnricher):
    """Resolve domain names to IP addresses via DNS lookup."""

    @property
    def name(self) -> str:
        return "dns-resolve"

    @property
    def description(self) -> str:
        return "Resolve domain names to IP addresses via DNS A/AAAA records"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.DOMAIN, EntityType.URL]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []

        domain = entity.value
        if entity.entity_type == EntityType.URL:
            try:
                parsed = urlparse(entity.value)
                domain = parsed.hostname or domain
            except Exception:
                pass

        try:
            # A records (IPv4)
            addrs = socket.getaddrinfo(domain, None, socket.AF_INET)
            seen = set()
            for addr_info in addrs:
                ip = addr_info[4][0]
                if ip not in seen:
                    seen.add(ip)
                    ip_entity = Entity(
                        value=ip,
                        entity_type=EntityType.IP,
                        labels=["dns-resolved"],
                        source=self.name,
                    )
                    entities.append(ip_entity)
                    relations.append(Relation(
                        source_key=entity.unique_key,
                        target_key=ip_entity.unique_key,
                        relation_type=RelationType.RESOLVES_TO,
                        source=self.name,
                    ))

            # AAAA records (IPv6)
            try:
                addrs_v6 = socket.getaddrinfo(domain, None, socket.AF_INET6)
                for addr_info in addrs_v6:
                    ip = addr_info[4][0]
                    if ip not in seen:
                        seen.add(ip)
                        ip_entity = Entity(
                            value=ip,
                            entity_type=EntityType.IP,
                            labels=["dns-resolved", "ipv6"],
                            source=self.name,
                        )
                        entities.append(ip_entity)
                        relations.append(Relation(
                            source_key=entity.unique_key,
                            target_key=ip_entity.unique_key,
                            relation_type=RelationType.RESOLVES_TO,
                            source=self.name,
                        ))
            except Exception:
                pass

        except socket.gaierror as e:
            errors.append(f"DNS resolution failed for {domain}: {e}")
        except Exception as e:
            errors.append(f"Unexpected error resolving {domain}: {e}")

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=[], enricher_name=self.name, duration_ms=duration,
        )


class ReverseDNSLookupEnricher(BaseEnricher):
    """Perform reverse DNS lookup on IP addresses."""

    @property
    def name(self) -> str:
        return "reverse-dns"

    @property
    def description(self) -> str:
        return "Perform reverse DNS lookup on IP addresses to find domain names"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.IP]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []

        try:
            hostname, _, _ = socket.gethostbyaddr(entity.value)
            domain_entity = Entity(
                value=hostname,
                entity_type=EntityType.DOMAIN,
                labels=["reverse-dns"],
                source=self.name,
            )
            entities.append(domain_entity)
            relations.append(Relation(
                source_key=entity.unique_key,
                target_key=domain_entity.unique_key,
                relation_type=RelationType.RESOLVES_TO,
                source=self.name,
            ))
        except socket.herror:
            errors.append(f"No reverse DNS record for {entity.value}")
        except Exception as e:
            errors.append(f"Reverse DNS error for {entity.value}: {e}")

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=[], enricher_name=self.name, duration_ms=duration,
        )


class IPGeolocationEnricher(BaseEnricher):
    """Get geolocation information for IP addresses using free APIs."""

    @property
    def name(self) -> str:
        return "ip-geo"

    @property
    def description(self) -> str:
        return "Get geolocation data for IP addresses (country, city, ISP, org)"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.IP]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []

        # Try ip-api.com (free, no key needed)
        data = _http_get(f"http://ip-api.com/json/{entity.value}?fields=status,message,country,regionName,city,isp,org,as,lat,lon")
        if data and data.get("status") == "success":
            # Create location entity
            location_parts = [data.get("city", ""), data.get("regionName", ""), data.get("country", "")]
            location_str = ", ".join(p for p in location_parts if p)

            if location_str:
                loc_entity = Entity(
                    value=location_str,
                    entity_type=EntityType.LOCATION,
                    properties={
                        "country": data.get("country", ""),
                        "region": data.get("regionName", ""),
                        "city": data.get("city", ""),
                        "lat": data.get("lat"),
                        "lon": data.get("lon"),
                    },
                    source=self.name,
                )
                entities.append(loc_entity)
                relations.append(Relation(
                    source_key=entity.unique_key,
                    target_key=loc_entity.unique_key,
                    relation_type=RelationType.LOCATED_IN,
                    source=self.name,
                ))

            # Create organization entity
            org = data.get("org") or data.get("isp")
            if org:
                org_entity = Entity(
                    value=org,
                    entity_type=EntityType.ORGANIZATION,
                    properties={
                        "isp": data.get("isp", ""),
                        "asn": data.get("as", ""),
                    },
                    source=self.name,
                )
                entities.append(org_entity)
                relations.append(Relation(
                    source_key=entity.unique_key,
                    target_key=org_entity.unique_key,
                    relation_type=RelationType.BELONGS_TO,
                    source=self.name,
                ))

            # Update IP entity properties
            entity.properties.update({
                "geo_country": data.get("country", ""),
                "geo_city": data.get("city", ""),
                "geo_isp": data.get("isp", ""),
                "geo_org": data.get("org", ""),
                "geo_asn": data.get("as", ""),
            })
        else:
            errors.append(f"Geolocation lookup failed for {entity.value}")

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=[], enricher_name=self.name, duration_ms=duration,
        )


class WHOISLookupEnricher(BaseEnricher):
    """Basic WHOIS lookup for domains using public APIs."""

    @property
    def name(self) -> str:
        return "whois"

    @property
    def description(self) -> str:
        return "Lookup WHOIS registration data for domains (registrar, dates, nameservers)"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.DOMAIN]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []
        warnings = []

        # Use whoisjson.com free API
        data = _http_get(f"https://whoisjson.com/api/v1/whois?domain={entity.value}")
        if data and data.get("domain"):
            wd = data["domain"]

            # Registrar
            registrar = wd.get("registrar")
            if registrar:
                reg_entity = Entity(
                    value=registrar,
                    entity_type=EntityType.ORGANIZATION,
                    labels=["registrar"],
                    source=self.name,
                )
                entities.append(reg_entity)
                relations.append(Relation(
                    source_key=entity.unique_key,
                    target_key=reg_entity.unique_key,
                    relation_type=RelationType.BELONGS_TO,
                    source=self.name,
                ))

            # Registrant organization
            registrant_org = wd.get("registrant", {}).get("organization")
            if registrant_org and registrant_org != registrar:
                org_entity = Entity(
                    value=registrant_org,
                    entity_type=EntityType.ORGANIZATION,
                    labels=["registrant"],
                    source=self.name,
                )
                entities.append(org_entity)
                relations.append(Relation(
                    source_key=entity.unique_key,
                    target_key=org_entity.unique_key,
                    relation_type=RelationType.OWNED_BY,
                    source=self.name,
                ))

            # Nameservers
            nameservers = wd.get("nameservers", [])
            for ns in nameservers:
                if isinstance(ns, str) and ns:
                    ns_entity = Entity(
                        value=ns,
                        entity_type=EntityType.DOMAIN,
                        labels=["nameserver"],
                        source=self.name,
                    )
                    entities.append(ns_entity)
                    relations.append(Relation(
                        source_key=entity.unique_key,
                        target_key=ns_entity.unique_key,
                        relation_type=RelationType.USES,
                        source=self.name,
                    ))

            # Update entity properties
            entity.properties.update({
                "whois_created": wd.get("created_date", ""),
                "whois_updated": wd.get("updated_date", ""),
                "whois_expires": wd.get("expires_date", ""),
                "whois_status": wd.get("status", []),
                "whois_registrar": wd.get("registrar", ""),
            })
        else:
            # Fallback: try another API
            warnings.append(f"Primary WHOIS API unavailable for {entity.value}, trying fallback")
            data2 = _http_get(f"https://api.whoapi.com/?domain={entity.value}&rtype=1")
            if data2 and data2.get("status_code") == 0:
                registrar = data2.get("registrars")
                if registrar:
                    reg_entity = Entity(
                        value=registrar,
                        entity_type=EntityType.ORGANIZATION,
                        labels=["registrar"],
                        source=self.name,
                    )
                    entities.append(reg_entity)
                    relations.append(Relation(
                        source_key=entity.unique_key,
                        target_key=reg_entity.unique_key,
                        relation_type=RelationType.BELONGS_TO,
                        source=self.name,
                    ))
            else:
                errors.append(f"WHOIS lookup failed for {entity.value}")

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=warnings, enricher_name=self.name, duration_ms=duration,
        )


class SubdomainEnumEnricher(BaseEnricher):
    """Enumerate subdomains using certificate transparency logs."""

    @property
    def name(self) -> str:
        return "subdomain-enum"

    @property
    def description(self) -> str:
        return "Discover subdomains via certificate transparency logs (crt.sh)"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.DOMAIN]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []
        warnings = []

        # Use crt.sh certificate transparency logs
        data = _http_get(f"https://crt.sh/?q=%.{entity.value}&output=json", timeout=15)
        if data and isinstance(data, list):
            seen_subdomains = set()
            for entry in data[:100]:  # Limit to first 100
                name_value = entry.get("name_value", "")
                for name in name_value.split("\n"):
                    name = name.strip().lower()
                    if name and name != entity.value.lower() and name not in seen_subdomains:
                        # Filter out wildcards
                        if name.startswith("*."):
                            name = name[2:]
                        if name.endswith(f".{entity.value.lower()}") and "." in name:
                            seen_subdomains.add(name)
                            sub_entity = Entity(
                                value=name,
                                entity_type=EntityType.DOMAIN,
                                labels=["subdomain", "ct-log"],
                                source=self.name,
                            )
                            entities.append(sub_entity)
                            relations.append(Relation(
                                source_key=sub_entity.unique_key,
                                target_key=entity.unique_key,
                                relation_type=RelationType.SUBDOMAIN_OF,
                                source=self.name,
                            ))

            if len(seen_subdomains) > 100:
                warnings.append(f"Found {len(seen_subdomains)} subdomains, showing first 100")
        else:
            errors.append(f"Subdomain enumeration failed for {entity.value}")

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=warnings, enricher_name=self.name, duration_ms=duration,
        )


class HTTPHeaderEnricher(BaseEnricher):
    """Extract technology information from HTTP headers."""

    @property
    def name(self) -> str:
        return "http-headers"

    @property
    def description(self) -> str:
        return "Extract server technology and security headers from HTTP responses"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.DOMAIN, EntityType.URL, EntityType.IP]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []

        url = entity.value
        if entity.entity_type == EntityType.DOMAIN or entity.entity_type == EntityType.IP:
            url = f"https://{entity.value}"

        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "ReconGraph-CLI/1.0 (OSINT Research Tool)",
            })
            with urllib.request.urlopen(req, timeout=10) as resp:
                headers = dict(resp.headers)

                # Server technology
                server = headers.get("Server")
                if server:
                    tech_entity = Entity(
                        value=server,
                        entity_type=EntityType.TECHNOLOGY,
                        labels=["server"],
                        source=self.name,
                    )
                    entities.append(tech_entity)
                    relations.append(Relation(
                        source_key=entity.unique_key,
                        target_key=tech_entity.unique_key,
                        relation_type=RelationType.USES,
                        source=self.name,
                    ))

                # Powered-by
                powered_by = headers.get("X-Powered-By")
                if powered_by:
                    tech_entity = Entity(
                        value=powered_by,
                        entity_type=EntityType.TECHNOLOGY,
                        labels=["framework"],
                        source=self.name,
                    )
                    entities.append(tech_entity)
                    relations.append(Relation(
                        source_key=entity.unique_key,
                        target_key=tech_entity.unique_key,
                        relation_type=RelationType.USES,
                        source=self.name,
                    ))

                # Security headers analysis
                security_headers = [
                    "Strict-Transport-Security",
                    "Content-Security-Policy",
                    "X-Frame-Options",
                    "X-Content-Type-Options",
                    "Referrer-Policy",
                ]
                missing = [h for h in security_headers if h not in headers]
                present = [h for h in security_headers if h in headers]

                entity.properties.update({
                    "http_status": resp.status,
                    "security_headers_present": present,
                    "security_headers_missing": missing,
                    "server": server or "unknown",
                })

        except urllib.error.HTTPError as e:
            errors.append(f"HTTP {e.code} for {url}")
        except Exception as e:
            errors.append(f"HTTP header fetch failed for {url}: {e}")

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=[], enricher_name=self.name, duration_ms=duration,
        )


class PortScanEnricher(BaseEnricher):
    """Basic TCP port check for common service ports."""

    @property
    def name(self) -> str:
        return "port-check"

    @property
    def description(self) -> str:
        return "Check common TCP service ports (21,22,25,80,443,3306,5432,8080,etc.)"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.IP, EntityType.DOMAIN]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []

        common_ports = {
            21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
            993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 3306: "MySQL",
            5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
            8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
        }

        host = entity.value
        if entity.entity_type == EntityType.DOMAIN:
            try:
                host = socket.gethostbyname(host)
            except socket.gaierror:
                errors.append(f"Cannot resolve {entity.value}")
                duration = (time.time() - start) * 1000
                return EnrichResult(
                    entities=entities, relations=relations, errors=errors,
                    warnings=[], enricher_name=self.name, duration_ms=duration,
                )

        for port, service in common_ports.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1.5)
                result = sock.connect_ex((host, port))
                sock.close()
                if result == 0:
                    port_entity = Entity(
                        value=f"{host}:{port}",
                        entity_type=EntityType.PORT,
                        properties={"port": port, "service": service},
                        labels=["open"],
                        source=self.name,
                    )
                    entities.append(port_entity)
                    relations.append(Relation(
                        source_key=entity.unique_key,
                        target_key=port_entity.unique_key,
                        relation_type=RelationType.CONTAINS,
                        source=self.name,
                    ))
            except Exception:
                pass

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=[], enricher_name=self.name, duration_ms=duration,
        )


class EmailPatternEnricher(BaseEnricher):
    """Extract and analyze email address patterns."""

    @property
    def name(self) -> str:
        return "email-analyze"

    @property
    def description(self) -> str:
        return "Analyze email addresses, extract domain, detect disposable email providers"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.EMAIL]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []

        email = entity.value
        if "@" not in email:
            errors.append(f"Invalid email: {email}")
            duration = (time.time() - start) * 1000
            return EnrichResult(
                entities=entities, relations=relations, errors=errors,
                warnings=[], enricher_name=self.name, duration_ms=duration,
            )

        local_part, domain = email.rsplit("@", 1)

        # Domain entity
        domain_entity = Entity(
            value=domain,
            entity_type=EntityType.DOMAIN,
            labels=["email-domain"],
            source=self.name,
        )
        entities.append(domain_entity)
        relations.append(Relation(
            source_key=entity.unique_key,
            target_key=domain_entity.unique_key,
            relation_type=RelationType.BELONGS_TO,
            source=self.name,
        ))

        # Check for disposable email providers
        disposable_domains = {
            "guerrillamail.com", "tempmail.com", "throwaway.email",
            "mailinator.com", "yopmail.com", "temp-mail.org",
            "dispostable.com", "trashmail.com", "10minutemail.com",
        }
        if domain.lower() in disposable_domains:
            entity.labels.append("disposable")

        # Extract username pattern
        entity.properties.update({
            "local_part": local_part,
            "domain": domain,
            "is_disposable": domain.lower() in disposable_domains,
        })

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=[], enricher_name=self.name, duration_ms=duration,
        )


class URLAnalyzerEnricher(BaseEnricher):
    """Analyze URLs to extract components and related entities."""

    @property
    def name(self) -> str:
        return "url-analyze"

    @property
    def description(self) -> str:
        return "Parse URLs to extract domain, path, parameters, and related entities"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.URL]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []

        try:
            parsed = urlparse(entity.value)

            # Domain
            if parsed.hostname:
                domain_entity = Entity(
                    value=parsed.hostname,
                    entity_type=EntityType.DOMAIN,
                    source=self.name,
                )
                entities.append(domain_entity)
                relations.append(Relation(
                    source_key=entity.unique_key,
                    target_key=domain_entity.unique_key,
                    relation_type=RelationType.BELONGS_TO,
                    source=self.name,
                ))

            # Port
            if parsed.port:
                port_entity = Entity(
                    value=f"{parsed.hostname}:{parsed.port}",
                    entity_type=EntityType.PORT,
                    properties={"port": parsed.port},
                    source=self.name,
                )
                entities.append(port_entity)
                relations.append(Relation(
                    source_key=entity.unique_key,
                    target_key=port_entity.unique_key,
                    relation_type=RelationType.USES,
                    source=self.name,
                ))

            entity.properties.update({
                "scheme": parsed.scheme,
                "path": parsed.path,
                "query": parsed.query,
                "fragment": parsed.fragment,
            })

        except Exception as e:
            errors.append(f"URL parse error: {e}")

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=[], enricher_name=self.name, duration_ms=duration,
        )


class ASNLookupEnricher(BaseEnricher):
    """Lookup ASN information for IP addresses."""

    @property
    def name(self) -> str:
        return "asn-lookup"

    @property
    def description(self) -> str:
        return "Lookup ASN (Autonomous System Number) information for IP addresses"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.IP]

    def enrich(self, entity: Entity) -> EnrichResult:
        start = time.time()
        entities = []
        relations = []
        errors = []

        data = _http_get(f"http://ip-api.com/json/{entity.value}?fields=status,as,org,isp")
        if data and data.get("status") == "success":
            asn = data.get("as", "")
            if asn:
                asn_entity = Entity(
                    value=asn,
                    entity_type=EntityType.ASN,
                    properties={
                        "org": data.get("org", ""),
                        "isp": data.get("isp", ""),
                    },
                    source=self.name,
                )
                entities.append(asn_entity)
                relations.append(Relation(
                    source_key=entity.unique_key,
                    target_key=asn_entity.unique_key,
                    relation_type=RelationType.BELONGS_TO,
                    source=self.name,
                ))
        else:
            errors.append(f"ASN lookup failed for {entity.value}")

        duration = (time.time() - start) * 1000
        return EnrichResult(
            entities=entities, relations=relations, errors=errors,
            warnings=[], enricher_name=self.name, duration_ms=duration,
        )


def register_builtin_enrichers(registry):
    """Register all built-in enrichers."""
    enrichers = [
        DNSResolverEnricher(),
        ReverseDNSLookupEnricher(),
        IPGeolocationEnricher(),
        WHOISLookupEnricher(),
        SubdomainEnumEnricher(),
        HTTPHeaderEnricher(),
        PortScanEnricher(),
        EmailPatternEnricher(),
        URLAnalyzerEnricher(),
        ASNLookupEnricher(),
    ]
    for e in enrichers:
        registry.register(e)
    return registry
