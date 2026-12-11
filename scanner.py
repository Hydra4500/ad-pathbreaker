import nmap

def normalize_service(product, version, service):
    """
    Build a consistent identifier for vulnerability lookup
    """
    product = product if product else "unknown"
    version = version if version else "unknown"

    if product != "unknown" and version != "unknown":
        identifier = f"{product} {version}"
    elif product != "unknown":
        identifier = product
    else:
        identifier = service if service else "unknown"

    return identifier


def run_scan(target):

    scanner = nmap.PortScanner()

    print(f"\nStarting scan on {target}...\n")

    # Better fingerprinting flags
    scanner.scan(
        hosts=target,
        arguments="-sS -sV -sC --version-intensity 9"
    )

    services = []

    for host in scanner.all_hosts():

        print(f"\nHost: {host}")
        print(f"State: {scanner[host].state()}")

        for proto in scanner[host].all_protocols():

            ports = scanner[host][proto].keys()

            for port in ports:

                service_data = scanner[host][proto][port]

                service = service_data.get("name", "unknown")
                product = service_data.get("product", "unknown")
                version = service_data.get("version", "unknown")
                cpe = service_data.get("cpe", "unknown")

                identifier = normalize_service(product, version, service)

                entry = {
                    "host": host,
                    "hostname": scanner[host].hostname(),  # reverse-DNS; '' if none. Used to match AD computer objects.
                    "port": port,
                    "service": service,
                    "product": product,
                    "version": version,
                    "cpe": cpe,
                    "identifier": identifier
                }

                services.append(entry)

                print("\n--------------------------------")
                print(f"Port: {port}")
                print(f"Service: {service}")
                print(f"Product: {product}")
                print(f"Version: {version}")
                print(f"CPE: {cpe}")
                print(f"Identifier: {identifier}")

    return services
