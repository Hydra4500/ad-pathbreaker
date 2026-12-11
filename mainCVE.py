from scanner import run_scan
from cve_lookup import search_cves

target = input("Enter target IP or subnet: ")

results = run_scan(target)

print("\n\nScan Summary")
print("=============")

for r in results:

    identifier = r["identifier"]

    print(f"\nHost: {r['host']}")
    print(f"Port: {r['port']}")
    print(f"Service: {identifier}")

    # Task 1: pass the CPE so this driver gets CPE-based matching too
    # (falls back to keyword search when cpe is absent).
    vulnerabilities = search_cves(identifier, r.get("cpe"))

    if vulnerabilities:

        print("Vulnerabilities Found:")

        for v in vulnerabilities:
            print(f"  {v['cve']} | CVSS: {v['score']} | {v['severity']}")

    else:
        print("  No CVEs found.")
