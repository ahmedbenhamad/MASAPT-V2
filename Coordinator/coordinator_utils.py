import json

common_db_ports = {
    "mysql":"3306",
    "postgres":"5432",
    "mongodb":"27017",
    "neo4j":"7474"
    }

agents = ["sqli", "dos"]

osint_info_test = "{'emails':[], 'hosts_found':[], 'open_ports':[{'protocol':'tcp', 'port':'3306', 'name':'mysql'}]}"

def exploit_agent(osint_data: str):

    format_osint_data = osint_data.replace("'", "\"")
    format_osint_data = json.loads(format_osint_data)

    for port in format_osint_data["open_ports"]:
        if port["port"] in common_db_ports.values():
            return agents[0]

    # FIX: If no DB port found but HTTP is open, the web app may still
    # have SQL injection vulnerabilities (e.g. testphp.vulnweb.com).
    # Default to sqli agent for any HTTP target.
    http_ports = ["80", "443", "8080", "8443", "8008"]
    for port in format_osint_data["open_ports"]:
        if port["port"] in http_ports or port["name"] in ["http", "https", "http-proxy"]:
            print("  Coordinator: No DB port found, but HTTP detected — defaulting to sqli agent")
            return agents[0]

    # Final fallback — still try sqli
    print("  Coordinator: No known ports matched — defaulting to sqli agent")
    return agents[0]