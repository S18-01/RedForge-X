import argparse
from .db import connect, store_nmap
from .nmap_parser import parse_nmap

def main() -> None:
    parser = argparse.ArgumentParser(prog="redforge", description="RedForge X evidence-first security analysis")
    parser.add_argument("--db", default="data/redforge.db", help="SQLite database path")
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("ingest", help="Import authorized offline scan results")
    ingest.add_argument("--nmap", required=True, help="Nmap XML file")
    commands.add_parser("summary", help="Show imported assets and services")
    args = parser.parse_args()
    conn = connect(args.db)
    try:
        if args.command == "ingest":
            hosts, services, digest = parse_nmap(args.nmap)
            fresh = store_nmap(conn, hosts, services, digest)
            print(f"{'Imported' if fresh else 'Already imported'}: {len(hosts)} hosts, {len(services)} open services; SHA256 {digest[:16]}...")
        else:
            for table in ("imports", "hosts", "services", "findings"):
                print(f"{table}: {conn.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0]}")
    finally:
        conn.close()

if __name__ == "__main__":
    main()
