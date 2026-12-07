#!/usr/bin/env python3
"""IP-Bereiche ausgewählter Länder aus der DB-IP-Länderliste ziehen (Build-Schritt).

    python3 build_geo.py <ausgabe> [YYYY-MM] [CH,LI]

Lädt dbip-country-lite (CC BY 4.0, https://db-ip.com) für den Monat (Default:
aktueller, sonst Vormonat) und schreibt pro Bereich eine Zeile
"<4|6>,<start>,<ende>,<land>" mit Adressen als Ganzzahlen.
"""
import datetime
import gzip
import io
import ipaddress
import sys
import urllib.request

URL = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"


def months(start):
    if start:
        yield start
    d = datetime.date.today().replace(day=1)
    yield d.strftime("%Y-%m")
    yield (d - datetime.timedelta(days=1)).strftime("%Y-%m")


def main():
    out = sys.argv[1]
    month = sys.argv[2] if len(sys.argv) > 2 else ""
    countries = set((sys.argv[3] if len(sys.argv) > 3 else "CH,LI").upper().split(","))
    for m in months(month):
        try:
            req = urllib.request.Request(URL.format(m), headers={"User-Agent": "sslcheck-build/1.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = gzip.decompress(r.read())
            break
        except Exception as e:
            print(f"{m}: {e}", file=sys.stderr)
    else:
        sys.exit("DB-IP-Liste nicht abrufbar")
    rows = 0
    with open(out, "w") as f:
        f.write(f"# DB-IP country lite {m} (CC BY 4.0, https://db-ip.com) – {','.join(sorted(countries))}\n")
        for line in io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8"):
            start, end, cc = line.strip().split(",")
            if cc in countries:
                a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
                f.write(f"{a.version},{int(a)},{int(b)},{cc}\n")
                rows += 1
    if rows < 100:
        sys.exit(f"nur {rows} Bereiche – Liste unvollständig?")
    print(f"{rows} Bereiche ({m}) -> {out}")


if __name__ == "__main__":
    main()
