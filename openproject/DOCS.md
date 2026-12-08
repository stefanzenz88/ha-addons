# OpenProject

All-in-One-Container von OpenProject Community (App, PostgreSQL, Memcached, Caddy in einem Container) – zum Ausprobieren gedacht.

## Erster Start
- Der erste Start dauert einige Minuten (Datenbank wird angelegt). Fortschritt im Log.
- Danach: `http://10.0.0.245:8099` → Login `admin` / `admin` → neues Kennwort setzen.

## Optionen
- `host_name`: Adresse, unter der OpenProject aufgerufen wird (inkl. Port). Muss zur tatsächlich genutzten URL passen, sonst meldet OpenProject einen falschen Host-Namen. Für Cloudflare z. B. `projekte.sze27.com` und `https: true`.
- `https`: `true` nur, wenn der Zugriff über HTTPS (z. B. Cloudflare Tunnel) läuft.
- `language`: Standardsprache.
- `web_workers`: Puma-Worker; 1 spart RAM.

## Daten & Backup
- Datenbank und Anhänge liegen unter `/addon_configs/<repo>_openproject` und überleben Updates.
- Backup-Modus „cold“: Das Add-on wird für das HA-Backup kurz gestoppt, damit die Datenbank konsistent gesichert wird.
- Hauptversion (z. B. 18 → 19) nicht blind anheben: PostgreSQL-Versionswechsel im Image erfordern ggf. eine Datenbank-Migration.

## Ressourcen
Rechne mit 1,5–2,5 GB RAM im Betrieb.
