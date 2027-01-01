#!/usr/bin/env python3

# by Lee Baird (@discoverscripts)

"""Download the latest Nessus Pro scan.

Also write ip:port files for the discovered HTTP services and the discovered HTTPS services.
Hostname is the NetBIOS computer name from plugin 42410.
Rows for plugin 19506 are removed.

On the first run, create ~/.discover/nessus with mode 600:

    IP=
    ACCESS_KEY=
    SECRET_KEY=

The IP may include a port. When it does not, 8834 is used.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import shutil
import ssl
import stat
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

CONFIG = Path.home() / ".discover" / "nessus"
DOWNLOADS = Path.home() / "Downloads"
DEFAULT_PORT = 8834
POLL_SECONDS = 2
POLL_LIMIT = 15 * 60
FINISHED = {"completed", "imported"}
DROP_COLUMNS = {"CVSS v2.0 Base Score", "Protocol", "Synopsis", "Core Impact", "CANVAS", "EPSS Score", "EPSS"}
RENAME_COLUMNS = {
    "Plugin ID": "Plugin",
    "Name": "Vulnerability",
    "Risk": "Severity",
    "Host": "IP Address",
    "CVSS v3.0 Base Score": "CVSS v3",
}
COLUMN_ORDER = (
    "Plugin",
    "Vulnerability",
    "Severity",
    "IP Address",
    "Port",
    "Hostname",
    "Plugin Output",
    "Description",
    "Solution",
    "See Also",
    "CVSS v3",
    "CVE",
    "Metasploit",
)
CSV_COLUMNS = {
    "id": True,
    "plugin_name": True,
    "risk": True,
    "hostname": True,
    "port": True,
    "plugin_output": True,
    "description": True,
    "solution": True,
    "see_also": True,
    "cvss3_base_score": True,
    "cve": True,
    "exploit_framework_metasploit": True,
    "exploitable_with": True,
}
CLEAR_VALUES = {"Port": {"0"}}
DROP_NAMES = {
    "ICMP Timestamp Request Remote Date Disclosure",
    "Ping the remote host",
}
DROP_PLUGINS = {"19506"}
REPLACE_VALUES = {
    "Severity": {"None": "Info"},
    "Solution": {"n/a": " ", "N/A": " "},
    "See Also": {"": " "},
    "CVE": {"": " "},
    "Plugin Output": {"": " "},
    "CVSS v3": {"": " ", "10.0": "10"},
}
LEFT_ALIGN_COLUMNS = {"Plugin", "Port"}
COLUMN_WIDTHS = {
    "Vulnerability": 75,
    "IP Address": 16,
    "Port": 8,
    "Hostname": 40,
    "Description": 15,
    "Plugin Output": 15,
    "Solution": 15,
    "See Also": 15,
    "CVE": 15,
    "Metasploit": 12,
}
INTEGER = re.compile(r"0|[1-9][0-9]*")
NUMBER = re.compile(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?")
NUMBER_COLUMNS = {"CVSS v3"}
HTTP_SERVICES = {"http", "https", "www"}
HTTPS_PORTS = {443, 8443, 4443, 9443, 10443, 7443, 8843, 5986}
SERVICE_PLUGIN = 22964
NETBIOS_PLUGIN = 42410
COMPUTER_NAME = re.compile(r"^\s*(\S+)\s+=\s+Computer name\s*$", re.MULTILINE)
PORT_LABEL = re.compile(r"^(\d+)\s*/\s*([^/\s]+)\s*/\s*(.*?)\s*$")


def die(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def load_config(path: Path) -> dict[str, str]:
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("IP=\nACCESS_KEY=\nSECRET_KEY=\n")
            print()
            print("Created ~/.discover/nessus and set the permissions to 600.")
            print("Add your IP address, access key, and secret key to the new config file.")
            print("Then run this script again.")
            print()
            raise SystemExit(1)
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        print("The Nessus config is readable by other users. chmod 600 ~/.discover/nessus", file=sys.stderr)
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    missing = [key for key in ("IP", "ACCESS_KEY", "SECRET_KEY") if not values.get(key)]
    if missing:
        if len(missing) == 2:
            listed = f"{missing[0]} and {missing[1]}"
        else:
            listed = ", ".join(missing)
        print(file=sys.stderr)
        print("~/.discover/nessus is missing " + listed + ".", file=sys.stderr)
        print(file=sys.stderr)
        raise SystemExit(1)
    return values


def host_and_port(ip: str) -> tuple[str, int]:
    text = re.sub(r"^https?://", "", ip.strip()).rstrip("/")
    if text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
        if not port_text.isdigit() or not host:
            die("Nessus IP port is not a number.")
        return host, int(port_text)
    if not text or "://" in text or "/" in text:
        die("Nessus IP is not usable.")
    return text, DEFAULT_PORT


def nessus_request(
    url: str,
    access_key: str,
    secret_key: str,
    method: str = "GET",
    body: dict | None = None,
) -> tuple[bytes, str]:
    data = None
    headers = {
        "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
        "Accept": "application/json",
    }
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    # Nessus presents its own certificate.
    context = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, context=context, timeout=60) as response:
            payload = response.read()
            disposition = response.headers.get("Content-Disposition", "")
            return payload, disposition
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace").strip().replace("\n", " ")
        if len(detail) > 240:
            detail = detail[:240].rstrip() + "."
        suffix = f" {detail}" if detail else ""
        die(f"Nessus returned HTTP {exc.code}.{suffix}")
    except urllib.error.URLError as exc:
        die(f"Could not reach Nessus. {exc.reason}")


def pick_latest(scans: list) -> dict | None:
    finished = []
    for scan in scans:
        if not isinstance(scan, dict):
            continue
        status = str(scan.get("status") or "").lower()
        if status not in FINISHED:
            continue
        stamp = scan.get("last_modification_date") or scan.get("creation_date") or 0
        try:
            stamp = int(stamp)
        except (TypeError, ValueError):
            stamp = 0
        finished.append((stamp, scan))
    if not finished:
        return None
    finished.sort(key=lambda item: item[0])
    return finished[-1][1]


def collapse_blank_rows(value: str) -> str:
    lines = value.split("\n")
    kept = []
    blank = False
    for line in lines:
        if line.strip() == "":
            if not blank:
                kept.append("")
                blank = True
            continue
        blank = False
        kept.append(line)
    return "\n".join(kept)


def safe_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")
    return cleaned or "nessus-scan"


def http_target(address: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int) -> str:
    if address.version == 6:
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def https_service(service: str, output: object, port: int) -> bool:
    if service.lower() == "https" or port in HTTPS_PORTS:
        return True
    text = str(output or "").lower()
    return "through tls" in text or "through ssl" in text


def http_targets(payload: dict) -> tuple[list[str], list[str]]:
    found: dict[tuple[int, int, int], tuple[bool, str]] = {}
    outputs = payload.get("outputs") if isinstance(payload, dict) else None
    if not isinstance(outputs, list):
        return [], []
    for item in outputs:
        if not isinstance(item, dict):
            continue
        ports = item.get("ports")
        if not isinstance(ports, dict):
            continue
        for label, hosts in ports.items():
            match = PORT_LABEL.match(str(label).strip())
            if match is None or not isinstance(hosts, list):
                continue
            port_text, proto, service = match.groups()
            if proto.lower() != "tcp" or service.lower() not in HTTP_SERVICES:
                continue
            port = int(port_text)
            secure = https_service(service, item.get("plugin_output"), port)
            for host in hosts:
                if not isinstance(host, dict):
                    continue
                name = str(host.get("hostname") or host.get("host-ip") or "").strip()
                try:
                    address = ipaddress.ip_address(name)
                except ValueError:
                    continue
                key = (address.version, int(address), port)
                previous = found.get(key)
                if previous is None or (secure and not previous[0]):
                    found[key] = (secure, http_target(address, port))
    http = [found[key][1] for key in sorted(found) if not found[key][0]]
    https = [found[key][1] for key in sorted(found) if found[key][0]]
    return http, https


def host_names(base: str, scan_id: object, access_key: str, secret_key: str) -> dict[str, str]:
    raw, _ = nessus_request(
        f"{base}/scans/{scan_id}/plugins/{NETBIOS_PLUGIN}",
        access_key,
        secret_key,
    )
    try:
        payload = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError:
        die("Nessus did not return NetBIOS name results.")
    names: dict[str, str] = {}
    outputs = payload.get("outputs") if isinstance(payload, dict) else None
    if not isinstance(outputs, list):
        return names
    for item in outputs:
        if not isinstance(item, dict):
            continue
        match = COMPUTER_NAME.search(str(item.get("plugin_output") or ""))
        if match is None:
            continue
        ports = item.get("ports")
        if not isinstance(ports, dict):
            continue
        for hosts in ports.values():
            if not isinstance(hosts, list):
                continue
            for host in hosts:
                if not isinstance(host, dict):
                    continue
                address = str(host.get("hostname") or "").strip()
                if address:
                    names[address] = match.group(1)
    return names


def shape_csv(raw: bytes, names_by_ip: dict[str, str] | None = None) -> bytes:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        die("The CSV export was not UTF-8.")
    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        header = next(reader)
    except StopIteration:
        die("The CSV export was empty.")
    indexes = []
    names = []
    for index, name in enumerate(header):
        if name in DROP_COLUMNS:
            continue
        indexes.append(index)
        names.append(RENAME_COLUMNS.get(name, name))
    if not names:
        die("The CSV export had no columns left.")
    by_name = {name: source for name, source in zip(names, indexes)}
    ordered = []
    used = set()
    for name in COLUMN_ORDER:
        if name in by_name:
            ordered.append((by_name[name], name))
            used.add(name)
    for source, name in zip(indexes, names):
        if name not in used:
            ordered.append((source, name))
    indexes = [source for source, _ in ordered]
    names = [name for _, name in ordered]
    if "Port" in names and "Hostname" not in names:
        port_at = names.index("Port") + 1
        names.insert(port_at, "Hostname")
        indexes.insert(port_at, -1)
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(names)
    width = len(header)
    name_index = names.index("Vulnerability") if "Vulnerability" in names else None
    plugin_index = names.index("Plugin") if "Plugin" in names else None
    ip_index = names.index("IP Address") if "IP Address" in names else None
    host_index = names.index("Hostname") if "Hostname" in names else None
    lookup = names_by_ip or {}
    shaped_rows = []
    for row in reader:
        if len(row) < width:
            row = row + [""] * (width - len(row))
        shaped = [row[index] if index >= 0 else "" for index in indexes]
        if host_index is not None and ip_index is not None:
            shaped[host_index] = lookup.get(shaped[ip_index].strip(), "")
        for index, column in enumerate(names):
            if column == "Plugin Output":
                shaped[index] = collapse_blank_rows(shaped[index].lstrip())
            replacement = REPLACE_VALUES.get(column, {}).get(shaped[index])
            if replacement is not None:
                shaped[index] = replacement
            elif shaped[index] in CLEAR_VALUES.get(column, ()):
                shaped[index] = ""
        if name_index is not None and shaped[name_index] in DROP_NAMES:
            continue
        if plugin_index is not None and shaped[plugin_index] in DROP_PLUGINS:
            continue
        shaped_rows.append(shaped)
    if name_index is not None:
        shaped_rows.sort(key=lambda row: row[name_index].casefold())
    writer.writerows(shaped_rows)
    return buffer.getvalue().encode("utf-8")


def sheet_title(name: str) -> str:
    cleaned = re.sub(r"[\[\]:*?/\\]", " ", name).strip().strip("'")
    cleaned = cleaned[:31].strip()
    return cleaned or "Sheet1"


def column_letter(number: int) -> str:
    letters = ""
    while number:
        number, remainder = divmod(number - 1, 26)
        letters = chr(65 + remainder) + letters
    return letters


def xml_text(value: str) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", value)
    if len(cleaned) > 32767:
        cleaned = cleaned[:32767]
    return escape(cleaned)


def csv_to_xlsx(csv_path: Path, xlsx_path: Path, sheet_name: str) -> None:
    with csv_path.open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.reader(handle))
    if not rows:
        die("The CSV export was empty.")
    header = rows[0]
    left = {index for index, name in enumerate(header) if name in LEFT_ALIGN_COLUMNS}
    columns = []
    for index, name in enumerate(header, start=1):
        width = COLUMN_WIDTHS.get(name)
        if width is None:
            continue
        columns.append(f'<col min="{index}" max="{index}" width="{width}" customWidth="1"/>')
    sheet: list[str] = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
        '<sheetViews><sheetView workbookViewId="0" zoomScale="120" zoomScaleNormal="120"/></sheetViews>',
    ]
    if columns:
        sheet.append("<cols>")
        sheet.extend(columns)
        sheet.append("</cols>")
    sheet.append("<sheetData>")
    for row_number, row in enumerate(rows, start=1):
        cells: list[str] = []
        for index, value in enumerate(row):
            ref = f"{column_letter(index + 1)}{row_number}"
            if row_number == 1:
                style = ' s="2"'
            elif index in left:
                style = ' s="1"'
            else:
                style = ' s="0"'
            if index in left and INTEGER.fullmatch(value):
                cells.append(f'<c r="{ref}"{style}><v>{value}</v></c>')
                continue
            if header[index] in NUMBER_COLUMNS and NUMBER.fullmatch(value):
                cells.append(f'<c r="{ref}" s="3"><v>{value}</v></c>')
                continue
            if value == "":
                if style:
                    cells.append(f'<c r="{ref}"{style}/>')
                continue
            space = ""
            if value[:1].isspace() or value[-1:].isspace() or "\n" in value or "\r" in value:
                space = ' xml:space="preserve"'
            text = xml_text(value)
            cells.append(
                f'<c r="{ref}"{style} t="inlineStr"><is><t{space}>{text}</t></is></c>'
            )
        if cells:
            sheet.append(f'<row r="{row_number}">{"".join(cells)}</row>')
    last_column = column_letter(len(header))
    last_row = len(rows)
    sheet.append("</sheetData>")
    sheet.append(f'<autoFilter ref="A1:{last_column}{last_row}"/>')
    if "Vulnerability" in header and last_row > 1:
        name_column = column_letter(header.index("Vulnerability") + 1)
        sheet.append(f'<sortState ref="A2:{last_column}{last_row}">')
        sheet.append(f'<sortCondition ref="{name_column}2:{name_column}{last_row}"/>')
        sheet.append("</sortState>")
    sheet.append("</worksheet>")
    title = escape(sheet_title(sheet_name), {'"': "&quot;"})
    parts = {
        "[Content_Types].xml": """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>
""",
        "_rels/.rels": """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>
""",
        "xl/workbook.xml": f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="{title}" sheetId="1" r:id="rId1"/></sheets>
</workbook>
""",
        "xl/_rels/workbook.xml.rels": """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>
""",
        "xl/styles.xml": """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="2">
<font><sz val="10"/><name val="Arial"/><family val="2"/></font>
<font><sz val="10"/><color rgb="FFFFFFFF"/><name val="Arial"/><family val="2"/></font>
</fonts>
<fills count="3">
<fill><patternFill patternType="none"/></fill>
<fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF002060"/></patternFill></fill>
</fills>
<borders count="1"><border/></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" applyFont="1"/></cellStyleXfs>
<cellXfs count="4">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" applyFont="1"/>
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" applyFont="1" applyAlignment="1"><alignment horizontal="left"/></xf>
<xf numFmtId="0" fontId="1" fillId="2" borderId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" applyFont="1" applyAlignment="1"><alignment horizontal="center"/></xf>
</cellXfs>
</styleSheet>
""",
        "xl/worksheets/sheet1.xml": "\n".join(sheet),
    }
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, payload in parts.items():
            archive.writestr(name, payload)


def main() -> None:
    config = load_config(CONFIG)
    host, port = host_and_port(config["IP"])
    base = f"https://{host}:{port}"
    access_key = config["ACCESS_KEY"]
    secret_key = config["SECRET_KEY"]

    raw, _ = nessus_request(f"{base}/scans", access_key, secret_key)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError:
        die("Nessus did not return a scan list.")
    scans = payload.get("scans") or []
    if not isinstance(scans, list):
        die("Nessus did not return a scan list.")
    scan = pick_latest(scans)
    if scan is None or scan.get("id") is None:
        die("No completed Nessus scan was found.")

    scan_id = scan["id"]
    name = str(scan.get("name") or f"scan-{scan_id}")
    stamp = scan.get("last_modification_date") or scan.get("creation_date") or 0
    try:
        stamp = int(stamp)
    except (TypeError, ValueError):
        stamp = int(time.time())
    when = datetime.fromtimestamp(stamp).strftime("%Y%m%d-%H%M")
    print()
    print(f"Latest scan: {name}")

    raw, _ = nessus_request(
        f"{base}/scans/{scan_id}/export",
        access_key,
        secret_key,
        method="POST",
        body={"format": "csv", "reportContents": {"csvColumns": CSV_COLUMNS}},
    )
    try:
        file_id = json.loads(raw.decode("utf-8")).get("file")
    except json.JSONDecodeError:
        file_id = None
    if file_id is None:
        die("Nessus did not return an export file id.")

    deadline = time.time() + POLL_LIMIT
    while True:
        raw, _ = nessus_request(
            f"{base}/scans/{scan_id}/export/{file_id}/status",
            access_key,
            secret_key,
        )
        try:
            state = str(json.loads(raw.decode("utf-8")).get("status") or "").lower()
        except json.JSONDecodeError:
            die("Nessus did not return an export status.")
        if state == "ready":
            break
        if state == "error":
            die("Nessus could not build the CSV.")
        if time.time() >= deadline:
            die("The CSV export did not finish.")
        time.sleep(POLL_SECONDS)

    raw, _ = nessus_request(
        f"{base}/scans/{scan_id}/export/{file_id}/download",
        access_key,
        secret_key,
    )
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    dest = DOWNLOADS / f"{safe_name(name)}-{when}.csv"
    dest.write_bytes(shape_csv(raw, host_names(base, scan_id, access_key, secret_key)))
    workbook = dest.with_suffix(".xlsx")
    csv_to_xlsx(dest, workbook, name)
    dest.unlink()
    print(f"Saved: ~/{workbook.relative_to(Path.home())}")

    raw, _ = nessus_request(
        f"{base}/scans/{scan_id}/plugins/{SERVICE_PLUGIN}",
        access_key,
        secret_key,
    )
    try:
        plugin = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError:
        die("Nessus did not return service detection results.")
    http_lines, https_lines = http_targets(plugin)
    for suffix, lines in (("http", http_lines), ("https", https_lines)):
        listing = dest.with_name(f"{dest.stem}-{suffix}.txt")
        listing.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        listing.chmod(0o644)
        print(f"Saved: ~/{listing.relative_to(Path.home())}")
    print()
    cache = Path(__file__).resolve().parent / "__pycache__"
    if cache.is_dir():
        shutil.rmtree(cache)


if __name__ == "__main__":
    main()
