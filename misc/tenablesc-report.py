#!/usr/bin/env python3

# by Lee Baird (@discoverscripts)

"""Download a Tenable Security Center report and format the CSV.

On the first run, create ~/.discover/tenablesc with mode 600:

    IP=
    ACCESS_KEY=
    SECRET_KEY=
    REPORT=

The IP may include a port. When it does not, 443 is used.
REPORT is the template name. When it is empty and only one template exists, that template is run.

The workbook left-aligns each column, center-aligns the header, fills that header light green, and filters every column.
Plugin and Port are stored as numbers.
Port cells that are 0 are cleared. Exploit? cells that are No are cleared.
A leading Plugin Output line is removed, along with a blank line under it.
The next line loses its leading white space.
A blank Plugin Output cell is a single space.
Four blank lines in a row become two.
Two blank lines in a row become one.
Fixed and Installed lose the bullet and the leading spaces.
A Windows path bullet is removed.
A spaced E:\\ bullet is removed.
Two spaces before C:\\ are removed.
Four spaces before SOFTWARE are removed.
Two spaces before High Strength are removed.
Two spaces before Install path are removed.
Two spaces before Fixes are removed.
Two spaces before Security End are removed.
Two spaces before Time since are removed.
Two spaces before Potential Vulnerability are removed.
Two spaces before Component are removed.
Two spaces before Missing patch are removed.
The Ubuntu ESM lines are removed.
The Redis INFO request line and the two blank lines under it are removed.
The kernel reboot line is removed.
A line that contains Nessus collected the following is removed.
A line that contains Nessus was able to detect the vulnerability by is removed.
A line that contains the snip marker is removed.
The Ubuntu NOTE line is removed.
The Red Hat subscription line is removed.
The Extended Update Support repository line is removed.
The paid RHEL subscription line is removed.
The Redis Server heading is removed.
A leading space before Response from and Detected Gateway is removed.
Two spaces before Malware are removed.
The End of support label loses its extra spaces.
Two spaces before End of support are removed.
Two spaces before Latest version are removed.
Two spaces before SQL Server are removed.
Four spaces before Remote version are removed.
The Should be label loses its leading spaces and keeps two spaces between the words.
Bullets before mDNS, SOFTWARE, SSLv2, SSLv3, and SYSTEM are removed.
The hostname label is tightened to a single space before the colon.
An empty See Also, CVE, or CVSS V3 Base Score cell is a single space.
A CVSS V3 Base Score of 10.0 becomes 10.
A Low, Medium, or High row that contains SEoL becomes Critical.
Rows named ICMP Timestamp Request Remote Date Disclosure and Ping the remote host are removed.
Rows whose Plugin cell does not start with a number are removed.
Rows are sorted by Plugin Name.
"""

from __future__ import annotations

import csv
import json
import os
import re
import shutil
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

CONFIG = Path.home() / ".discover" / "tenablesc"
DOWNLOADS = Path.home() / "Downloads"
SOURCE = DOWNLOADS / "test.csv"
DEFAULT_PORT = 443
LIST_TIMEOUT = 60
DOWNLOAD_TIMEOUT = 30 * 60
POLL_SECONDS = 2
POLL_LIMIT = 30 * 60
FINISHED = {"completed"}
FAILED = {"error", "stopped"}
DROP_NAMES = {
    "ICMP Timestamp Request Remote Date Disclosure",
    "Ping the remote host",
}
INTEGER = re.compile(r"0|[1-9][0-9]*")
NUMBER_COLUMNS = {"plugin", "plugin id", "port"}
UBUNTU_ESM_LINES = (
    "available in Ubuntu ESM repositories. Access to these package security updates",
    "require an Ubuntu Pro subscription.",
)
REDIS_INFO = "An unauthenticated INFO request to the Redis Server returned the following:"
KERNEL_REBOOT = "This system requires a reboot to begin using the patched kernel level."
NESSUS_COLLECTED = "Nessus collected the following"
NESSUS_DETECT = "Nessus was able to detect the vulnerability by"
SNIP_MARKER = "------------------------------ snip ------------------------------"
UBUNTU_NOTE = re.compile(r"NOTE:\s+This vulnerability check contains fixes that apply to")
RHEL_PACKAGES = "packages only available in the Red Hat Enterprise Linux"
RHEL_EUS = "Extended Update Support repository."
RHEL_SUBSCRIPTION = "Access to this repository requires a paid RHEL subscription."
REDIS_SERVER = "# Server"
REPORT_TYPES = {"arf", "asr", "csv", "lasr", "pdf", "rtf"}
CONTENT_TYPES = {
    "application/pdf": "pdf",
    "text/csv": "csv",
    "text/rtf": "rtf",
    "application/rtf": "rtf",
}
FILENAME = re.compile(r"""filename\*?=(?:UTF-8''|")?([^\";]+)""", re.IGNORECASE)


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
                handle.write("IP=\nACCESS_KEY=\nSECRET_KEY=\nREPORT=\n")
            print()
            print("Created ~/.discover/tenablesc and set the permissions to 600.")
            print("Add your IP address, access key, and secret key to the new config file.")
            print("Then run this script again.")
            print()
            raise SystemExit(1)
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        print(
            "The Security Center config is readable by other users. chmod 600 ~/.discover/tenablesc",
            file=sys.stderr,
        )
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
        print("~/.discover/tenablesc is missing " + listed + ".", file=sys.stderr)
        print(file=sys.stderr)
        raise SystemExit(1)
    return values


def host_and_port(ip: str) -> tuple[str, int]:
    text = re.sub(r"^https?://", "", ip.strip()).rstrip("/")
    if text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
        if not port_text.isdigit() or not host:
            die("Security Center IP port is not a number.")
        return host, int(port_text)
    if not text or "://" in text or "/" in text:
        die("Security Center IP is not usable.")
    return text, DEFAULT_PORT


def api_message(payload: dict) -> str:
    code = payload.get("error_code", 0)
    try:
        code = int(code)
    except (TypeError, ValueError):
        code = 0
    if code == 0:
        return ""
    message = str(payload.get("error_msg") or "").strip().replace("\n", " ")
    if len(message) > 240:
        message = message[:240].rstrip() + "."
    if message and message[-1] not in ".!?":
        message += "."
    return message or f"Security Center returned error {code}."


def explain_body(raw: bytes) -> None:
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        die("Security Center did not return a report file.")
    if not isinstance(payload, dict):
        die("Security Center did not return a report file.")
    message = api_message(payload)
    if message:
        die(f"Security Center returned an error. {message}")
    die("Security Center did not return a report file.")


def sc_open(
    url: str,
    access_key: str,
    secret_key: str,
    method: str = "GET",
    body: dict | None = None,
    timeout: int = LIST_TIMEOUT,
):
    data = None
    headers = {
        "x-apikey": f"accesskey={access_key}; secretkey={secret_key};",
        "Accept": "*/*",
    }
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    # Security Center presents its own certificate.
    context = ssl._create_unverified_context()
    try:
        return urllib.request.urlopen(request, context=context, timeout=timeout)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace").strip().replace("\n", " ")
        if len(detail) > 240:
            detail = detail[:240].rstrip() + "."
        try:
            message = api_message(json.loads(detail))
        except json.JSONDecodeError:
            message = detail
        suffix = f" {message}" if message else ""
        die(f"Security Center returned HTTP {exc.code}.{suffix}")
    except urllib.error.URLError as exc:
        die(f"Could not reach Security Center. {exc.reason}")
    except TimeoutError:
        die("Could not reach Security Center. The connection timed out.")


def sc_json(url: str, access_key: str, secret_key: str, method: str = "GET", failure: str = "") -> dict:
    with sc_open(url, access_key, secret_key, method=method) as response:
        raw = response.read()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        die(failure or "Security Center did not return a report.")
    if not isinstance(payload, dict):
        die(failure or "Security Center did not return a report.")
    message = api_message(payload)
    if message:
        die(f"Security Center returned an error. {message}")
    return payload


def result_rows(payload: dict) -> list[dict]:
    response = payload.get("response")
    if isinstance(response, dict):
        usable = response.get("usable")
        if isinstance(usable, list):
            return [item for item in usable if isinstance(item, dict)]
        if "id" in response:
            return [response]
        nested = response.get("reportResult")
        if isinstance(nested, dict):
            return [nested]
        return []
    if isinstance(response, list):
        return [item for item in response if isinstance(item, dict)]
    return []


def epoch(value: object) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def saved_templates(items: list[dict]) -> list[dict]:
    templated = []
    for item in items:
        schedule = item.get("schedule")
        if isinstance(schedule, dict) and str(schedule.get("type") or "").lower() == "template":
            templated.append(item)
    return templated or items


def choose_template(templates: list[dict], wanted: str) -> dict:
    saved = saved_templates(templates)
    if wanted:
        matches = [
            item for item in saved if str(item.get("name") or "").casefold() == wanted.casefold()
        ]
        if len(matches) == 1:
            return matches[0]
        if not matches:
            die(f"No report template named {wanted} was found.")
        die(f"More than one report template is named {wanted}.")
    if len(saved) == 1:
        return saved[0]
    if not saved:
        die("No Security Center report template was found.")
    names = sorted({str(item.get("name") or "").strip() for item in saved if str(item.get("name") or "").strip()})
    print(file=sys.stderr)
    print("More than one report template is available.", file=sys.stderr)
    print("Set REPORT in ~/.discover/tenablesc to the template name.", file=sys.stderr)
    for name in names:
        print(name, file=sys.stderr)
    print(file=sys.stderr)
    raise SystemExit(1)


def report_result(payload: dict) -> dict:
    rows = result_rows(payload)
    if len(rows) == 1:
        return rows[0]
    die("Security Center did not return a report id.")


def safe_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")
    return cleaned or "tenablesc-report"


def report_suffix(report_type: str, disposition: str, content_type: str) -> str:
    match = FILENAME.search(disposition or "")
    if match is not None:
        filename = urllib.parse.unquote(match.group(1).strip().strip('"'))
        suffix = Path(filename).suffix.lower().lstrip(".")
        if suffix in REPORT_TYPES:
            return suffix
    kind = str(report_type or "").strip().lower()
    if kind in REPORT_TYPES:
        return kind
    mime = str(content_type or "").split(";", 1)[0].strip().lower()
    return CONTENT_TYPES.get(mime, "bin")


def download_report(
    url: str,
    access_key: str,
    secret_key: str,
    dest: Path,
) -> tuple[str, str]:
    with sc_open(
        url,
        access_key,
        secret_key,
        method="POST",
        timeout=DOWNLOAD_TIMEOUT,
    ) as response:
        disposition = response.headers.get("Content-Disposition", "")
        content_type = response.headers.get("Content-Type", "")
        fd = os.open(str(dest), os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            first = response.read(65536)
            if not first:
                die("Security Center returned an empty report file.")
            stripped = first.lstrip()
            if stripped.startswith(b"{") or stripped.startswith(b"["):
                rest = first + response.read()
                explain_body(rest)
            os.write(fd, first)
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                os.write(fd, chunk)
        finally:
            os.close(fd)
    return disposition, content_type


def clean_plugin_output(value: str) -> str:
    lines = value.splitlines()
    if lines and lines[0].lstrip().startswith("Plugin Output:"):
        del lines[0]
    while lines and not lines[0].strip():
        del lines[0]
    if lines:
        lines[0] = lines[0].lstrip()
    collapsed = []
    index = 0
    while index < len(lines):
        if lines[index].strip():
            collapsed.append(lines[index])
            index += 1
            continue
        end = index
        while end < len(lines) and not lines[end].strip():
            end += 1
        count = end - index
        if count == 4:
            collapsed.extend(["", ""])
        elif count == 2:
            collapsed.append("")
        else:
            collapsed.extend(lines[index:end])
        index = end
    return "\n".join(collapsed)


def column_index(header: list[str], name: str) -> int | None:
    wanted = name.casefold()
    for index, label in enumerate(header):
        if label.strip().casefold() == wanted:
            return index
    return None


def shape_rows(rows: list[list[str]]) -> tuple[list[list[str]], int]:
    if not rows:
        die("test.csv was empty.")
    header = rows[0]
    plugin = column_index(header, "Plugin")
    port = column_index(header, "Port")
    exploit = column_index(header, "Exploit?")
    plugin_name = column_index(header, "Plugin Name")
    plugin_output = column_index(header, "Plugin Output")
    see_also = column_index(header, "See Also")
    cve = column_index(header, "CVE")
    cvss = column_index(header, "CVSS V3 Base Score")
    severity = column_index(header, "Severity")
    missing = [
        label
        for label, index in (
            ("Plugin", plugin),
            ("Port", port),
            ("Exploit?", exploit),
            ("Plugin Name", plugin_name),
            ("Plugin Output", plugin_output),
            ("See Also", see_also),
            ("CVE", cve),
            ("CVSS V3 Base Score", cvss),
            ("Severity", severity),
        )
        if index is None
    ]
    if missing:
        if len(missing) == 2:
            listed = f"{missing[0]} and {missing[1]}"
        else:
            listed = ", ".join(missing)
        die("test.csv is missing " + listed + ".")
    width = len(header)
    kept = []
    for row in rows[1:]:
        if len(row) < width:
            row = row + [""] * (width - len(row))
        else:
            row = row[:width]
        if not row[plugin].lstrip()[:1].isdigit():
            continue
        if row[plugin_name] in DROP_NAMES:
            continue
        if row[port].strip() == "0":
            row[port] = ""
        if row[exploit].strip() == "No":
            row[exploit] = ""
        output = clean_plugin_output(row[plugin_output])
        output = "\n".join(
            line
            for line in output.splitlines()
            if KERNEL_REBOOT not in line
            and NESSUS_COLLECTED not in line
            and NESSUS_DETECT not in line
            and SNIP_MARKER not in line
            and RHEL_PACKAGES not in line
            and RHEL_EUS not in line
            and RHEL_SUBSCRIPTION not in line
            and line.strip() != REDIS_SERVER
            and not UBUNTU_NOTE.search(line)
            and not any(marker in line for marker in UBUNTU_ESM_LINES)
        ).lstrip("\n")
        lines = output.splitlines()
        kept_lines = []
        index = 0
        while index < len(lines):
            if lines[index].strip() == REDIS_INFO:
                index += 1
                blank = 0
                while blank < 2 and index < len(lines) and not lines[index].strip():
                    index += 1
                    blank += 1
                continue
            kept_lines.append(lines[index])
            index += 1
        output = "\n".join(kept_lines).lstrip("\n")
        output = output.replace("  - Fixed", "Fixed").replace("  - Installed", "Installed")
        for old, new in (
            (" Detected Gateway", "Detected Gateway"),
            (" Response from", "Response from"),
            ("  Fixed", "Fixed"),
            ("  Fixes", "Fixes"),
            ("  Security End", "Security End"),
            ("  Time since", "Time since"),
            ("  Potential Vulnerability", "Potential Vulnerability"),
            ("  Installed", "Installed"),
            ("  Malware", "Malware"),
            ("  End of  support", "End of support"),
            ("  End of support", "End of support"),
            ("  Latest version", "Latest version"),
            ("  SQL Server", "SQL Server"),
            ("    Remote version", "Remote version"),
            ("    Should be", "Should  be"),
            ("  Path", "Path"),
            ("  Install path", "Install path"),
            ("  Required", "Required"),
            ("  RP", "RP"),
            ("  Version", "Version"),
            ("  - SYSTEM", "SYSTEM"),
            ("- C:\\", "C:\\"),
            ("  C:\\", "C:\\"),
            ("  - E:\\", "E:\\"),
            ("  High Strength", "High Strength"),
            ("  Component", "Component"),
            ("  Missing patch", "Missing patch"),
            ("- Installed", "Installed"),
            ("- mDNS", "mDNS"),
            ("- SOFTWARE", "SOFTWARE"),
            ("    SOFTWARE", "SOFTWARE"),
            ("- SSLv2", "SSLv2"),
            ("- SSLv3", "SSLv3"),
            ("- SYSTEM", "SYSTEM"),
            ("hostname       :", "hostname :"),
        ):
            output = output.replace(old, new)
        row[plugin_output] = output if output.strip() else " "
        for index in (see_also, cve, cvss):
            if not row[index].strip():
                row[index] = " "
        if row[cvss].strip() == "10.0":
            row[cvss] = "10"
        if "SEoL" in "".join(row) and row[severity].strip().casefold() in {"low", "medium", "high"}:
            row[severity] = "Critical"
        kept.append(row)
    kept.sort(key=lambda item: item[plugin_name].casefold())
    return [header] + kept, plugin_name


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


def write_workbook(rows: list[list[str]], xlsx_path: Path, plugin_name: int) -> None:
    header = rows[0]
    numbers = {
        index
        for index, label in enumerate(header)
        if label.strip().casefold() in NUMBER_COLUMNS
    }
    sheet: list[str] = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
    ]
    if numbers:
        sheet.append("<cols>")
        for index in sorted(numbers):
            column = index + 1
            sheet.append(f'<col min="{column}" max="{column}" width="10" customWidth="1" style="2"/>')
        sheet.append("</cols>")
    sheet.append("<sheetData>")
    for row_number, row in enumerate(rows, start=1):
        cells: list[str] = []
        for index, value in enumerate(row):
            ref = f"{column_letter(index + 1)}{row_number}"
            if row_number == 1:
                style = "1"
            elif index in numbers:
                style = "2"
            else:
                style = "0"
            if row_number > 1 and index in numbers and INTEGER.fullmatch(value.strip()):
                cells.append(f'<c r="{ref}" s="{style}" t="n"><v>{value.strip()}</v></c>')
                continue
            if value == "":
                cells.append(f'<c r="{ref}" s="{style}"/>')
                continue
            space = ""
            if value[:1].isspace() or value[-1:].isspace() or "\n" in value or "\r" in value:
                space = ' xml:space="preserve"'
            cells.append(
                f'<c r="{ref}" s="{style}" t="inlineStr"><is><t{space}>{xml_text(value)}</t></is></c>'
            )
        sheet.append(f'<row r="{row_number}">{"".join(cells)}</row>')
    last_column = column_letter(len(header))
    last_row = len(rows)
    sheet.append("</sheetData>")
    sheet.append(f'<autoFilter ref="A1:{last_column}{last_row}"/>')
    if last_row > 1:
        name_column = column_letter(plugin_name + 1)
        sheet.append(f'<sortState ref="A2:{last_column}{last_row}">')
        sheet.append(f'<sortCondition ref="{name_column}2:{name_column}{last_row}"/>')
        sheet.append("</sortState>")
    sheet.append("</worksheet>")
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
        "xl/workbook.xml": """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="test" sheetId="1" r:id="rId1"/></sheets>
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
<fonts count="1"><font><sz val="10"/><name val="Arial"/><family val="2"/></font></fonts>
<fills count="3">
<fill><patternFill patternType="none"/></fill>
<fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF92D050"/></patternFill></fill>
</fills>
<borders count="1"><border/></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="3">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" applyFont="1" applyAlignment="1"><alignment horizontal="left"/></xf>
<xf numFmtId="0" fontId="0" fillId="2" borderId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center"/></xf>
<xf numFmtId="1" fontId="0" fillId="0" borderId="0" applyFont="1" applyNumberFormat="1" applyAlignment="1"><alignment horizontal="left"/></xf>
</cellXfs>
</styleSheet>
""",
        "xl/worksheets/sheet1.xml": "\n".join(sheet),
    }
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, payload in parts.items():
            archive.writestr(name, payload)


def format_workbook(path: Path = SOURCE) -> Path:
    if not path.is_file():
        die(f"{path} was not found.")
    with path.open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.reader(handle))
    shaped, plugin_name = shape_rows(rows)
    workbook = path.with_suffix(".xlsx")
    write_workbook(shaped, workbook, plugin_name)
    workbook.chmod(0o644)
    return workbook


def main() -> None:
    config = load_config(CONFIG)
    host, port = host_and_port(config["IP"])
    base = f"https://{host}:{port}"
    access_key = config["ACCESS_KEY"]
    secret_key = config["SECRET_KEY"]
    wanted = config.get("REPORT", "").strip()
    query = urllib.parse.urlencode(
        {"fields": "id,name,type,modifiedTime,schedule", "filter": "usable"}
    )
    payload = sc_json(
        f"{base}/rest/reportDefinition?{query}",
        access_key,
        secret_key,
        failure="Security Center did not return a report template list.",
    )
    print()
    print("[*] Connected to Tenable Security Center.")
    template = choose_template(result_rows(payload), wanted)
    template_id = str(template.get("id") or "").strip()
    if not template_id.isdigit():
        die("Security Center returned a report template id that is not a number.")
    name = str(template.get("name") or f"report-{template_id}")
    print(f"[*] Running {name}.")

    launched = sc_json(
        f"{base}/rest/reportDefinition/{template_id}/launch",
        access_key,
        secret_key,
        method="POST",
        failure="Security Center did not return a report id.",
    )
    result = report_result(launched)
    result_id = str(result.get("id") or "").strip()
    if not result_id.isdigit():
        die("Security Center returned a report id that is not a number.")

    deadline = time.time() + POLL_LIMIT
    while True:
        status_payload = sc_json(
            f"{base}/rest/report/{result_id}?fields=id,name,status,type,finishTime,errorDetails",
            access_key,
            secret_key,
            failure="Security Center did not return a report status.",
        )
        result = report_result(status_payload)
        status = str(result.get("status") or "").strip().lower()
        if status in FINISHED:
            break
        if status in FAILED:
            detail = str(result.get("errorDetails") or "").strip().replace("\n", " ")
            if len(detail) > 240:
                detail = detail[:240].rstrip() + "."
            if detail and detail[-1] not in ".!?":
                detail += "."
            suffix = f" {detail}" if detail else ""
            die(f"Security Center could not build the report.{suffix}")
        if time.time() >= deadline:
            die("The report did not finish.")
        time.sleep(POLL_SECONDS)

    stamp = epoch(result.get("finishTime"))
    if stamp <= 0:
        stamp = int(time.time())
    when = datetime.fromtimestamp(stamp).strftime("%Y%m%d-%H%M")
    print("[*] Downloading report.")
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    fd, raw_name = tempfile.mkstemp(prefix=".tenablesc-", suffix=".download", dir=DOWNLOADS)
    os.close(fd)
    raw_path = Path(raw_name)
    os.chmod(raw_path, 0o600)
    try:
        disposition, content_type = download_report(
            f"{base}/rest/report/{result_id}/download",
            access_key,
            secret_key,
            raw_path,
        )
        suffix = report_suffix(str(result.get("type") or template.get("type") or ""), disposition, content_type)
        dest = DOWNLOADS / f"{safe_name(name)}-{when}.{suffix}"
        os.replace(raw_path, dest)
    except BaseException:
        raw_path.unlink(missing_ok=True)
        raise
    dest.chmod(0o644)
    if dest.suffix.lower() == ".csv":
        print("[*] Modifying report.")
        workbook = format_workbook(dest)
        dest.unlink()
        saved = workbook
    else:
        saved = dest
    print(f"[*] Report saved to ~/{saved.relative_to(Path.home())}.")
    print()
    cache = Path(__file__).resolve().parent / "__pycache__"
    if cache.is_dir():
        shutil.rmtree(cache)


if __name__ == "__main__":
    main()
