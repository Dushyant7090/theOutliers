from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
import re
from datetime import UTC, datetime
from uuid import uuid4


MAX_EML_BYTES = 5 * 1024 * 1024  # 5 MiB limit for uploaded .eml files
MAX_TEXT_BYTES = 512 * 1024
URL_REGEX = re.compile(r"https?://[^\s<>()\"'\]]+", re.IGNORECASE)
MARKDOWN_LINK_REGEX = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", re.IGNORECASE)


class _AnchorTextExtractor(HTMLParser):
    """Safely extracts visible text and anchor (text, href) pairs without executing HTML."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text_parts = []
        self.anchors = []
        self._in_anchor = False
        self._href = ""
        self._anchor_text = []
        self._skip = False

    def handle_starttag(self, tag, attrs):
        tag_l = tag.lower()
        if tag_l in {"script", "style"}:
            self._skip = True
        elif tag_l == "a":
            attr_map = dict(attrs)
            self._in_anchor = True
            self._href = (attr_map.get("href") or "").strip()
            self._anchor_text = []

    def handle_endtag(self, tag):
        tag_l = tag.lower()
        if tag_l in {"script", "style"}:
            self._skip = False
        elif tag_l == "a" and self._in_anchor:
            display = "".join(self._anchor_text).strip()
            if self._href:
                self.anchors.append((display, self._href))
            self._in_anchor = False
            self._href = ""
            self._anchor_text = []

    def handle_data(self, data):
        if self._skip:
            return
        self.text_parts.append(data)
        if self._in_anchor:
            self._anchor_text.append(data)


def extract_links_and_safe_text(body: str, html_body: str = "") -> tuple[str, list[str], list[tuple[str, str]]]:
    """Return (safe_plain_text, urls, anchor_pairs) without rendering or fetching HTML."""
    anchors: list[tuple[str, str]] = []
    plain = body or ""
    if html_body:
        parser = _AnchorTextExtractor()
        parser.feed(html_body)
        parser.close()
        anchors.extend(parser.anchors)
        if not plain.strip():
            plain = " ".join(" ".join(parser.text_parts).split())

    for display, target in MARKDOWN_LINK_REGEX.findall(plain):
        anchors.append((display.strip(), target.strip()))

    if "<a " in plain.lower():
        parser = _AnchorTextExtractor()
        parser.feed(plain)
        parser.close()
        anchors.extend(parser.anchors)

    urls = []
    seen = set()
    for _, target in anchors:
        if target.lower().startswith(("http://", "https://")) and target not in seen:
            seen.add(target)
            urls.append(target)
    for match in URL_REGEX.findall(plain):
        cleaned = match.rstrip(".,;:!?")
        if cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return plain, urls, anchors


def _parse_address(raw_value: str) -> tuple[str, str]:
    if not raw_value:
        return "", ""
    addresses = getaddresses([raw_value])
    if not addresses:
        return "", raw_value.strip().lower()
    name, addr = addresses[0]
    return name.strip(), addr.strip().lower()


def _parse_auth_results(headers: list[str]) -> tuple[str, str, str]:
    spf, dkim, dmarc = "none", "none", "none"
    joined = " ; ".join(headers).lower()
    for key, current in (("spf", spf), ("dkim", dkim), ("dmarc", dmarc)):
        match = re.search(rf"\b{key}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", joined)
        if match:
            val = match.group(1)
            mapped = "fail" if val in {"temperror", "permerror"} else val
            if key == "spf":
                spf = mapped
            elif key == "dkim":
                dkim = mapped
            else:
                dmarc = mapped
    return spf, dkim, dmarc


def parse_eml_bytes(raw_bytes: bytes) -> dict:
    """Safely parse an uploaded .eml file using Python's standard email library."""
    if not raw_bytes:
        raise ValueError("Uploaded .eml file is empty.")
    if len(raw_bytes) > MAX_EML_BYTES:
        raise ValueError(f"Uploaded .eml file exceeds the {MAX_EML_BYTES // (1024 * 1024)} MiB size limit.")

    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    sender_name, sender_email = _parse_address(str(msg.get("From", "")))
    _, recipient_email = _parse_address(str(msg.get("To", "")))
    _, reply_to = _parse_address(str(msg.get("Reply-To", "")))
    if not sender_email and not str(msg.get("Subject", "")).strip():
        raise ValueError("Could not extract valid email headers from the uploaded .eml file.")

    date_hdr = msg.get("Date")
    when = datetime.now(UTC)
    if date_hdr:
        try:
            parsed_dt = parsedate_to_datetime(str(date_hdr))
            when = parsed_dt.astimezone(UTC) if parsed_dt.tzinfo else parsed_dt.replace(tzinfo=UTC)
        except (TypeError, ValueError):
            pass

    text_parts = []
    html_parts = []
    att_names = []
    att_types = []
    att_sizes = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            ctype = (part.get_content_type() or "application/octet-stream").lower()
            payload = part.get_payload(decode=True) or b""
            if filename or disp == "attachment":
                fname = (filename or "unnamed_attachment").strip()
                ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ctype.split("/")[-1]
                att_names.append(fname)
                att_types.append(ext)
                att_sizes.append(len(payload))
            elif ctype == "text/plain":
                try:
                    text_parts.append(part.get_content())
                except (LookupError, UnicodeDecodeError):
                    text_parts.append(payload.decode("utf-8", errors="replace"))
            elif ctype == "text/html":
                try:
                    html_parts.append(part.get_content())
                except (LookupError, UnicodeDecodeError):
                    html_parts.append(payload.decode("utf-8", errors="replace"))
    else:
        ctype = (msg.get_content_type() or "text/plain").lower()
        payload = msg.get_payload(decode=True) or b""
        try:
            content = msg.get_content() if isinstance(msg.get_content(), str) else payload.decode("utf-8", errors="replace")
        except (LookupError, UnicodeDecodeError, AttributeError):
            content = payload.decode("utf-8", errors="replace")
        if ctype == "text/html":
            html_parts.append(content)
        else:
            text_parts.append(content)

    body_text, urls, _ = extract_links_and_safe_text("\n".join(text_parts), "\n".join(html_parts))
    auth_headers = [str(h) for h in msg.get_all("Authentication-Results", [])]
    spf, dkim, dmarc = _parse_auth_results(auth_headers)

    return {
        "message_id": str(msg.get("Message-ID") or f"manual-{uuid4()}").strip("<> "),
        "timestamp": when.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "sender_name": sender_name,
        "sender_email": sender_email,
        "recipient_email": recipient_email,
        "employee_id": "",
        "direction": "inbound",
        "reply_to": reply_to or sender_email,
        "subject": str(msg.get("Subject", "")).strip(),
        "body": body_text.strip(),
        "urls": urls,
        "attachment_names": att_names,
        "attachment_types": att_types,
        "attachment_sizes": att_sizes,
        "spf_result": spf,
        "dkim_result": dkim,
        "dmarc_result": dmarc,
        "auth_source": "parsed_header_unverified" if auth_headers else "missing",
    }


def parse_manual_submission(payload: dict) -> dict:
    """Validate and normalize a manually pasted email submission into the canonical email record."""
    if not isinstance(payload, dict):
        raise ValueError("Provide an email JSON object.")
    raw_text = str(payload.get("raw_text") or "")
    if len(raw_text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError("Submitted email content exceeds the 512 KiB text limit.")

    subject = str(payload.get("subject") or "").strip()
    body = str(payload.get("body") or "").strip()
    sender_name = str(payload.get("sender_name") or "").strip()
    sender_email = str(payload.get("sender_email") or "").strip().lower()
    recipient_email = str(payload.get("recipient_email") or "").strip().lower()
    reply_to = str(payload.get("reply_to") or "").strip().lower()
    spf = str(payload.get("spf_result") or "none").strip().lower()
    dkim = str(payload.get("dkim_result") or "none").strip().lower()
    dmarc = str(payload.get("dmarc_result") or "none").strip().lower()

    # Allow pasting raw RFC-style text headers + body into raw_text.
    if raw_text and not body and not subject:
        parsed = parse_eml_bytes(raw_text.encode("utf-8"))
        if sender_name:
            parsed["sender_name"] = sender_name
        if sender_email:
            parsed["sender_email"] = sender_email
        if recipient_email:
            parsed["recipient_email"] = recipient_email
        if reply_to:
            parsed["reply_to"] = reply_to
        if payload.get("spf_result"):
            parsed["spf_result"] = spf
        if payload.get("dkim_result"):
            parsed["dkim_result"] = dkim
        if payload.get("dmarc_result"):
            parsed["dmarc_result"] = dmarc
        return parsed

    if not any((subject, body, sender_email)):
        raise ValueError("Provide at least a sender address, subject, or body to analyze.")

    valid_auth = {"pass", "fail", "softfail", "neutral", "none"}
    if spf not in valid_auth or dkim not in valid_auth or dmarc not in valid_auth:
        raise ValueError("Authentication results must be pass, fail, softfail, neutral, or none.")

    plain_body, extracted_urls, _ = extract_links_and_safe_text(body)
    extra_urls = payload.get("urls") or []
    if isinstance(extra_urls, str):
        extra_urls = [u.strip() for u in re.split(r"[\s,]+", extra_urls) if u.strip()]
    urls = list(dict.fromkeys([*extracted_urls, *[str(u).strip() for u in extra_urls if str(u).strip()]]))

    raw_atts = payload.get("attachment_names") or []
    if isinstance(raw_atts, str):
        att_names = [item.strip() for item in raw_atts.split(",") if item.strip()]
    elif isinstance(raw_atts, list):
        att_names = [str(item).strip() for item in raw_atts if str(item).strip()]
    else:
        att_names = []
    att_types = [name.rsplit(".", 1)[-1].lower() if "." in name else "unknown" for name in att_names]
    att_sizes = [0 for _ in att_names]

    return {
        "message_id": f"manual-{uuid4()}",
        "timestamp": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "sender_name": sender_name,
        "sender_email": sender_email,
        "recipient_email": recipient_email,
        "employee_id": "",
        "direction": "inbound",
        "reply_to": reply_to or sender_email,
        "subject": subject,
        "body": plain_body,
        "urls": urls,
        "attachment_names": att_names,
        "attachment_types": att_types,
        "attachment_sizes": att_sizes,
        "spf_result": spf,
        "dkim_result": dkim,
        "dmarc_result": dmarc,
        "auth_source": "manual_input_unverified" if any(v != "none" for v in (spf, dkim, dmarc)) else "missing",
    }
