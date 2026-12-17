from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
import re


MAX_BYTES = 2 * 1024 * 1024
MAX_TEXT = 120_000
URL = re.compile(r"https?://[^\s<>'\"\]\u0000-\u001f]+", re.I)
FIELDS = ("sender_name", "sender", "recipient", "subject", "body", "reply_to", "headers")


class TextHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text = []
        self.links = []
        self.anchor = None
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "template", "head"}:
            self.hidden += 1
        if self.hidden:
            return
        if tag == "a":
            self.anchor = (dict(attrs).get("href") or "", [])
        if tag in {"p", "div", "br", "tr", "li"}:
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in {"script", "style", "template", "head"} and self.hidden:
            self.hidden -= 1
        if not self.hidden and tag == "a" and self.anchor:
            target, label = self.anchor
            if target.lower().startswith(("http://", "https://")):
                self.links.append((target, "".join(label).strip()))
            self.anchor = None

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)
            if self.anchor:
                self.anchor[1].append(data)


def text_links(text):
    return [(match.rstrip(".,);"), "") for match in URL.findall(text)]


def extract_parts(message):
    plain, html, attachments, links = [], [], [], []

    def visit(part, depth):
        if depth > 24:
            raise ValueError("The MIME message is nested too deeply.")
        name = part.get_filename()
        media = part.get_content_type()
        attachment = name is not None or part.get_content_disposition() == "attachment" or part.get_content_maintype() == "message"
        if attachment:
            payload = part.get_payload()
            size = None
            if isinstance(payload, str):
                # Compute base64 size from the encoded text without decoding attachment contents.
                encoding = str(part.get("Content-Transfer-Encoding", "")).lower()
                if encoding == "base64":
                    encoded = "".join(payload.split())
                    size = len(encoded) * 3 // 4 - len(encoded) + len(encoded.rstrip("="))
                elif encoding in {"", "7bit", "8bit", "binary"}:
                    size = len(payload.encode("utf-8", errors="replace"))
            attachments.append({"name": (name or "(unnamed)")[:512], "mime": media, "size": size})
            return
        if part.is_multipart():
            for child in part.iter_parts():
                visit(child, depth + 1)
        elif media in {"text/plain", "text/html"}:
            try:
                content = part.get_content()
            except (LookupError, UnicodeError, ValueError):
                content = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
            if media == "text/html":
                parser = TextHTML()
                parser.feed(content[:MAX_TEXT])
                parser.close()
                html.append("".join(parser.text))
                links.extend(parser.links)
            else:
                plain.append(content)

    visit(message, 0)
    return "\n".join(plain or html), attachments[:100], links


def checked_fields(payload):
    data = {}
    for field in FIELDS:
        value = payload.get(field, "")
        limit = MAX_TEXT if field == "body" else 32_000 if field == "headers" else 2_000
        if not isinstance(value, str) or len(value) > limit:
            raise ValueError(f"{field} must be text of at most {limit:,} characters.")
        data[field] = value.strip()
    return data


def parse_email(raw=None, *, fields=None):
    if raw is None:
        data = checked_fields(fields or {})
        headers = data.pop("headers")
        source = headers.encode("utf-8")
        message = BytesParser(policy=policy.default).parsebytes(source, headersonly=True)
        body, attachments, links = data["body"], [], []
    else:
        if not isinstance(raw, bytes) or not raw.strip() or len(raw) > MAX_BYTES:
            raise ValueError("Provide a nonempty original email up to 2 MiB.")
        try:
            message = BytesParser(policy=policy.default).parsebytes(raw)
            body, attachments, links = extract_parts(message)
        except (RecursionError, UnicodeError) as error:
            raise ValueError("The MIME message could not be safely parsed.") from error
        data = {field: "" for field in FIELDS if field not in {"headers", "body"}}
    for key, header in (("sender", "From"), ("recipient", "To"), ("reply_to", "Reply-To")):
        parsed = message.get(header)
        try:
            addresses = getattr(parsed, "addresses", ())
        except (ValueError, IndexError):
            addresses = ()
        if addresses:
            data[key] = data[key] or addresses[0].addr_spec
            if key == "sender":
                data["sender_name"] = data["sender_name"] or addresses[0].display_name
    data.update(
        subject=(data["subject"] or str(message.get("Subject") or ""))[:2000], body=body[:MAX_TEXT],
        date=str(message.get("Date") or "")[:2000], message_id=str(message.get("Message-ID") or "")[:2000],
        return_path=str(message.get("Return-Path") or "")[:2000].strip("<>"),
        received=[str(item)[:2000] for item in message.get_all("Received", [])[:30]],
        authentication_headers=[str(item)[:4000] for item in message.get_all("Authentication-Results", [])[:20]],
        received_spf=[str(item)[:4000] for item in message.get_all("Received-SPF", [])[:20]],
        attachments=attachments,
        links=[{"url": url[:2048], "label": label[:300]} for url, label in
               list(dict.fromkeys(links + text_links(body[:MAX_TEXT])))[:100]],
    )
    if not data["subject"].strip() and not data["body"].strip() and not (data["sender"] or attachments or links):
        raise ValueError("Enter a subject or body, or provide an email with readable metadata.")
    return data
