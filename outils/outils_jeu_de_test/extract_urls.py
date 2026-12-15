import sys, re, csv, html, email, pathlib
from email import policy

URL_RE = re.compile(r'https?://[^\s"\'<>)\]]+', re.I)
rows, seen = [], set()

for f in sorted(pathlib.Path(sys.argv[1]).rglob("*.eml")):
    mail = email.message_from_bytes(f.read_bytes(), policy=policy.default)
    for part in mail.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                text = html.unescape(part.get_content())
            except Exception:
                continue
            for url in URL_RE.findall(text):
                url = url.rstrip(".,;")
                if (url, f.name) not in seen:
                    seen.add((url, f.name))
                    rows.append([url, f.name])

with open("urls.csv", "w", newline="", encoding="utf-8") as out:
    w = csv.writer(out)
    w.writerow(["url", "mail_source"])
    w.writerows(rows)

print(len({r[0] for r in rows}), "URL uniques dans", len({r[1] for r in rows}), "mails -> urls.csv")
