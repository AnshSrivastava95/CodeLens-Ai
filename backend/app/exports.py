"""CSV and PDF report exports."""
import csv
import io
from xml.sax.saxutils import escape


def _cell(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s  # spreadsheet formula injection


FIELDS = ["finding_id", "severity", "cwe_id", "title", "confidence", "detection_source", "file_path", "start_line", "end_line", "rule_id", "description"]


def to_csv(report):
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(FIELDS)
    for f in report["findings"]:
        w.writerow([_cell(f[k]) for k in FIELDS])
    return out.getvalue()


def to_pdf(report):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer
    st, buf = getSampleStyleSheet(), io.BytesIO()
    p = lambda t, s="BodyText": Paragraph(escape(str(t)), st[s])
    scan = report["scan"]
    el = [p("CodeLens X security report", "Title"), p(f"{scan['name']} - {scan['created_at']}"),
          p(f"Score {scan['score']}/100, {len(report['findings'])} findings, {scan['lines']} lines"), p(report["disclaimer"]), Spacer(1, 10)]
    for w in scan["warnings"]:
        el.append(p(f"Note: {w}"))
    for f in report["findings"]:
        el += [p(f"[{f['severity'].upper()}] {f['title']}", "Heading3"),
               p(f"{f['cwe_id'] or 'No CWE assigned'} | {f['file_path']}:{f['start_line']} | {f['detection_source']} | confidence {f['confidence']:.2f} ({f['confidence_kind']})"),
               p(f["description"])]
        code = "\n".join(line[:95] for line in f["code_snippet"].splitlines()[:25])
        el.append(Preformatted(code, st["Code"]))
        r = f["remediation"]
        if r["safer_alternative"]:
            el += [p(f"Suggestion: {r['explanation']} {r['notice']}"), Preformatted(r["safer_alternative"], st["Code"])]
        el.append(Spacer(1, 8))
    SimpleDocTemplate(buf, pagesize=A4, title="CodeLens X report").build(el)
    return buf.getvalue()
