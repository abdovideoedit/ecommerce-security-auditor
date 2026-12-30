"""JSON, HTML and PDF rendering of a report document.

The HTML file is self-contained (inline CSS, no external requests) and handles Arabic RTL.
The PDF embeds the bundled Amiri font and shapes Arabic with uharfbuzz through fpdf2, so
Arabic text is real text in the PDF, not a picture and not disconnected letters.
"""
from __future__ import annotations

import html
import json
from pathlib import Path

FONT_PATH = Path(__file__).parent / "assets" / "Amiri-Regular.ttf"

LABELS = {
    "ar": {
        "title": "تقرير تقييم أمني",
        "project": "المشروع",
        "scope": "نطاق التصريح",
        "scan": "الفحص",
        "scanner": "الأداة",
        "target": "الهدف",
        "finished": "انتهى في",
        "status": "الحالة",
        "summary": "الملخص",
        "findings": "النتائج",
        "severity": "الخطورة",
        "confidence": "الثقة",
        "category": "التصنيف",
        "remediation": "الإصلاح",
        "evidence": "الدليل",
        "analysis": "التحليل",
        "comparison": "المقارنة مع الفحص السابق",
        "new": "جديد",
        "resolved": "انتهى",
        "still_open": "ما زال قائماً",
        "limitations": "الحدود",
        "none": "لا يوجد",
        "generated": "أُنشئ في",
    },
    "en": {
        "title": "Security assessment report",
        "project": "Project",
        "scope": "Authorisation scope",
        "scan": "Assessment",
        "scanner": "Scanner",
        "target": "Target",
        "finished": "Finished",
        "status": "Status",
        "summary": "Summary",
        "findings": "Findings",
        "severity": "Severity",
        "confidence": "Confidence",
        "category": "Category",
        "remediation": "Remediation",
        "evidence": "Evidence",
        "analysis": "Analysis",
        "comparison": "Comparison with the previous assessment",
        "new": "New",
        "resolved": "Resolved",
        "still_open": "Still open",
        "limitations": "Limitations",
        "none": "None",
        "generated": "Generated",
    },
}


def render_json(report: dict) -> bytes:
    return json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")


def render_html(report: dict) -> bytes:
    lang = report["meta"]["language"]
    t = LABELS[lang]
    rtl = lang == "ar"
    e = html.escape

    findings = report["findings"]
    rows = "".join(
        f"""<tr>
  <td class="sev sev-{e(f['severity'])}">{e(f['severity'])}</td>
  <td><strong>{e(f['title'])}</strong><div class="muted">{e(f['asset'])}</div>
      <div class="muted">{e(f['owasp_category'])} · {f['confidence']}/100</div>
      <div class="fix">{e(f['remediation'])}</div>
      <div class="evidence"><code>{e(f['evidence'][:600])}</code></div></td>
</tr>"""
        for f in findings
    ) or f"<tr><td colspan='2' class='muted'>{e(t['none'])}</td></tr>"

    scopes = "".join(
        f"<li><strong>{e(a['status'])}</strong> · {e(', '.join(a['hostnames']))} · {e(a['expires_at'][:10])} · {e(a['evidence_ref'])}</li>"
        for a in report["authorizations"]
    ) or f"<li class='muted'>{e(t['none'])}</li>"

    scan = report["scan"] or {}
    comparison = report["comparison"]
    if comparison.get("available"):
        compare_html = (
            f"<p>{t['new']}: {len(comparison['new'])} · {t['resolved']}: {len(comparison['resolved'])} · "
            f"{t['still_open']}: {len(comparison['still_open'])}</p>"
        )
    else:
        compare_html = f"<p class='muted'>{e(comparison.get('reason', ''))}</p>"

    analysis = report["analysis"]
    analysis_html = ""
    if analysis:
        analysis_html = f"""<section><h2>{e(t['analysis'])}</h2>
        <p class="muted">{e(analysis['source'])}{(' · ' + e(analysis['model'])) if analysis.get('model') else ''}</p>
        <p>{e(analysis['executive_summary'])}</p></section>"""

    body = f"""<!doctype html>
<html lang="{lang}" dir="{'rtl' if rtl else 'ltr'}">
<head><meta charset="utf-8"><title>{e(t['title'])} - {e(report['project']['name'])}</title>
<style>
body{{font-family:'Segoe UI',Tahoma,system-ui,sans-serif;background:#fff;color:#111;margin:0;padding:32px;line-height:1.6}}
h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:16px;margin:24px 0 8px;border-bottom:1px solid #ddd;padding-bottom:4px}}
.muted{{color:#666;font-size:12px}} table{{width:100%;border-collapse:collapse;margin-top:8px}}
td,th{{border-bottom:1px solid #e5e5e5;padding:8px;vertical-align:top;font-size:13px;text-align:start}}
.sev{{font-weight:600;white-space:nowrap}} .sev-critical,.sev-high{{color:#b42318}}
.sev-medium{{color:#b54708}} .sev-low{{color:#0f7b6c}} .sev-informational{{color:#555}}
.fix{{margin-top:4px}} .evidence code{{font-size:11px;color:#444;white-space:pre-wrap;word-break:break-word}}
header{{border-bottom:2px solid #003b8e;padding-bottom:12px;margin-bottom:16px}}
</style></head><body>
<header><h1>{e(t['title'])}</h1>
<div class="muted">{e(report['project']['name'])} · {e(t['generated'])} {e(report['meta']['generated_at'][:19])} · v{e(report['meta']['version'])}</div></header>
<section><h2>{e(t['scope'])}</h2><ul>{scopes}</ul></section>
<section><h2>{e(t['scan'])}</h2>
<p>{e(t['scanner'])}: {e(str(scan.get('scanner','')))} {e(str(scan.get('scanner_version') or ''))}<br>
{e(t['target'])}: {e(str(scan.get('target','')))}<br>
{e(t['status'])}: {e(str(scan.get('status','')))} · {e(t['finished'])}: {e(str(scan.get('finished_at') or ''))}</p></section>
<section><h2>{e(t['summary'])}</h2><p>{e(t['findings'])}: {report['summary']['findings']} · {e(json.dumps(report['summary']['by_severity'], ensure_ascii=False))}</p></section>
{analysis_html}
<section><h2>{e(t['findings'])}</h2><table><tbody>{rows}</tbody></table></section>
<section><h2>{e(t['comparison'])}</h2>{compare_html}</section>
<section><h2>{e(t['limitations'])}</h2><ul>{''.join(f'<li>{e(x)}</li>' for x in report['limitations'])}</ul></section>
</body></html>"""
    return body.encode("utf-8")


PDF_REPLACEMENTS = {"\u00b7": " - ", "\u2014": "-", "\u2013": "-", "\u2022": "-", "\u00a0": " "}


def pdf_safe(text: str, rtl: bool = False) -> str:
    """Prepare a string for the PDF writer.

    fpdf2 shapes Arabic with uharfbuzz but does not apply the bidi algorithm, so RTL text
    comes out with correct letters in the wrong visual order. python-bidi reorders it.
    """
    out = str(text or "")
    for source, replacement in PDF_REPLACEMENTS.items():
        out = out.replace(source, replacement)
    return "".join(ch for ch in out if ch == "\n" or ord(ch) >= 32)


def render_pdf(report: dict) -> bytes:
    from fpdf import FPDF

    lang = report["meta"]["language"]
    t = LABELS[lang]
    rtl = lang == "ar"

    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_font("amiri", "", str(FONT_PATH))
    # fpdf2 shapes with uharfbuzz and applies the bidi algorithm itself, but it needs to
    # be told the paragraph direction or an Arabic line comes out mirrored.
    pdf.set_text_shaping(True, direction="rtl" if rtl else "ltr")
    pdf.set_font("amiri", size=11)
    pdf.add_page()

    def line(text: str, size: int = 11, style: str = "", gap: float = 5) -> None:
        # Direction is decided per line: a line with no Arabic letters is shaped and
        # aligned left to right even in an Arabic report, otherwise its punctuation
        # lands at the wrong end (a trailing full stop appears at the start).
        latin = not any("\u0600" <= ch <= "\u06ff" for ch in text)
        pdf.set_text_shaping(True, direction="ltr" if latin else ("rtl" if rtl else "ltr"))
        pdf.set_font("amiri", style=style, size=size)
        pdf.set_x(pdf.l_margin)
        height = max(gap, size * 0.45)
        pdf.multi_cell(0, height, pdf_safe(text, latin), align="L" if latin or not rtl else "R", new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_shaping(True, direction="rtl" if rtl else "ltr")

    def line_ltr(text: str, size: int = 9) -> None:
        """A line that is mostly digits and latin: shape it left to right."""
        pdf.set_text_shaping(True, direction="ltr")
        line(text, size=size)
        pdf.set_text_shaping(True, direction="rtl" if rtl else "ltr")

    def heading(text: str) -> None:
        pdf.ln(3)
        pdf.set_font("amiri", size=14)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(0, 7, pdf_safe(text, rtl), align="R" if rtl else "L", new_x="LMARGIN", new_y="NEXT")
        pdf.set_draw_color(200, 200, 200)
        y = pdf.get_y()
        pdf.line(10, y, 200, y)
        pdf.ln(2)

    pdf.set_y(20)
    line(t["title"], size=16, gap=9)
    line(report["project"]["name"], size=11)
    line_ltr(f"{report['meta']['generated_at'][:19]}  v{report['meta']['version']}", size=9)
    heading(t["scope"])
    for authorization in report["authorizations"]:
        line(f"{authorization['status']} · {', '.join(authorization['hostnames'])} · {authorization['expires_at'][:10]}")
    if not report["authorizations"]:
        line(t["none"])
    def pair(label: str, body: str, size: int = 9) -> None:
        """A label and its value on separate lines.

        fpdf2 shapes a line as one run and does not run the bidi algorithm, so a line
        that mixes an Arabic label with an English value puts the value's punctuation
        at the wrong end. Keeping the label and the value on their own lines avoids it.
        """
        line(label, size=size)
        if body:
            line(body, size=size)

    scan = report["scan"] or {}
    heading(t["scan"])
    pair(t["scanner"], f"{scan.get('scanner', '')} {scan.get('scanner_version') or ''}".strip())
    pair(t["target"], scan.get("target", ""))
    pair(t["status"], scan.get("status", ""))
    heading(t["summary"])
    line(f"{t['findings']}: {report['summary']['findings']}")
    for severity, count in sorted(report["summary"]["by_severity"].items()):
        line(f"  {severity}: {count}", size=10)
    if report["analysis"]:
        heading(t["analysis"])
        line(report["analysis"]["executive_summary"], size=10)
    heading(t["findings"])
    for finding in report["findings"]:
        line(f"[{finding['severity']}] {finding['title']}", size=11)
        line(f"{finding['asset']} · {finding['owasp_category']} · {finding['confidence']}/100", size=8)
        if finding["remediation"]:
            pair(t["remediation"], finding["remediation"], size=9)
        if finding["evidence"]:
            pair(t["evidence"], finding["evidence"][:400], size=8)
        pdf.ln(2)
    heading(t["comparison"])
    comparison = report["comparison"]
    if comparison.get("available"):
        line(f"{t['new']}: {len(comparison['new'])} · {t['resolved']}: {len(comparison['resolved'])} · {t['still_open']}: {len(comparison['still_open'])}")
    else:
        line(comparison.get("reason", ""))
    heading(t["limitations"])
    for limitation in report["limitations"]:
        line(f"- {limitation}", size=9)

    out = pdf.output()
    return bytes(out)
