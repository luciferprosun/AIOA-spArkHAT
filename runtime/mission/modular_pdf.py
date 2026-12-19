"""Local, plain-text rendering for a web-grounded Agent report."""
import base64
import hashlib
import io
import re
import time

from providers.exact import ExactCallError
from runtime.mission.modular_documents import safe_text


_PDF_INTENT = re.compile(
    r'\b(?:(?:as|into|to|in|w formacie|jako|do)\s+(?:an?\s+)?(?:downloadable\s+)?pdf'
    r'|(?:downloadable|create|generate|produce|save|export|download|make|deliver|attach|provide|return|give me'
    r'|utwórz|wygeneruj|zapisz|pobierz|przygotuj)'
    r'\s+(?:(?:me|a|the|new|concise|short|downloadable|summary|report|plik|raport)\s+){0,5}pdf'
    r'|pdf\s+(?:download|attachment|do pobrania))\b', re.IGNORECASE,
)
_HEADING = re.compile(r'^#{1,6}\s+(.+)$')


def requested(prompt):
    return bool(_PDF_INTENT.search(re.sub(r'https?://\S+', '', prompt, flags=re.IGNORECASE)))


def validate_download_destination(prose):
    # The only output is the existing authenticated response attachment.
    if re.search(r'\b(?:upload|publish|post|email|e-mail|share|attach|send|push|deploy|copy|write|save|export)'
                 r'\b[^.!?\n]{0,80}\b(?:to|into|at|on|via|over)\b'
                 r'(?!\s+(?:me\b|(?:an?\s+)?(?:downloadable\s+)?pdf\b))'
                 r'|(?:\bfile:|(?:^|\s)[/~][\w./-]+|\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b)',
                 prose, re.IGNORECASE):
        raise ExactCallError('MOD_PDF_DESTINATION_DENIED')


def render_pdf(text, check):
    """Write text using the host's Cairo/Pango stack and system fonts."""
    try:
        import cairo
        import gi

        gi.require_foreign('cairo')
        gi.require_version('Pango', '1.0')
        gi.require_version('PangoCairo', '1.0')
        from gi.repository import Pango, PangoCairo
    except (ImportError, ValueError):
        raise ExactCallError('MOD_PDF_RENDERER_UNAVAILABLE') from None

    output = io.BytesIO()
    width, height, margin = 595, 842, 48
    with cairo.PDFSurface(output, width, height) as surface:
        surface.set_metadata(cairo.PDF_METADATA_TITLE, 'Agent report')
        surface.set_metadata(cairo.PDF_METADATA_CREATE_DATE, '1970-01-01T00:00:00Z')
        context = cairo.Context(surface)
        layout = PangoCairo.create_layout(context)
        font = Pango.FontDescription('DejaVu Sans')
        font.set_absolute_size(11 * Pango.SCALE)
        layout.set_font_description(font)
        layout.set_width((width - 2 * margin) * Pango.SCALE)
        layout.set_wrap(Pango.WrapMode.WORD_CHAR)
        attributes = Pango.AttrList()
        attributes.insert(Pango.attr_insert_hyphens_new(False))
        lines = []
        offset = 0
        for raw in text.split('\n'):
            check()
            heading = _HEADING.fullmatch(raw)
            line = heading[1] if heading else raw
            title = not lines and line == 'Agent report'
            end = offset + len(line.encode('utf-8'))
            if title or heading or line == 'Sources':
                for attribute in (Pango.attr_weight_new(Pango.Weight.BOLD),
                                  Pango.attr_size_new_absolute((19 if title else 13) * Pango.SCALE)):
                    attribute.start_index, attribute.end_index = offset, end
                    attributes.insert(attribute)
            lines.append(line)
            offset = end + 1
        layout.set_attributes(attributes)
        layout.set_text('\n'.join(lines), -1)
        line = layout.get_iter()
        y = margin
        while True:
            check()
            top, bottom = line.get_line_yrange()
            line_height = (bottom - top) / Pango.SCALE
            if y + line_height > height - margin:
                context.show_page()
                y = margin
            baseline = (line.get_baseline() - top) / Pango.SCALE
            context.move_to(margin, y + baseline)
            PangoCairo.show_layout_line(context, line.get_line_readonly())
            y += line_height + 3
            if not line.next_line():
                break
    return output.getvalue()


def report_artifact(reply, finish, page_reads, protected, cancel):
    if not page_reads:
        raise ExactCallError('MOD_PDF_SOURCE_REQUIRED')
    if finish != 'stop' or not safe_text(reply, 16384, protected):
        raise ExactCallError('MOD_PDF_REPORT_INCOMPLETE')

    if any('receipt' in page for page in page_reads) and re.search(r'\b(?:https?://|www\.)', reply, re.I):
        raise ExactCallError('MOD_PDF_REPORT_INCOMPLETE')
    sources = dict.fromkeys(
        (page['title'] + '\n' if page.get('title') else '') + page['url'] for page in page_reads)
    lines = [re.sub(r'\*\*([^*]+)\*\*', r'\1', line)
             for line in reply.strip().split('\n') if line.strip() not in ('---', '***')]
    body = '\n'.join(lines).strip()
    if not body:
        raise ExactCallError('MOD_PDF_REPORT_INCOMPLETE')
    text = 'Agent report\n\n' + body + '\n\nSources\n' + '\n'.join(sources)
    deadline = time.monotonic() + 5

    def check():
        cancel.check(deadline)

    try:
        raw = render_pdf(text, check)
    except ExactCallError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise ExactCallError('MOD_PDF_RENDER_FAILED') from None
    check()
    if not raw.startswith(b'%PDF-') or not raw.endswith(b'%%EOF\n') or len(raw) > 1024 * 1024:
        raise ExactCallError('MOD_PDF_RENDER_FAILED')
    return {'name': 'agent-report.pdf', 'media_type': 'application/pdf', 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest(), 'data': base64.b64encode(raw).decode('ascii')}
