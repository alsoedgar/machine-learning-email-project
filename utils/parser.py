import re
import email
import email.header
import hashlib
import base64
from bs4 import BeautifulSoup, Comment


MAX_INLINE_PREVIEW_BYTES = 2 * 1024 * 1024


def _decode_text(payload, charset):
    """Decode a MIME text payload without failing on bogus charset labels."""
    if not payload:
        return ''
    for encoding in (charset, 'utf-8', 'latin-1'):
        if not encoding:
            continue
        try:
            return payload.decode(encoding, errors='replace')
        except (LookupError, UnicodeError):
            continue
    return payload.decode('utf-8', errors='replace')


def _decode_header_value(value):
    """Decode RFC 2047 header fragments without trusting charset labels."""
    if value is None:
        return ''
    try:
        fragments = email.header.decode_header(str(value))
    except Exception:
        return str(value)
    decoded = []
    for fragment, encoding in fragments:
        if isinstance(fragment, bytes):
            decoded.append(_decode_text(fragment, encoding))
        else:
            decoded.append(str(fragment))
    return ''.join(decoded)


def _looks_executable(payload):
    """Recognize common native executable headers without retaining payloads."""
    return bool(payload) and (
        payload.startswith(b'MZ')
        or payload.startswith(b'\x7fELF')
        or payload.startswith((b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe'))
    )

def sanitize_input(input_text):
    # Remove any HTML tags
    sanitized_text = re.sub(r'<[^>]+>', '', input_text)
    # Remove special characters
    sanitized_text = re.sub(r'[^\w\s]', '', sanitized_text)
    return sanitized_text

class EmailParser:
    """Parses raw email headers, text/HTML content, attachments, and links."""
    @staticmethod
    def parse_raw_email(raw_content):
        """
        Parses a raw email string or .eml content.
        Returns a dictionary with parsed elements.
        """
        # A pasted URL otherwise looks like a header named "https" to the MIME parser.
        if re.match(r'^\s*h(?:tt|xx)ps?://', raw_content, re.I):
            raw_content = '\n' + raw_content
        msg = email.message_from_string(raw_content)
        
        subject = msg.get('Subject', '')
        # Decode subject if needed
        decoded_subject = _decode_header_value(subject)
        
        sender = _decode_header_value(msg.get('From', ''))
        recipient = _decode_header_value(msg.get('To', ''))
        date = msg.get('Date', '')
        
        body_text = ""
        body_html = ""
        attachments = []
        inline_preview_bytes = 0
        
        if msg.is_multipart():
            for part_index, part in enumerate(msg.walk()):
                if part_index >= 500:
                    raise ValueError("Email exceeds the 500-part inspection limit")
                content_type = part.get_content_type()
                content_disposition = part.get_content_disposition()
                
                # Check for Inline / Embedded Images first
                if content_type.startswith('image/'):
                    payload = part.get_payload(decode=True)
                    if payload:
                        cid = part.get('Content-ID')
                        if cid:
                            cid = cid.strip('<> \t\r\n')
                        filename = part.get_filename()
                        if filename:
                            filename = _decode_header_value(filename)
                        else:
                            filename = f"inline_image_{len(attachments) + 1}"
                            
                        sha256 = hashlib.sha256(payload).hexdigest()
                        size = len(payload)
                        
                        attachment = {
                            'filename': filename,
                            'sha256': sha256,
                            'size': size,
                            'cid': cid,
                            'content_type': content_type,
                            'executable_magic': _looks_executable(payload),
                        }
                        if size <= MAX_INLINE_PREVIEW_BYTES and inline_preview_bytes + size <= MAX_INLINE_PREVIEW_BYTES:
                            b64_content = base64.b64encode(payload).decode('utf-8')
                            attachment['data_uri'] = f"data:{content_type};base64,{b64_content}"
                            inline_preview_bytes += size
                        if len(attachments) >= 100:
                            raise ValueError("Email exceeds the 100-attachment inspection limit")
                        attachments.append(attachment)
                # Attachment
                elif content_disposition == 'attachment' or part.get_filename():
                    filename = part.get_filename()
                    if filename:
                        decoded_filename = _decode_header_value(filename)
                    else:
                        decoded_filename = f"attachment_{len(attachments) + 1}"
                    
                    payload = part.get_payload(decode=True)
                    if payload:
                        sha256 = hashlib.sha256(payload).hexdigest()
                        size = len(payload)
                        if len(attachments) >= 100:
                            raise ValueError("Email exceeds the 100-attachment inspection limit")
                        attachments.append({
                                'filename': decoded_filename,
                                'sha256': sha256,
                                'size': size,
                                'content_type': content_type,
                                'executable_magic': _looks_executable(payload),
                            })
                # Body texts
                elif content_type == 'text/plain':
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_text += _decode_text(payload, part.get_content_charset())
                elif content_type == 'text/html':
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_html += _decode_text(payload, part.get_content_charset())
        else:
            content_type = msg.get_content_type()
            content_disposition = msg.get_content_disposition()
            payload = msg.get_payload(decode=True)
            charset = msg.get_content_charset() or 'utf-8'
            if payload:
                if content_disposition == 'attachment' or msg.get_filename():
                    filename = _decode_header_value(msg.get_filename()) or 'attachment_1'
                    attachments.append({
                        'filename': filename,
                        'sha256': hashlib.sha256(payload).hexdigest(),
                        'size': len(payload),
                        'content_type': content_type,
                        'executable_magic': _looks_executable(payload),
                    })
                elif content_type == 'text/html':
                    body_html = _decode_text(payload, charset)
                elif content_type.startswith('image/'):
                    # Single-part inline image
                    cid = msg.get('Content-ID', '').strip('<>')
                    filename = _decode_header_value(msg.get_filename()) or "inline_image_1"
                    sha256 = hashlib.sha256(payload).hexdigest()
                    attachment = {
                        'filename': filename,
                        'sha256': sha256,
                        'size': len(payload),
                        'cid': cid,
                        'content_type': content_type,
                        'executable_magic': _looks_executable(payload),
                    }
                    if len(payload) <= MAX_INLINE_PREVIEW_BYTES:
                        b64_content = base64.b64encode(payload).decode('utf-8')
                        attachment['data_uri'] = f"data:{content_type};base64,{b64_content}"
                    attachments.append(attachment)
                else:
                    body_text = _decode_text(payload, charset)
                    
        # Extract indicators before sanitizing the visual preview. If an email only
        # contains HTML, derive visible text so heuristics and ML do not miss it.
        links = EmailParser.extract_links(body_text, body_html)
        password_field = False
        html_visible_text = ''
        if body_html:
            try:
                soup = BeautifulSoup(body_html, 'html.parser')
                password_field = any(
                    str(field.get('type', '')).strip().lower() == 'password'
                    for field in soup.find_all('input')
                )
                # Resolve only image sources and bound total expansion of repeated CIDs.
                images = {a['cid']: a['data_uri'] for a in attachments
                          if a.get('cid') and a.get('data_uri')}
                remaining = 3 * 1024 * 1024
                for image in soup.find_all('img', src=True):
                    source = image['src']
                    if source.lower().startswith('cid:'):
                        uri = images.get(source[4:].strip('<>'))
                        if uri and len(uri) <= remaining:
                            image['src'] = uri
                            remaining -= len(uri)
                if images:
                    body_html = str(soup)
                html_visible_text = soup.get_text(separator='\n', strip=True)
            except Exception:
                html_visible_text = ''

        if not body_text.strip() and html_visible_text:
            body_text = html_visible_text

        plain_normalized = ' '.join(body_text.split()).casefold()
        html_normalized = ' '.join(html_visible_text.split()).casefold()
        if not html_normalized or html_normalized in plain_normalized:
            analysis_text = body_text
        elif not plain_normalized or plain_normalized in html_normalized:
            analysis_text = html_visible_text
        else:
            analysis_text = body_text + '\n\n' + html_visible_text

        body_html = EmailParser.sanitize_html_preview(body_html)
        
        return {
            'subject': decoded_subject,
            'from': sender,
            'to': recipient,
            'date': date,
            'body_text': body_text,
            'analysis_text': analysis_text,
            'body_html': body_html,
            'password_field': password_field,
            'links': links,
            'attachments': attachments
        }

    @staticmethod
    def sanitize_html_preview(body_html):
        """Return inert, offline-safe HTML suitable for the preview iframe."""
        if not body_html:
            return ''
        try:
            soup = BeautifulSoup(body_html, 'html.parser')

            for comment in soup.find_all(string=lambda value: isinstance(value, Comment)):
                comment.extract()

            blocked_tags = {
                'script', 'iframe', 'object', 'embed', 'input', 'button',
                'textarea', 'select', 'option', 'meta', 'base', 'link', 'style'
            }
            for tag in soup.find_all(blocked_tags):
                tag.decompose()

            # A form's behavior is unsafe, but its child text is still useful
            # evidence for the analyst. Remove the container without discarding
            # its visible contents; links are made inert below by stripping href.
            for tag in soup.find_all('form'):
                tag.unwrap()

            blocked_attributes = {
                'href', 'action', 'formaction', 'poster', 'srcset', 'ping',
                'integrity', 'nonce'
            }
            for tag in soup.find_all(True):
                for attr in list(tag.attrs):
                    attr_lower = attr.lower()
                    local_attr = attr_lower.rsplit(':', 1)[-1]
                    value = tag.attrs.get(attr)
                    if attr_lower.startswith('on') or local_attr in blocked_attributes:
                        del tag.attrs[attr]
                    elif local_attr == 'src':
                        src = str(value or '').strip().lower()
                        if not src.startswith('data:image/'):
                            del tag.attrs[attr]
                    elif local_attr == 'style':
                        style = str(value or '')
                        if re.search(r'url\s*\(|expression\s*\(|@import', style, re.I):
                            del tag.attrs[attr]

            return str(soup)
        except Exception:
            return ''
        
    @staticmethod
    def extract_links(body_text, body_html):
        """Extracts URLs and their anchor text if HTML is present."""
        links = []
        seen_urls = set()
        seen_anchors = set()
        
        # 1. Parse HTML links
        if body_html:
            try:
                soup = BeautifulSoup(body_html, 'html.parser')
                for a_tag in soup.find_all('a', href=True):
                    if len(links) > 100:
                        break
                    url = a_tag['href'].strip()
                    if url.startswith('//'):
                        url = 'https:' + url
                    if not url.lower().startswith(('http://', 'https://', 'hxxp://', 'hxxps://')):
                        continue
                    if url == "https://aka.ms/LearnAboutSenderIdentification":
                        continue  # Completely ignore automated Microsoft link
                    text = a_tag.get_text().strip()
                    
                    if (url, text) not in seen_anchors:
                        seen_anchors.add((url, text))
                        seen_urls.add(url)
                        links.append({
                            'url': url,
                            'anchor_text': text,
                            'source': 'html'
                        })
            except Exception:
                pass
                
        # 2. Extract plain text URLs using regex (fallback / supplementary)
        text_to_scan = body_text
        url_pattern = re.compile(r'h(?:tt|xx)p(?:s)?://[^\s<>"\']+', re.I)
        for match in url_pattern.finditer(text_to_scan):
            if len(links) > 100:
                break
            url = match.group(0).strip()
            if url[-1] in ('.', ',', ';', ')'):
                url = url[:-1]
            if url == "https://aka.ms/LearnAboutSenderIdentification":
                continue  # Completely ignore automated Microsoft link
            if url not in seen_urls:
                seen_urls.add(url)
                links.append({
                    'url': url,
                    'anchor_text': "",
                    'source': 'text'
                })
                
        if len(links) > 100:
            raise ValueError("Email exceeds the 100-link inspection limit")
        return links
