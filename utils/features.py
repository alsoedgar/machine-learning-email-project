import re
import ipaddress
import email
from email.utils import parseaddr

def get_ip_location(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback:
            return "Local Private Network"
    except Exception:
        return "Unknown Location"
        
    return "Public network (local lookup only)"

def get_ip_details(ip_str):
    details = {
        "ip": ip_str,
        "location": "Unknown Location",
        "is_vpn": False,
        "is_hosting": False,
        "vpn_checked": False,
        "hosting_checked": False,
        "isp": "Not queried (local-only)",
        "is_google_relay": False
    }
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback:
            details["location"] = "Local Private Network"
            details["isp"] = "Loopback/Private"
            return details
    except Exception:
        return details
        
    details["location"] = "Public network (local lookup only)"
    return details

class EmailFeatureExtractor:
    """Extracts structured numerical security features from raw email headers and metadata."""
    
    @staticmethod
    def extract_ips_from_headers(raw_content):
        """Extracts all IPv4 addresses found in the email header block."""
        # Find the header/body separator (double newline)
        parts = re.split(r'\n\s*\n', raw_content, maxsplit=1)
        headers = parts[0] if parts else raw_content
        
        # Regex for IPv4
        ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
        return list(set(ip_pattern.findall(headers)))

    @staticmethod
    def extract_features(raw_content, parsed_email, heuristics_result, origin_data=None):
        """
        Extracts a dictionary of key-value features for classification.
        Returns a dict of feature names to float values (0.0 or 1.0).
        """
        features = {
            'display_brand_mismatch': 0.0,
            'reply_to_mismatch': 0.0,
            'origin_network_anomaly': 0.0,
            'suspicious_subject_urgency': 0.0,
            'authentication_failure': 0.0,
            'deceptive_link': 0.0,
            'dangerous_attachment': 0.0
        }
        
        # 1. Display Name / Brand Spoofing Mismatch
        from_header = parsed_email.get('from', '')
        display_name, addr = parseaddr(from_header)
        display_name_lower = display_name.lower()
        addr_lower = addr.lower()
        
        brand_keywords = ['uic', 'university of illinois', 'payroll', 'helpdesk', 'admin', 'billing', 'support', 'secure']
        contains_brand_kw = any(kw in display_name_lower for kw in brand_keywords)
        
        if contains_brand_kw:
            # Check if domain matches the expected university or brand domain
            # For UIC: display contains uic but domain is not uic.edu
            sender_domain = addr_lower.split('@')[-1] if '@' in addr_lower else ''
            if 'uic' in display_name_lower and sender_domain != 'uic.edu':
                features['display_brand_mismatch'] = 1.0
            # General public domain check for other brands
            elif sender_domain in ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'aol.com', 'protonmail.com']:
                features['display_brand_mismatch'] = 1.0
                
        # 2. Reply-To Mismatch
        # Parse Reply-To through the email package so folded headers work.
        try:
            reply_to = email.message_from_string(raw_content).get('Reply-To', '')
        except Exception:
            reply_to = ''
                
        if reply_to:
            _, reply_addr = parseaddr(reply_to)
            from_domain = addr_lower.split('@')[-1] if '@' in addr_lower else ''
            reply_domain = reply_addr.lower().split('@')[-1] if '@' in reply_addr else ''
            if from_domain and reply_domain and from_domain != reply_domain:
                # Exclude standard public email providers from mismatch if they both use them
                public_providers = {'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com'}
                if not (from_domain in public_providers and reply_domain in public_providers):
                    features['reply_to_mismatch'] = 1.0
                    
        # 3. Subject urgency is supporting evidence, never a verdict by itself.
        subject = parsed_email.get('subject', '').lower()
        urgency_regex = re.compile(
            r'\b(urgent|action required|immediate|suspended|suspicious activity|security alert|verify your account|final notice)\b'
        )
        if urgency_regex.search(subject):
            features['suspicious_subject_urgency'] = 1.0

        # 4. Explicit SPF/DKIM/DMARC failures are stronger than geography or
        # guessed hosting-provider location. Missing results are not failures.
        header_block = re.split(r'\r?\n\s*\r?\n', raw_content, maxsplit=1)[0]
        unfolded = re.sub(r'\r?\n[ \t]+', ' ', header_block).lower()
        auth_results = ' '.join(
            line for line in unfolded.splitlines()
            if line.startswith(('authentication-results:', 'received-spf:'))
        )
        auth_statuses = re.findall(
            r'\b(?:spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b',
            auth_results
        )
        if any(status in {'fail', 'permerror'} for status in auth_statuses):
            features['authentication_failure'] = 1.0
        elif any(status in {'softfail', 'temperror'} for status in auth_statuses):
            features['authentication_failure'] = 0.5

        flags = heuristics_result.get('flags', {})
        if flags.get('display_text_mismatch') or flags.get('fake_domain_detected'):
            features['deceptive_link'] = 1.0
        elif flags.get('suspicious_tld') or flags.get('domain_mismatch'):
            features['deceptive_link'] = 0.5

        dangerous_extensions = {
            '.exe', '.scr', '.com', '.bat', '.cmd', '.ps1', '.vbs', '.vbe',
            '.js', '.jse', '.jar', '.msi', '.hta', '.lnk', '.iso', '.img',
            '.docm', '.xlsm', '.pptm', '.chm', '.cpl', '.wsf', '.wsh', '.reg', '.msix', '.url', '.sct'
        }
        dangerous_mime_types = {
            'application/x-msdownload',
            'application/vnd.microsoft.portable-executable',
            'application/x-dosexec',
            'application/x-executable',
            'application/x-sharedlib',
            'application/java-archive',
            'application/x-java-archive',
            'application/x-msi',
            'application/x-ms-shortcut',
            'application/x-iso9660-image',
            'application/javascript',
            'application/x-javascript',
            'application/x-sh',
            'application/x-powershell',
            'text/javascript',
            'text/x-shellscript',
            'application/vnd.ms-word.document.macroenabled.12',
            'application/vnd.ms-excel.sheet.macroenabled.12',
            'application/vnd.ms-powerpoint.presentation.macroenabled.12',
        }
        for attachment in parsed_email.get('attachments', []):
            filename = str(attachment.get('filename', '')).lower().strip().rstrip(' .')
            content_type = str(attachment.get('content_type', '')).lower().strip()
            if (
                any(filename.endswith(ext) for ext in dangerous_extensions)
                or content_type in dangerous_mime_types
                or attachment.get('executable_magic') is True
            ):
                features['dangerous_attachment'] = 1.0
                break
            
        return features

    @staticmethod
    def get_email_origin(raw_content):
        """
        Parses Received headers from bottom to top to identify the originating client IP.
        Classifies it locally as private/loopback or public without geolocation.
        """
        # Find the header block
        parts = re.split(r'\n\s*\n', raw_content, maxsplit=1)
        headers = parts[0] if parts else raw_content
        
        # Unfold multiline headers
        unfolded_headers = re.sub(r'\r?\n\s+', ' ', headers)
        lines = unfolded_headers.split('\n')
        
        received_headers = []
        for line in lines:
            if line.lower().startswith('received:'):
                received_headers.append(line)
                
        ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
        origin_ip = None
        
        # Traverse oldest hop to newest
        for header in reversed(received_headers):
            found_ips = ip_pattern.findall(header)
            for ip_str in found_ips:
                try:
                    ip = ipaddress.ip_address(ip_str)
                    if not (ip.is_private or ip.is_loopback):
                        origin_ip = ip_str
                        break
                except Exception:
                    pass
            if origin_ip:
                break
                
        # Fall back to any public IP found in headers if none in Received
        if not origin_ip:
            all_ips = EmailFeatureExtractor.extract_ips_from_headers(raw_content)
            for ip_str in all_ips:
                try:
                    ip = ipaddress.ip_address(ip_str)
                    if not (ip.is_private or ip.is_loopback):
                        origin_ip = ip_str
                        break
                except Exception:
                    pass
                    
        if not origin_ip:
            return {
                "ip": "Unknown / Internal Origin",
                "location": "Local Private Network",
                "is_vpn": False,
                "is_hosting": False,
                "vpn_checked": False,
                "hosting_checked": False,
                "isp": "Local Relay"
            }
            
        return get_ip_details(origin_ip)
