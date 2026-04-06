"""
Rule-based detection engine using regex and IOC matching
"""
import re
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass
import logging

logger = logging.getLogger(__name__)

@dataclass
class DetectionResult:
    """Result of rule-based detection"""
    matched_rules: List[str]
    risk_score: float  # 0-1
    severity: str  # low, medium, high
    details: Dict[str, any]

class RuleEngine:
    """
    Rule-based scam detection using regex patterns and IOC matching
    """
    
    # Common scam phrases (case-insensitive regex patterns)
    PHISHING_PATTERNS = {
        'urgent_action': r'(?:urgent|immediate|act\s+now|confirm|verify|validate|update)(?:\s+(?:your|account|password|information))?',
        'account_verification': r'(?:verify|confirm|validate)\s+(?:password|account|identity|credentials)',
        'financial_threat': r'(?:suspended|blocked|locked|compromised|unauthorized|fraud(?:ulent)?)',
        'limited_time': r'(?:limited\s+time|expire|expires|valid\s+only|hurry|quickly)',
        'fake_urgency': r'(?:act\s+now|immediately|asap|urgent|do\s+not\s+delay)',
    }
    
    # PII/Credential requests
    PII_REQUEST_PATTERNS = {
        'password': r'(?:enter|provide|confirm|update)\s+(?:your\s+)?password',
        'card_details': r'(?:credit\s+card|cvv|cvc|card\s+number|cardholder)',
        'ssn': r'(?:ssn|social\s+security|tax\s+id)',
        'otp': r'(?:one.?time\s+password|otp|code|verification\s+code)',
        'pin': r'(?:pin|personal\s+identification)',
    }
    
    # Known malicious URL patterns
    MALICIOUS_URL_PATTERNS = {
        'ip_instead_domain': r'^(?:http[s]?://)?(?:\d+\.){3}\d+',
        'long_url': r'^(?:http[s]?://)?[^/]{100,}$',
        'homoglyph': r'(?:paypa1|appple|amaz0n|micr0soft|go0gle|faceb00k)',
        'url_shortener': r'(?:bit\.ly|tinyurl|short\.link|ow\.ly)',
    }
    
    # Blacklisted domains (sample)
    BLACKLISTED_DOMAINS = {
        'paypa1.com', 'applle.com', 'amaz0n.com', 'micr0soft.com',
        'go0gle.com', 'faceb00k.com', 'googlebot.com', 'fake-amazon.com',
        'phishing-site.net', 'malware-distribution.com'
    }
    
    # Suspicious sender patterns
    SUSPICIOUS_SENDER_PATTERNS = {
        'no_domain': r'^[^@]+$',  # No @ symbol
        'generic_name': r'(?:noreply|nobody|admin|system|notifications?)',
        'free_email': r'@(?:gmail|yahoo|hotmail|outlook|aol)\.com$',
        'misspelled_brand': r'(?:paypa[yl]|amazn|amazo|appl|amzon)',
    }
    
    def __init__(self):
        self.compiled_patterns = self._compile_patterns()
    
    def _compile_patterns(self) -> Dict[str, Dict[str, re.Pattern]]:
        """Pre-compile all regex patterns for performance"""
        compiled = {}
        
        for category, patterns in [
            ('phishing', self.PHISHING_PATTERNS),
            ('pii', self.PII_REQUEST_PATTERNS),
            ('url', self.MALICIOUS_URL_PATTERNS),
            ('sender', self.SUSPICIOUS_SENDER_PATTERNS),
        ]:
            compiled[category] = {
                name: re.compile(pattern, re.IGNORECASE)
                for name, pattern in patterns.items()
            }
        
        return compiled
    
    def detect_phishing_indicators(self, text: str) -> Tuple[float, List[str]]:
        """
        Detect phishing indicators in text
        
        Returns:
            Tuple of (risk_score, matched_rules)
        """
        if not text:
            return 0.0, []
        
        matched_rules = []
        matches = 0
        
        for rule_name, pattern in self.compiled_patterns['phishing'].items():
            if pattern.search(text):
                matched_rules.append(rule_name)
                matches += 1
        
        # Score: each match increases risk
        # Max 4 phishing patterns, so max score is 1.0
        risk_score = min(matches / 4.0, 1.0)
        
        return risk_score, matched_rules
    
    def detect_pii_requests(self, text: str) -> Tuple[float, List[str]]:
        """
        Detect requests for personal/financial information
        
        Returns:
            Tuple of (risk_score, matched_rules)
        """
        if not text:
            return 0.0, []
        
        matched_rules = []
        matches = 0
        
        for rule_name, pattern in self.compiled_patterns['pii'].items():
            if pattern.search(text):
                matched_rules.append(rule_name)
                matches += 1
        
        # Each PII request is high risk
        risk_score = min(matches / 3.0, 1.0)
        
        return risk_score, matched_rules
    
    def detect_malicious_url(self, url: str) -> Tuple[float, List[str]]:
        """
        Detect malicious URL patterns
        
        Returns:
            Tuple of (risk_score, matched_rules)
        """
        if not url:
            return 0.0, []
        
        matched_rules = []
        risk_score = 0.0
        
        # Check for exact domain match (blacklist)
        domain_only = url.split('/')[2] if '//' in url else url.split('/')[0]
        if domain_only in self.BLACKLISTED_DOMAINS:
            matched_rules.append('blacklisted_domain')
            risk_score = 0.9
        
        # Check for URL patterns
        for rule_name, pattern in self.compiled_patterns['url'].items():
            if pattern.search(url):
                matched_rules.append(rule_name)
                risk_score = max(risk_score, 0.5)
        
        return risk_score, matched_rules
    
    def detect_sender_spoofing(self, sender: str, claimed_brand: Optional[str] = None) -> Tuple[float, List[str]]:
        """
        Detect sender spoofing patterns
        
        Args:
            sender: Sender email/phone
            claimed_brand: Brand claimed in message body
            
        Returns:
            Tuple of (risk_score, matched_rules)
        """
        if not sender:
            return 0.0, []
        
        matched_rules = []
        risk_score = 0.0
        
        # Check sender patterns
        for rule_name, pattern in self.compiled_patterns['sender'].items():
            if pattern.search(sender):
                matched_rules.append(f"sender_{rule_name}")
                risk_score += 0.2
        
        # Check for brand mismatch
        if claimed_brand:
            sender_lower = sender.lower()
            brand_lower = claimed_brand.lower()
            
            if brand_lower not in sender_lower and '@' in sender:
                matched_rules.append('brand_mismatch')
                risk_score += 0.3
        
        return min(risk_score, 1.0), matched_rules
    
    def analyze(self, 
                text: str = "",
                url: str = "",
                sender: str = "",
                claimed_brand: str = "") -> DetectionResult:
        """
        Comprehensive rule-based analysis
        
        Args:
            text: Message/email body
            url: URL in message
            sender: Sender address
            claimed_brand: Brand claimed in message
            
        Returns:
            DetectionResult with risk score and details
        """
        all_matched_rules = []
        total_score = 0.0
        components = 0
        
        details = {}
        
        # Analyze text
        if text:
            phishing_score, phishing_rules = self.detect_phishing_indicators(text)
            pii_score, pii_rules = self.detect_pii_requests(text)
            
            all_matched_rules.extend(phishing_rules)
            all_matched_rules.extend(pii_rules)
            
            total_score += phishing_score + pii_score
            components += 2
            
            details['text_phishing_score'] = phishing_score
            details['text_pii_score'] = pii_score
        
        # Analyze URL
        if url:
            url_score, url_rules = self.detect_malicious_url(url)
            all_matched_rules.extend(url_rules)
            total_score += url_score
            components += 1
            details['url_score'] = url_score
        
        # Analyze sender
        if sender:
            sender_score, sender_rules = self.detect_sender_spoofing(sender, claimed_brand)
            all_matched_rules.extend(sender_rules)
            total_score += sender_score
            components += 1
            details['sender_score'] = sender_score
        
        # Average the scores
        final_score = (total_score / components) if components > 0 else 0.0
        
        # Determine severity
        if final_score > 0.75:
            severity = 'high'
        elif final_score > 0.5:
            severity = 'medium'
        else:
            severity = 'low'
        
        details['component_count'] = components
        details['matched_rule_count'] = len(all_matched_rules)
        
        return DetectionResult(
            matched_rules=list(set(all_matched_rules)),  # Remove duplicates
            risk_score=final_score,
            severity=severity,
            details=details
        )


if __name__ == "__main__":
    # Demo
    rule_engine = RuleEngine()
    
    # Test cases
    test_cases = [
        {
            "text": "URGENT! Your account has been suspended. Click here to verify your password immediately!",
            "url": "http://paypa1.com/verify",
            "sender": "noreply@fake-amazon.com",
            "brand": "Amazon"
        },
        {
            "text": "Hello, your delivery is being processed.",
            "url": None,
            "sender": "orders@amazon.com",
            "brand": "Amazon"
        }
    ]
    
    print("=== Rule Engine Detection Demo ===\n")
    
    for i, test in enumerate(test_cases, 1):
        print(f"Test Case {i}:")
        result = rule_engine.analyze(
            text=test["text"],
            url=test.get("url", ""),
            sender=test.get("sender", ""),
            claimed_brand=test.get("brand", "")
        )
        
        print(f"  Risk Score: {result.risk_score:.2f}")
        print(f"  Severity: {result.severity}")
        print(f"  Matched Rules: {result.matched_rules}")
        print()
