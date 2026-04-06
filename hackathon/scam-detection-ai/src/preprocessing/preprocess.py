"""
Text preprocessing and feature engineering pipeline
"""
import re
import string
from typing import List, Dict, Tuple, Optional
from urllib.parse import urlparse
import logging

import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize
import pandas as pd
import numpy as np
import tldextract

logger = logging.getLogger(__name__)

# Download NLTK data if needed
try:
    nltk.data.find('tokenizers/punkt')
except LookupError:
    nltk.download('punkt')
    
try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    nltk.download('stopwords')

class TextPreprocessor:
    """Text normalization and cleaning"""
    
    # Common scam phrases for pattern detection
    URGENCY_KEYWORDS = [
        'act now', 'urgent', 'immediately', 'limited time', 'expire',
        'confirm', 'verify', 'validate', 'update', 'required',
        'suspended', 'blocked', 'account locked', 'click here'
    ]
    
    FINANCIAL_KEYWORDS = [
        'password', 'credit card', 'cvv', 'pin', 'otp', 'account',
        'bank', 'transfer', 'payment', 'refund', 'bitcoin', 'wire',
        'verification', 'overdraft', 'inherit'
    ]
    
    PII_KEYWORDS = [
        'ssn', 'social security', 'driver license', 'passport',
        'date of birth', 'mother maiden', 'phone number'
    ]
    
    def __init__(self):
        self.stop_words = set(stopwords.words('english'))
    
    def normalize_text(self, text: str) -> str:
        """
        Normalize text by converting to lowercase and removing extra whitespace
        """
        if not isinstance(text, str):
            return ""
        
        # Convert to lowercase
        text = text.lower()
        
        # Remove URLs
        text = re.sub(r'http[s]?://\S+', '[URL]', text)
        
        # Remove emails
        text = re.sub(r'\S+@\S+', '[EMAIL]', text)
        
        # Remove extra whitespace
        text = re.sub(r'\s+', ' ', text).strip()
        
        return text
    
    def remove_special_characters(self, text: str, keep_spaces: bool = True) -> str:
        """Remove special characters, keep alphanumeric and spaces"""
        if keep_spaces:
            return re.sub(r'[^a-zA-Z0-9\s]', '', text)
        return re.sub(r'[^a-zA-Z0-9]', '', text)
    
    def tokenize(self, text: str) -> List[str]:
        """Tokenize text into words"""
        tokens = word_tokenize(text)
        # Remove single character tokens
        return [t for t in tokens if len(t) > 1]
    
    def remove_stopwords(self, tokens: List[str]) -> List[str]:
        """Remove common English stopwords"""
        return [t for t in tokens if t.lower() not in self.stop_words]
    
    def detect_urgency_score(self, text: str) -> float:
        """
        Score text for urgency/pressure language (0-1)
        Higher score indicates more urgency language detected
        """
        text_lower = text.lower()
        matches = sum(1 for keyword in self.URGENCY_KEYWORDS 
                     if keyword in text_lower)
        # Normalize by number of keywords
        return min(matches / 3.0, 1.0)
    
    def detect_financial_request(self, text: str) -> float:
        """
        Score text for financial/PII requests (0-1)
        """
        text_lower = text.lower()
        matches = sum(1 for keyword in self.FINANCIAL_KEYWORDS 
                     if keyword in text_lower)
        return min(matches / 4.0, 1.0)
    
    def detect_pii_request(self, text: str) -> float:
        """
        Score text for personal information requests (0-1)
        """
        text_lower = text.lower()
        matches = sum(1 for keyword in self.PII_KEYWORDS 
                     if keyword in text_lower)
        return min(matches / 2.0, 1.0)
    
    def preprocess(self, text: str, remove_stopwords: bool = True) -> str:
        """Full preprocessing pipeline"""
        text = self.normalize_text(text)
        text = self.remove_special_characters(text)
        tokens = self.tokenize(text)
        if remove_stopwords:
            tokens = self.remove_stopwords(tokens)
        return ' '.join(tokens)


class URLAnalyzer:
    """URL feature extraction and analysis"""
    
    # Common phishing domains
    SUSPICIOUS_DOMAINS = {
        'paypa1.com', 'applle.com', 'amaz0n.com', 'micr0soft.com',
        'go0gle.com', 'faceb00k.com'
    }
    
    def __init__(self):
        self.extractor = tldextract.TLDExtract()
    
    def extract_domain(self, url: str) -> str:
        """Extract domain from URL"""
        try:
            ext = self.extractor(url)
            return ext.domain + '.' + ext.suffix if ext.suffix else ext.domain
        except:
            return ""
    
    def analyze_url_length(self, url: str) -> float:
        """
        Analyze URL length (phishing URLs tend to be longer)
        Returns normalized score (0-1)
        """
        return min(len(url) / 100.0, 1.0)
    
    def analyze_url_entropy(self, url: str) -> float:
        """
        Calculate URL entropy (random characters suggest obfuscation)
        Returns entropy score (0-1)
        """
        if not url:
            return 0.0
        
        # Extract URL components
        parsed = urlparse(url)
        domain = parsed.netloc
        
        # Skip if domain is too short
        if len(domain) < 3:
            return 0.0
        
        # Count unique characters in domain
        unique_chars = len(set(domain))
        max_entropy = np.log2(len(domain)) if len(domain) > 0 else 0
        
        return min(unique_chars / len(domain), 1.0) if len(domain) > 0 else 0.0
    
    def detect_brand_mismatch(self, url: str, sender: Optional[str] = None) -> float:
        """
        Detect if URL domain doesn't match claimed brand
        Returns 0-1 score
        """
        # This is a simplified version - in production would use brand list
        brands = ['amazon', 'apple', 'microsoft', 'google', 'facebook', 'paypal', 'bank']
        
        domain = self.extract_domain(url).lower()
        
        for brand in brands:
            if brand in (sender or '').lower() and brand not in domain:
                return 0.8
        
        return 0.0
    
    def detect_suspicious_pattern(self, url: str) -> float:
        """
        Detect suspicious patterns in URL (homoglyph attacks, etc.)
        Returns 0-1 score
        """
        domain = self.extract_domain(url).lower()
        
        # Check for homoglyph substitutions
        suspicious_patterns = ['0', 'l', 'i', 'o']  # Numbers that look like letters
        
        score = 0.0
        if any(domain.count(p) > 2 for p in suspicious_patterns):
            score += 0.3
        
        # Check if in suspicious domains list
        if domain in self.SUSPICIOUS_DOMAINS:
            score += 0.7
        
        return min(score, 1.0)


class FeatureEngineer:
    """Feature extraction and engineering"""
    
    def __init__(self):
        self.text_preprocessor = TextPreprocessor()
        self.url_analyzer = URLAnalyzer()
    
    def extract_text_features(self, text: str) -> Dict[str, float]:
        """Extract features from text"""
        features = {}
        
        # Safety check
        if not text or not isinstance(text, str):
            text = ""
        
        features['text_length'] = min(len(text) / 1000.0, 1.0)
        features['urgency_score'] = self.text_preprocessor.detect_urgency_score(text)
        features['financial_request_score'] = self.text_preprocessor.detect_financial_request(text)
        features['pii_request_score'] = self.text_preprocessor.detect_pii_request(text)
        
        # Word count features
        words = text.split()
        features['word_count'] = min(len(words) / 100.0, 1.0)
        features['avg_word_length'] = np.mean([len(w) for w in words]) / 10.0 if words else 0.0
        
        # URL presence
        features['url_presence'] = float('[url]' in text.lower())
        features['email_presence'] = float('[email]' in text.lower())
        
        return features
    
    def extract_url_features(self, url: str) -> Dict[str, float]:
        """Extract features from URL"""
        features = {}
        
        features['url_length_score'] = self.url_analyzer.analyze_url_length(url)
        features['url_entropy_score'] = self.url_analyzer.analyze_url_entropy(url)
        features['brand_mismatch_score'] = self.url_analyzer.detect_brand_mismatch(url)
        features['suspicious_pattern_score'] = self.url_analyzer.detect_suspicious_pattern(url)
        
        return features
    
    def extract_sender_features(self, sender: str, text: str) -> Dict[str, float]:
        """Extract features related to sender"""
        features = {}
        
        # Check for sender and text consistency
        sender_lower = (sender or "").lower()
        text_lower = text.lower()
        
        # Brand name in sender but not in body
        brands = ['amazon', 'apple', 'microsoft', 'google', 'facebook', 'paypal']
        brand_mismatch = 0
        for brand in brands:
            if brand in sender_lower and brand not in text_lower:
                brand_mismatch += 0.2
        
        features['sender_brand_mismatch'] = min(brand_mismatch, 1.0)
        features['sender_spoofing_score'] = 0.5 if '@' not in sender else 0.0
        
        return features
    
    def engineer_features(self, 
                         text: str = "",
                         url: str = "",
                         sender: str = "") -> Dict[str, float]:
        """
        Engineer all features from multi-channel input
        
        Args:
            text: SMS/Email body
            url: URL to analyze
            sender: Sender email/phone
            
        Returns:
            Dictionary of all extracted features
        """
        features = {}
        
        # Normalize input
        text = text or ""
        url = url or ""
        sender = sender or ""
        
        # Preprocess text
        normalized_text = self.text_preprocessor.normalize_text(text)
        
        # Extract feature groups
        features.update(self.extract_text_features(normalized_text))
        
        if url:
            features.update(self.extract_url_features(url))
        
        if sender:
            features.update(self.extract_sender_features(sender, normalized_text))
        
        return features


if __name__ == "__main__":
    # Demo
    preprocessor = TextPreprocessor()
    url_analyzer = URLAnalyzer()
    engineer = FeatureEngineer()
    
    # Test text
    sample_text = "URGENT! Your account has been suspended. Click here immediately to verify your password and SSN. Limited time offer!"
    
    print("=== Text Preprocessing Demo ===\n")
    print(f"Original: {sample_text}\n")
    print(f"Normalized: {preprocessor.normalize_text(sample_text)}\n")
    print(f"Preprocessed: {preprocessor.preprocess(sample_text)}\n")
    
    print("=== Feature Extraction Demo ===\n")
    features = engineer.engineer_features(text=sample_text)
    for k, v in features.items():
        print(f"{k}: {v:.3f}")
