"""
Integrated demo showing all detection pipeline components working together
"""
import logging
from typing import Dict, List

from src.config import Config
from src.logger import setup_logging
from src.data.loader import DataLoader
from src.preprocessing.preprocess import TextPreprocessor, URLAnalyzer, FeatureEngineer
from src.detection.rule_engine import RuleEngine
from src.scoring.risk_scorer import RiskScorer

# Setup logging
logger = setup_logging("scam_detection_demo")

class ScamDetectionPipeline:
    """Demo of complete scam detection pipeline"""
    
    def __init__(self):
        self.text_preprocessor = TextPreprocessor()
        self.url_analyzer = URLAnalyzer()
        self.feature_engineer = FeatureEngineer()
        self.rule_engine = RuleEngine()
        self.risk_scorer = RiskScorer()
    
    def analyze_message(self, text: str = "", url: str = "", sender: str = "", 
                       claimed_brand: str = "") -> Dict:
        """
        Analyze a complete message through the pipeline
        """
        logger.info("\n" + "="*60)
        logger.info("SCAM DETECTION PIPELINE ANALYSIS")
        logger.info("="*60)
        
        # Step 1: Text Preprocessing
        logger.info("\n[STEP 1] Text Preprocessing")
        logger.info(f"Original text: {text[:80]}...")
        
        normalized_text = self.text_preprocessor.normalize_text(text)
        logger.info(f"Normalized: {normalized_text[:80]}...")
        
        preprocessed_text = self.text_preprocessor.preprocess(text)
        logger.info(f"Preprocessed: {preprocessed_text[:80]}...")
        
        # Step 2: Feature Engineering
        logger.info("\n[STEP 2] Feature Engineering")
        
        text_features = self.feature_engineer.extract_text_features(normalized_text)
        logger.info(f"Text features extracted: {len(text_features)} features")
        logger.info(f"  - Urgency Score: {text_features.get('urgency_score', 0):.3f}")
        logger.info(f"  - Financial Request: {text_features.get('financial_request_score', 0):.3f}")
        logger.info(f"  - PII Request: {text_features.get('pii_request_score', 0):.3f}")
        
        if url:
            url_features = self.feature_engineer.extract_url_features(url)
            logger.info(f"URL features extracted:")
            logger.info(f"  - URL Entropy: {url_features.get('url_entropy_score', 0):.3f}")
            logger.info(f"  - Suspicious Pattern: {url_features.get('suspicious_pattern_score', 0):.3f}")
        
        # Step 3: Rule Engine Detection
        logger.info("\n[STEP 3] Rule-Based Detection")
        
        phishing_score, phishing_rules = self.rule_engine.detect_phishing_indicators(text)
        logger.info(f"Phishing detection:")
        logger.info(f"  - Score: {phishing_score:.3f}")
        logger.info(f"  - Matched rules: {phishing_rules}")
        
        pii_score, pii_rules = self.rule_engine.detect_pii_requests(text)
        logger.info(f"PII request detection:")
        logger.info(f"  - Score: {pii_score:.3f}")
        logger.info(f"  - Matched rules: {pii_rules}")
        
        if url:
            url_score, url_rules = self.rule_engine.detect_malicious_url(url)
            logger.info(f"Malicious URL detection:")
            logger.info(f"  - Score: {url_score:.3f}")
            logger.info(f"  - Matched rules: {url_rules}")
        
        # Step 4: Comprehensive Rule Analysis
        logger.info("\n[STEP 4] Comprehensive Rule Analysis")
        
        rule_result = self.rule_engine.analyze(text, url, sender, claimed_brand)
        logger.info(f"Overall rule engine analysis:")
        logger.info(f"  - Risk Score: {rule_result.risk_score:.3f}")
        logger.info(f"  - Severity: {rule_result.severity}")
        logger.info(f"  - Matched Rules: {rule_result.matched_rules}")
        logger.info(f"  - Details: {rule_result.details}")
        
        # Step 5: Risk Scoring
        logger.info("\n[STEP 5] Final Risk Scoring")
        
        risk_score = self.risk_scorer.score(
            text=text,
            url=url,
            sender=sender,
            claimed_brand=claimed_brand,
            ml_probability=None  # Would come from ML model in production
        )
        
        logger.info(f"Final Risk Assessment:")
        logger.info(f"  - Overall Score: {risk_score.overall_score:.1f}/100")
        logger.info(f"  - Verdict: {risk_score.verdict.upper()}")
        logger.info(f"  - Color: {risk_score.color}")
        logger.info(f"  - Recommended Action: {risk_score.action}")
        logger.info(f"  - Component Breakdown:")
        for component, score in risk_score.component_scores.items():
            logger.info(f"    • {component}: {score:.1f}/100")
        logger.info(f"  - Contributing Factors:")
        for factor in risk_score.contributing_factors:
            logger.info(f"    • {factor}")
        
        logger.info("="*60 + "\n")
        
        return {
            'text': text,
            'url': url,
            'sender': sender,
            'brand': claimed_brand,
            'preprocessing': {
                'normalized': normalized_text,
                'preprocessed': preprocessed_text,
            },
            'features': {
                'text_features': text_features,
                'rule_detection': rule_result.risk_score,
            },
            'final_score': risk_score
        }


def run_comprehensive_demo():
    """Run comprehensive demo with multiple test cases"""
    
    logger.info("\n" + "█"*60)
    logger.info("█" + " "*58 + "█")
    logger.info("█" + "  AI-Powered Scam & Fraud Detection Assistant".center(58) + "█")
    logger.info("█" + "  Integrated Pipeline Demo".center(58) + "█")
    logger.info("█" + " "*58 + "█")
    logger.info("█"*60 + "\n")
    
    pipeline = ScamDetectionPipeline()
    
    # Test cases covering different scam types
    test_cases = [
        {
            "name": "Phishing Email - Account Suspension",
            "text": "URGENT ACTION REQUIRED! Your account has been suspended due to suspicious activity. Click here immediately to verify your password and security information to restore access to your account. This is critical.",
            "url": "http://paypa1.com/verify",
            "sender": "security@paypal-verify.com",
            "brand": "PayPal"
        },
        {
            "name": "SMS Phishing - Banking",
            "text": "Your bank account has been locked. Update your credit card info now: Click here. Limited time offer expires in 1 hour!",
            "url": "http://amaz0n-verify.com/update",
            "sender": "banking@secure-update.xyz",
            "brand": "Your Bank"
        },
        {
            "name": "Legitimate Email - Order Confirmation",
            "text": "Thank you for your order! Your delivery is being prepared and will arrive within 2-3 business days. Track your package using the link below.",
            "url": "https://www.amazon.com/track/order/12345",
            "sender": "orders@amazon.com",
            "brand": "Amazon"
        },
        {
            "name": "Suspicious Email - Tax Refund Scam",
            "text": "Congratulations! You have been selected to receive a tax refund of $3,400. Please confirm your SSN and date of birth to claim your refund immediately. Do not delay!",
            "url": "http://tax-refund-claimed.net/claim",
            "sender": "government@tax-service.ru",
            "brand": "IRS"
        }
    ]
    
    results = []
    
    for i, test in enumerate(test_cases, 1):
        logger.info(f"\n{'─'*60}")
        logger.info(f"TEST CASE {i}: {test['name']}")
        logger.info(f"{'─'*60}")
        
        result = pipeline.analyze_message(
            text=test['text'],
            url=test.get('url', ''),
            sender=test.get('sender', ''),
            claimed_brand=test.get('brand', '')
        )
        
        results.append({
            'name': test['name'],
            'score': result['final_score'].overall_score,
            'verdict': result['final_score'].verdict
        })
    
    # Summary
    logger.info("\n" + "="*60)
    logger.info("ANALYSIS SUMMARY")
    logger.info("="*60)
    
    for result in results:
        logger.info(f"{result['name']}")
        logger.info(f"  Score: {result['score']:.1f}/100 - Verdict: {result['verdict'].upper()}")
    
    logger.info("="*60 + "\n")
    
    # System information
    logger.info("System Configuration:")
    logger.info(f"  - Model Weights: Rule={Config.model.rule_engine_weight:.2f}, "
               f"ML={Config.model.classical_ml_weight:.2f}, NLP={Config.model.nlp_weight:.2f}")
    logger.info(f"  - Score Thresholds:")
    logger.info(f"    • Clean: 0-30")
    logger.info(f"    • Suspicious: 31-60")
    logger.info(f"    • High Risk: 61-80")
    logger.info(f"    • Confirmed Scam: 81-100")
    logger.info("\n")


def demo_feature_engineering():
    """Demo feature engineering pipeline"""
    logger.info("\n" + "="*60)
    logger.info("FEATURE ENGINEERING DEMO")
    logger.info("="*60 + "\n")
    
    engineer = FeatureEngineer()
    
    # Sample message
    sample_text = ("URGENT! Your Amazon account will be closed in 24 hours! "
                  "Verify your password and credit card information here: "
                  "http://amaz0n-verify.com/secure")
    
    logger.info("Sample text:")
    logger.info(f"  {sample_text}\n")
    
    # Extract all features
    features = engineer.engineer_features(text=sample_text, url="http://amaz0n-verify.com/secure")
    
    logger.info("Extracted Features:")
    for feature_name, feature_value in sorted(features.items()):
        logger.info(f"  {feature_name}: {feature_value:.4f}")
    
    logger.info("\n" + "="*60 + "\n")


if __name__ == "__main__":
    # Run comprehensive demo
    run_comprehensive_demo()
    
    # Run feature engineering demo
    demo_feature_engineering()
    
    logger.info("✓ Demo completed successfully!\n")
