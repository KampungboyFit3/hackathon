"""
Risk scoring layer combining all detection methods
"""
from typing import Dict, Optional, List, Tuple
from dataclasses import dataclass
import logging
import numpy as np

from src.config import Config, ScoringConfig
from src.detection.rule_engine import RuleEngine, DetectionResult
from src.preprocessing.preprocess import FeatureEngineer

logger = logging.getLogger(__name__)

@dataclass
class RiskScore:
    """Standard risk score result"""
    overall_score: float  # 0-100
    verdict: str  # clean, suspicious, high_risk, confirmed_scam
    color: str  # green, orange, red, dark_red
    action: str  # What system should do
    component_scores: Dict[str, float]  # Breakdown by component
    contributing_factors: List[str]  # Top factors contributing to score

class RiskScorer:
    """
    Compute final risk scores from all detection layers
    Implements weighted aggregation of multiple detection methods
    """
    
    def __init__(self, config: ScoringConfig = Config.scoring):
        self.config = config
        self.rule_engine = RuleEngine()
        self.feature_engineer = FeatureEngineer()
        
        # Score mapping
        self.score_to_verdict = {
            'clean': (0, 30),
            'suspicious': (31, 60),
            'high_risk': (61, 80),
            'confirmed_scam': (81, 100),
        }
        
        self.score_to_color = {
            'clean': 'green',
            'suspicious': 'orange',
            'high_risk': 'red',
            'confirmed_scam': 'dark_red',
        }
    
    def get_verdict(self, score: float) -> Tuple[str, str, str]:
        """
        Get verdict, color, and action from score
        
        Returns:
            Tuple of (verdict, color, action)
        """
        for verdict, (min_score, max_score) in self.score_to_verdict.items():
            if min_score <= score <= max_score:
                color = self.score_to_color[verdict]
                action = self.config.verdicts[verdict]
                return verdict, color, action
        
        # Default to confirmed scam if score is 100
        return 'confirmed_scam', 'dark_red', self.config.verdicts['confirmed_scam']
    
    def calculate_rule_engine_score(self, text: str = "", url: str = "", 
                                   sender: str = "", claimed_brand: str = "") -> Tuple[float, List[str]]:
        """
        Calculate risk score from rule engine (0-1 normalized to 0-100)
        
        Returns:
            Tuple of (score_0_100, contributing_factors)
        """
        result = self.rule_engine.analyze(text, url, sender, claimed_brand)
        
        # Normalize to 0-100
        score = result.risk_score * 100
        
        factors = [f"Rule: {rule}" for rule in result.matched_rules[:3]]  # Top 3
        
        return score, factors
    
    def calculate_feature_score(self, features_dict: Dict[str, float]) -> Tuple[float, List[str]]:
        """
        Calculate risk score from features (0-100)
        High individual feature scores contribute to overall risk
        
        Returns:
            Tuple of (score_0_100, contributing_factors)
        """
        if not features_dict:
            return 0.0, []
        
        # Weight key features
        weighted_sum = 0.0
        weights = {
            'urgency_score': 0.25,
            'financial_request_score': 0.25,
            'pii_request_score': 0.30,
            'brand_mismatch_score': 0.15,
            'suspicious_pattern_score': 0.05,
        }
        
        top_contributors = []
        
        for feature_name, feature_value in features_dict.items():
            weight = weights.get(feature_name, 0.0)
            weighted_sum += feature_value * weight
            
            if feature_value > 0.3:  # Only add significant factors
                top_contributors.append((feature_name, feature_value))
        
        # Sort by value and take top 3
        top_contributors = sorted(top_contributors, key=lambda x: x[1], reverse=True)[:3]
        factors = [f"Feature: {name} ({val:.2f})" for name, val in top_contributors]
        
        # Normalize to 0-100
        score = min(weighted_sum, 1.0) * 100
        
        return score, factors
    
    def calculate_ml_score(self, ml_probability: Optional[float] = None) -> Tuple[float, List[str]]:
        """
        Calculate risk score from ML model prediction (0-100)
        
        Args:
            ml_probability: Probability from ML model (0-1)
            
        Returns:
            Tuple of (score_0_100, contributing_factors)
        """
        if ml_probability is None:
            return 0.0, []
        
        # Convert probability to 0-100 score
        score = ml_probability * 100
        
        factors = []
        if ml_probability > 0.7:
            factors.append("ML: High model confidence")
        elif ml_probability > 0.5:
            factors.append("ML: Moderate model confidence")
        
        return score, factors
    
    def score(self, text: str = "", url: str = "", sender: str = "", 
              claimed_brand: str = "", ml_probability: Optional[float] = None) -> RiskScore:
        """
        Compute final risk score using ensemble approach
        
        Args:
            text: Message body
            url: URL in message
            sender: Sender address
            claimed_brand: Brand claimed in message
            ml_probability: Pre-computed ML model probability (0-1)
            
        Returns:
            RiskScore object with final score and breakdown
        """
        
        # Get component scores
        rule_score, rule_factors = self.calculate_rule_engine_score(text, url, sender, claimed_brand)
        
        # Extract features for feature-based scoring
        features = self.feature_engineer.engineer_features(text, url, sender)
        feature_score, feature_factors = self.calculate_feature_score(features)
        
        # ML score (if provided)
        ml_score, ml_factors = self.calculate_ml_score(ml_probability)
        
        # Weighted ensemble scoring
        # Using config model weights normalized to 0-100 scale
        total_weight = (Config.model.rule_engine_weight + 
                       Config.model.classical_ml_weight + 
                       Config.model.nlp_weight)
        
        overall_score = (
            (rule_score * Config.model.rule_engine_weight) +
            (feature_score * Config.model.classical_ml_weight) +
            (ml_score * Config.model.nlp_weight)
        ) / total_weight
        
        # Ensure score is between 0 and 100
        overall_score = max(0, min(100, overall_score))
        
        # Get verdict
        verdict, color, action = self.get_verdict(overall_score)
        
        # Combine all factors
        all_factors = rule_factors + feature_factors + ml_factors
        contributing_factors = all_factors[:5]  # Top 5 factors
        
        return RiskScore(
            overall_score=overall_score,
            verdict=verdict,
            color=color,
            action=action,
            component_scores={
                'rule_engine': rule_score,
                'features': feature_score,
                'ml_model': ml_score,
            },
            contributing_factors=contributing_factors
        )


if __name__ == "__main__":
    # Demo
    scorer = RiskScorer()
    
    # Test cases
    test_cases = [
        {
            "text": "URGENT! Your account has been suspended. Click here to verify your password immediately!",
            "url": "http://paypa1.com/verify",
            "sender": "noreply@suspicious.com",
            "brand": "PayPal",
            "ml_probability": 0.85
        },
        {
            "text": "Your delivery is being prepared and will arrive soon.",
            "url": "",
            "sender": "orders@amazon.com",
            "brand": "Amazon",
            "ml_probability": 0.1
        }
    ]
    
    print("=== Risk Scoring Demo ===\n")
    
    for i, test in enumerate(test_cases, 1):
        print(f"Test Case {i}:")
        print(f"  Input: {test['text'][:50]}...\n")
        
        score = scorer.score(
            text=test["text"],
            url=test.get("url", ""),
            sender=test.get("sender", ""),
            claimed_brand=test.get("brand", ""),
            ml_probability=test.get("ml_probability", None)
        )
        
        print(f"  Overall Score: {score.overall_score:.1f}/100")
        print(f"  Verdict: {score.verdict}")
        print(f"  Color: {score.color}")
        print(f"  Action: {score.action}")
        print(f"  Component Scores: {score.component_scores}")
        print(f"  Contributing Factors: {score.contributing_factors}")
        print()
