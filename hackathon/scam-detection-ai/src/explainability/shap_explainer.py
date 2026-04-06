"""
SHAP-based explainability for model predictions
Provides interpretable breakdown of risk factors
"""
import logging
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass
import numpy as np
import shap

logger = logging.getLogger(__name__)

@dataclass
class ExplainabilityReport:
    """Complete explainability report for a prediction"""
    prediction_id: str
    overall_score: float
    verdict: str
    shap_values: Dict[str, float]  # Feature name -> SHAP value
    base_value: float
    top_contributors: List[Tuple[str, float]]
    explanation_text: str
    waterfall_data: Dict  # For visualization


class SHAPExplainer:
    """Generate SHAP-based explanations for predictions"""
    
    def __init__(self, model, background_data: Optional[np.ndarray] = None):
        """
        Initialize SHAP explainer
        
        Args:
            model: Trained model with predict_proba method
            background_data: Background data for SHAP KernelExplainer
        """
        self.model = model
        
        # Use KernelExplainer as it works with any model
        if background_data is not None:
            # Sample background data if too large
            if len(background_data) > 100:
                indices = np.random.choice(len(background_data), 100, replace=False)
                background_data = background_data[indices]
            self.explainer = shap.KernelExplainer(
                model.predict_proba,
                background_data
            )
        else:
            self.explainer = None
        
        logger.info("SHAP explainer initialized")
    
    def explain_prediction(self, x: np.ndarray, feature_names: List[str],
                          instance_id: str = "") -> Dict:
        """
        Generate SHAP explanation for a single prediction
        
        Args:
            x: Feature vector (shape: (n_features,))
            feature_names: Names of features
            instance_id: Identifier for this prediction
            
        Returns:
            Dictionary with explanation data
        """
        if self.explainer is None:
            logger.warning("Explainer not initialized, returning basic explanation")
            return self._basic_explanation(x, feature_names, instance_id)
        
        try:
            # Get SHAP values for the instance
            shap_values = self.explainer.shap_values(x.reshape(1, -1))
            
            # For binary classification, take the positive class
            if isinstance(shap_values, list):
                shap_values = shap_values[1]
            else:
                shap_values = shap_values[0]
            
            # Get base value (expected model output)
            base_value = self.explainer.expected_value
            if isinstance(base_value, list):
                base_value = base_value[1]
            
            # Create explanation
            return self._format_shap_explanation(
                shap_values, base_value, x, feature_names, instance_id
            )
        except Exception as e:
            logger.error(f"Error generating SHAP explanation: {e}")
            return self._basic_explanation(x, feature_names, instance_id)
    
    def _format_shap_explanation(self, shap_values: np.ndarray, base_value: float,
                                x: np.ndarray, feature_names: List[str],
                                instance_id: str) -> Dict:
        """Format SHAP values into readable explanation"""
        
        # Create feature contribution dict
        contributions = {}
        for i, feature_name in enumerate(feature_names):
            if i < len(shap_values):
                contributions[feature_name] = {
                    'shap_value': float(shap_values[i]),
                    'feature_value': float(x[i]) if i < len(x) else 0.0
                }
        
        # Sort by absolute SHAP value
        sorted_contributions = sorted(
            contributions.items(),
            key=lambda x: abs(x[1]['shap_value']),
            reverse=True
        )
        
        # Top contributors
        top_contributors = [(name, data['shap_value']) for name, data in sorted_contributions[:5]]
        
        # Generate text explanation
        explanation_text = self._generate_explanation_text(top_contributors, base_value)
        
        return {
            'instance_id': instance_id,
            'base_value': float(base_value),
            'shap_values': contributions,
            'top_contributors': top_contributors,
            'explanation': explanation_text,
            'waterfall_data': {
                'base_value': float(base_value),
                'features': sorted_contributions[:10]  # Top 10 for waterfall chart
            }
        }
    
    def _basic_explanation(self, x: np.ndarray, feature_names: List[str],
                          instance_id: str) -> Dict:
        """Fallback basic explanation without SHAP"""
        
        # Simple feature importance (based on feature values)
        importance = {}
        for i, feature_name in enumerate(feature_names):
            if i < len(x):
                importance[feature_name] = float(x[i])
        
        # Sort by value
        sorted_importance = sorted(
            importance.items(),
            key=lambda x: abs(x[1]),
            reverse=True
        )
        
        top_contributors = [(name, value) for name, value in sorted_importance[:5]]
        
        return {
            'instance_id': instance_id,
            'base_value': 0.5,
            'shap_values': importance,
            'top_contributors': top_contributors,
            'explanation': "Feature importance determined by feature values.",
            'waterfall_data': {
                'base_value': 0.5,
                'features': sorted_importance[:10]
            }
        }
    
    def _generate_explanation_text(self, top_contributors: List[Tuple[str, float]],
                                  base_value: float) -> str:
        """Generate human-readable explanation text"""
        
        lines = []
        lines.append(f"Base risk score: {base_value:.2%}")
        lines.append("\nTop risk factors:")
        
        for i, (feature_name, shap_value) in enumerate(top_contributors, 1):
            direction = "increases" if shap_value > 0 else "decreases"
            magnitude = abs(shap_value)
            
            # Map feature names to human readable descriptions
            descriptions = {
                'urgency_score': 'Urgent language detected',
                'financial_request_score': 'Financial information requested',
                'pii_request_score': 'Personal information requested',
                'url_entropy_score': 'Suspicious URL pattern',
                'brand_mismatch_score': 'Brand domain mismatch',
                'url_length_score': 'Unusual URL length',
                'suspicious_pattern_score': 'Homoglyph/spoofing pattern',
                'sender_brand_mismatch': 'Sender-brand inconsistency',
                'text_length': 'Text length anomaly',
            }
            
            description = descriptions.get(feature_name, feature_name)
            lines.append(f"{i}. {description} ({direction} risk by {magnitude:.2%})")
        
        return "\n".join(lines)


class ExplainabilityEngine:
    """High-level engine for generating explanations"""
    
    def __init__(self, model, feature_names: List[str], background_data: Optional[np.ndarray] = None):
        self.explainer = SHAPExplainer(model, background_data)
        self.feature_names = feature_names
    
    def explain(self, x: np.ndarray, instance_id: str = "") -> Dict:
        """
        Generate explanation for a prediction
        
        Args:
            x: Feature vector
            instance_id: Identifier for tracking
            
        Returns:
            Explainability report as dictionary
        """
        return self.explainer.explain_prediction(x, self.feature_names, instance_id)
    
    def explain_batch(self, X: np.ndarray, instance_ids: Optional[List[str]] = None) -> List[Dict]:
        """
        Generate explanations for multiple predictions
        
        Args:
            X: Feature matrix (n_samples, n_features)
            instance_ids: List of IDs for tracking
            
        Returns:
            List of explanation dictionaries
        """
        if instance_ids is None:
            instance_ids = [f"sample_{i}" for i in range(len(X))]
        
        explanations = []
        for i, (x, instance_id) in enumerate(zip(X, instance_ids)):
            logger.info(f"Explaining sample {i+1}/{len(X)}")
            explanation = self.explain(x, instance_id)
            explanations.append(explanation)
        
        return explanations


def format_waterfall_explanation(explanation: Dict) -> str:
    """Format explanation for display as waterfall chart description"""
    
    lines = []
    lines.append("=" * 60)
    lines.append(f"RISK ASSESSMENT EXPLANATION")
    lines.append("=" * 60)
    lines.append(f"\nInstance ID: {explanation.get('instance_id', 'N/A')}")
    lines.append(f"Base Risk Score: {explanation['base_value']:.2%}")
    lines.append("\n" + explanation['explanation'])
    lines.append("\nDetailed Factor Breakdown:")
    
    for feature_name, shap_value in explanation['top_contributors']:
        contribution = "+" if shap_value > 0 else "-"
        lines.append(f"  {contribution} {feature_name}: {abs(shap_value):.4f}")
    
    lines.append("=" * 60)
    
    return "\n".join(lines)


if __name__ == "__main__":
    # Demo
    logger = logging.getLogger("__main__")
    logger.setLevel(logging.INFO)
    
    handler = logging.StreamHandler()
    handler.setLevel(logging.INFO)
    formatter = logging.Formatter('%(levelname)s - %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    print("\n=== SHAP Explainability Demo ===\n")
    
    # Create dummy model and data
    class DummyModel:
        def predict_proba(self, X):
            # Return dummy probability predictions
            return np.random.rand(len(X), 2)
    
    # Create feature names
    feature_names = [
        'urgency_score', 'financial_request_score', 'pii_request_score',
        'url_entropy_score', 'brand_mismatch_score', 'text_length',
        'url_length_score', 'suspicious_pattern_score', 'sender_brand_mismatch'
    ]
    
    # Create dummy background data
    background_data = np.random.rand(50, len(feature_names))
    
    # Create explainer
    model = DummyModel()
    explainer = SHAPExplainer(model, background_data)
    
    # Create sample feature vector
    sample_x = np.array([0.8, 0.6, 0.7, 0.5, 0.4, 0.3, 0.6, 0.5, 0.4])
    
    # Get explanation
    explanation = explainer.explain_prediction(sample_x, feature_names, "demo_001")
    
    # Display
    print(format_waterfall_explanation(explanation))
