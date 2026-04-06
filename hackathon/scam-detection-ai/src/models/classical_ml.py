"""
Classical ML models for scam detection
"""
import pickle
import logging
from typing import Dict, Tuple, Optional
import numpy as np
import pandas as pd
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

import xgboost as xgb

from src.config import Config, MODELS_DIR
from src.preprocessing.preprocess import FeatureEngineer
from src.data.loader import DataLoader

logger = logging.getLogger(__name__)

class ClassicalMLModels:
    """Train and manage XGBoost and Random Forest models"""
    
    def __init__(self, model_dir: Path = MODELS_DIR):
        self.model_dir = model_dir
        self.model_dir.mkdir(parents=True, exist_ok=True)
        
        self.xgb_model = None
        self.rf_model = None
        self.scaler = None
        self.feature_names = None
        
        self.feature_engineer = FeatureEngineer()
    
    def extract_features_from_dataframe(self, df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray, list]:
        """
        Extract features from dataframe of texts
        
        Returns:
            Tuple of (feature_matrix, labels, feature_names)
        """
        feature_list = []
        
        for idx, row in df.iterrows():
            text = row.get('text', '')
            features = self.feature_engineer.engineer_features(text=text)
            feature_list.append(features)
        
        # Convert to DataFrame for easier handling
        features_df = pd.DataFrame(feature_list)
        feature_names = features_df.columns.tolist()
        
        # Handle missing values
        features_df = features_df.fillna(0)
        
        # Handle any NaN or inf values
        features_df = features_df.replace([np.inf, -np.inf], 0)
        
        X = features_df.values
        y = df['label'].values
        
        logger.info(f"Extracted features shape: {X.shape}")
        logger.info(f"Feature names: {feature_names}")
        logger.info(f"Labels distribution: {pd.Series(y).value_counts().to_dict()}")
        
        return X, y, feature_names
    
    def train_xgboost(self, X_train: np.ndarray, y_train: np.ndarray) -> xgb.XGBClassifier:
        """Train XGBoost model"""
        logger.info("Training XGBoost model...")
        
        model = xgb.XGBClassifier(
            n_estimators=Config.model.xgb_n_estimators,
            max_depth=Config.model.xgb_max_depth,
            learning_rate=Config.model.xgb_learning_rate,
            subsample=Config.model.xgb_subsample,
            random_state=42,
            verbose=1,
            use_label_encoder=False,
            eval_metric='logloss'
        )
        
        model.fit(X_train, y_train)
        self.xgb_model = model
        
        logger.info("XGBoost training complete")
        return model
    
    def train_random_forest(self, X_train: np.ndarray, y_train: np.ndarray) -> RandomForestClassifier:
        """Train Random Forest model"""
        logger.info("Training Random Forest model...")
        
        model = RandomForestClassifier(
            n_estimators=200,
            max_depth=15,
            min_samples_split=5,
            random_state=42,
            n_jobs=-1,
            verbose=1
        )
        
        model.fit(X_train, y_train)
        self.rf_model = model
        
        logger.info("Random Forest training complete")
        return model
    
    def evaluate_model(self, model, X_test: np.ndarray, y_test: np.ndarray, 
                      model_name: str = "Model") -> Dict[str, float]:
        """
        Evaluate model performance
        
        Returns:
            Dictionary of metrics
        """
        y_pred = model.predict(X_test)
        y_pred_proba = model.predict_proba(X_test)[:, 1]
        
        metrics = {
            'precision': precision_score(y_test, y_pred, zero_division=0),
            'recall': recall_score(y_test, y_pred, zero_division=0),
            'f1': f1_score(y_test, y_pred, zero_division=0),
            'roc_auc': roc_auc_score(y_test, y_pred_proba) if len(np.unique(y_test)) > 1 else 0,
        }
        
        cm = confusion_matrix(y_test, y_pred)
        
        logger.info(f"\n{model_name} Evaluation:")
        logger.info(f"  Precision: {metrics['precision']:.4f}")
        logger.info(f"  Recall: {metrics['recall']:.4f}")
        logger.info(f"  F1-Score: {metrics['f1']:.4f}")
        logger.info(f"  ROC-AUC: {metrics['roc_auc']:.4f}")
        logger.info(f"  Confusion Matrix:\n{cm}")
        
        return metrics
    
    def predict(self, X: np.ndarray, aggregate: bool = True) -> Tuple[np.ndarray, np.ndarray]:
        """
        Predict using trained models
        
        Args:
            X: Feature matrix
            aggregate: If True, return average probabilities from both models
            
        Returns:
            Tuple of (predictions, probabilities)
        """
        if self.xgb_model is None or self.rf_model is None:
            logger.warning("Models not trained yet")
            return None, None
        
        xgb_proba = self.xgb_model.predict_proba(X)[:, 1]
        rf_proba = self.rf_model.predict_proba(X)[:, 1]
        
        if aggregate:
            # Average the probabilities
            avg_proba = (xgb_proba + rf_proba) / 2
            predictions = (avg_proba > 0.5).astype(int)
            return predictions, avg_proba
        else:
            return (xgb_proba, rf_proba), (xgb_proba, rf_proba)
    
    def save_models(self):
        """Save trained models to disk"""
        if self.xgb_model:
            xgb_path = self.model_dir / "xgboost_model.pkl"
            with open(xgb_path, 'wb') as f:
                pickle.dump(self.xgb_model, f)
            logger.info(f"XGBoost model saved to {xgb_path}")
        
        if self.rf_model:
            rf_path = self.model_dir / "random_forest_model.pkl"
            with open(rf_path, 'wb') as f:
                pickle.dump(self.rf_model, f)
            logger.info(f"Random Forest model saved to {rf_path}")
        
        if self.feature_names:
            features_path = self.model_dir / "feature_names.pkl"
            with open(features_path, 'wb') as f:
                pickle.dump(self.feature_names, f)
            logger.info(f"Feature names saved to {features_path}")
    
    def load_models(self):
        """Load pre-trained models from disk"""
        try:
            xgb_path = self.model_dir / "xgboost_model.pkl"
            if xgb_path.exists():
                with open(xgb_path, 'rb') as f:
                    self.xgb_model = pickle.load(f)
                logger.info("XGBoost model loaded")
            
            rf_path = self.model_dir / "random_forest_model.pkl"
            if rf_path.exists():
                with open(rf_path, 'rb') as f:
                    self.rf_model = pickle.load(f)
                logger.info("Random Forest model loaded")
            
            features_path = self.model_dir / "feature_names.pkl"
            if features_path.exists():
                with open(features_path, 'rb') as f:
                    self.feature_names = pickle.load(f)
                logger.info("Feature names loaded")
            
            return self.xgb_model is not None and self.rf_model is not None
        except Exception as e:
            logger.error(f"Error loading models: {e}")
            return False
    
    def full_training_pipeline(self, train_data: pd.DataFrame, test_data: pd.DataFrame):
        """Full training pipeline from data to evaluation"""
        logger.info("\n=== Starting Full Training Pipeline ===\n")
        
        # Extract features
        logger.info("Extracting features from training data...")
        X_train, y_train, feature_names = self.extract_features_from_dataframe(train_data)
        self.feature_names = feature_names
        
        logger.info("Extracting features from test data...")
        X_test, y_test, _ = self.extract_features_from_dataframe(test_data)
        
        # Scale features
        logger.info("Scaling features...")
        self.scaler = StandardScaler()
        X_train = self.scaler.fit_transform(X_train)
        X_test = self.scaler.transform(X_test)
        
        # Train models
        self.train_xgboost(X_train, y_train)
        self.train_random_forest(X_train, y_train)
        
        # Evaluate
        xgb_metrics = self.evaluate_model(self.xgb_model, X_test, y_test, "XGBoost")
        rf_metrics = self.evaluate_model(self.rf_model, X_test, y_test, "Random Forest")
        
        # Save models
        self.save_models()
        
        return {
            'xgb_metrics': xgb_metrics,
            'rf_metrics': rf_metrics,
            'feature_names': feature_names,
            'test_size': len(X_test)
        }


if __name__ == "__main__":
    # Demo: Train models
    logger = logging.getLogger("__main__")
    logger.setLevel(logging.INFO)
    
    handler = logging.StreamHandler()
    handler.setLevel(logging.INFO)
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    print("\n=== Classical ML Model Training Demo ===\n")
    
    # Load data
    print("Loading data...")
    loader = DataLoader()
    train_data, test_data = loader.prepare_training_data()
    
    if not train_data.empty:
        # Train models
        ml_models = ClassicalMLModels()
        results = ml_models.full_training_pipeline(train_data, test_data)
        
        print("\n=== Training Results ===")
        print(f"XGBoost Metrics: {results['xgb_metrics']}")
        print(f"Random Forest Metrics: {results['rf_metrics']}")
        print(f"Test samples: {results['test_size']}")
    else:
        print("No training data available")
