"""
Configuration settings for the Scam Detection AI system
"""
import os
from typing import Dict, List
from dataclasses import dataclass
from pathlib import Path

# Base paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
LOGS_DIR = BASE_DIR / "logs"

# Create directories if they don't exist
for dir_path in [DATA_DIR, MODELS_DIR, LOGS_DIR]:
    dir_path.mkdir(exist_ok=True)

@dataclass
class DatabaseConfig:
    """Database configuration"""
    host: str = os.getenv("DB_HOST", "localhost")
    port: int = int(os.getenv("DB_PORT", 5432))
    user: str = os.getenv("DB_USER", "scam_detector")
    password: str = os.getenv("DB_PASSWORD", "changeme")
    database: str = os.getenv("DB_NAME", "scam_detection_db")
    
    @property
    def url(self) -> str:
        return f"postgresql://{self.user}:{self.password}@{self.host}:{self.port}/{self.database}"

@dataclass
class RedisConfig:
    """Redis cache configuration"""
    host: str = os.getenv("REDIS_HOST", "localhost")
    port: int = int(os.getenv("REDIS_PORT", 6379))
    db: int = int(os.getenv("REDIS_DB", 0))
    
    @property
    def url(self) -> str:
        return f"redis://{self.host}:{self.port}/{self.db}"

@dataclass
class ModelConfig:
    """ML Model configuration"""
    # XGBoost
    xgb_n_estimators: int = 200
    xgb_max_depth: int = 8
    xgb_learning_rate: float = 0.1
    xgb_subsample: float = 0.8
    
    # DistilBERT
    bert_model_name: str = "distilbert-base-uncased"
    bert_max_length: int = 512
    bert_batch_size: int = 32
    bert_epochs: int = 3
    bert_learning_rate: float = 2e-5
    
    # Ensemble weights (must sum to 1.0)
    rule_engine_weight: float = 0.25
    classical_ml_weight: float = 0.30
    nlp_weight: float = 0.45

@dataclass
class ScoringConfig:
    """Risk scoring thresholds and configuration"""
    score_ranges: Dict[str, tuple] = None
    verdicts: Dict[str, str] = None
    
    def __post_init__(self):
        if self.score_ranges is None:
            self.score_ranges = {
                "clean": (0, 30),
                "suspicious": (31, 60),
                "high_risk": (61, 80),
                "confirmed_scam": (81, 100),
            }
        
        if self.verdicts is None:
            self.verdicts = {
                "clean": "Deliver normally",
                "suspicious": "Warn user",
                "high_risk": "Block + report",
                "confirmed_scam": "Block + threat intel",
            }

@dataclass
class APIConfig:
    """API configuration"""
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = os.getenv("DEBUG", "False").lower() == "true"
    rate_limit: int = 100  # requests per minute
    jwt_secret: str = os.getenv("JWT_SECRET", "your-secret-key-change-in-production")

@dataclass
class DataConfig:
    """Data handling configuration"""
    retention_days: int = 90
    pii_anonymization: bool = True
    audit_logging: bool = True
    datasets: Dict[str, Dict[str, str]] = None
    
    def __post_init__(self):
        if self.datasets is None:
            self.datasets = {
                "sms_spam": {
                    "source": "https://www.kaggle.com/datasets/uciml/sms-spam-collection",
                    "local": str(DATA_DIR / "raw/sms_spam_collection.csv"),
                },
                "enron_email": {
                    "source": "https://www.kaggle.com/datasets/wcukierski/enron-email-dataset",
                    "local": str(DATA_DIR / "raw/enron_emails.csv"),
                },
            }

class Config:
    """Master configuration class"""
    db = DatabaseConfig()
    redis = RedisConfig()
    model = ModelConfig()
    scoring = ScoringConfig()
    api = APIConfig()
    data = DataConfig()

# Export commonly used paths
__all__ = [
    "Config",
    "BASE_DIR",
    "DATA_DIR",
    "MODELS_DIR",
    "LOGS_DIR",
    "DatabaseConfig",
    "RedisConfig",
    "ModelConfig",
    "ScoringConfig",
    "APIConfig",
    "DataConfig",
]
