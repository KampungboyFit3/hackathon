"""
Data loader and preparation utilities
"""
import os
import pandas as pd
import numpy as np
from pathlib import Path
from typing import Tuple, Optional
from sklearn.model_selection import train_test_split
import logging

from src.config import DATA_DIR, Config

logger = logging.getLogger(__name__)

class DataLoader:
    """Load and prepare datasets for training"""
    
    def __init__(self, data_dir: Path = DATA_DIR):
        self.data_dir = data_dir
        self.raw_dir = data_dir / "raw"
        self.processed_dir = data_dir / "processed"
        self.processed_dir.mkdir(parents=True, exist_ok=True)
        
    def load_sms_spam(self) -> pd.DataFrame:
        """
        Load SMS Spam Collection dataset
        Expected format: Two columns - label and text
        """
        sms_path = self.raw_dir / "sms_spam_collection.csv"
        
        if not sms_path.exists():
            logger.warning(f"SMS dataset not found at {sms_path}")
            return pd.DataFrame()
        
        try:
            df = pd.read_csv(sms_path, sep='\t', header=None, names=['label', 'text'])
            df['source'] = 'sms'
            df['label'] = df['label'].map({'ham': 0, 'spam': 1})  # 0=clean, 1=scam
            logger.info(f"Loaded SMS dataset with {len(df)} samples")
            return df
        except Exception as e:
            logger.error(f"Error loading SMS dataset: {e}")
            return pd.DataFrame()
    
    def load_enron_email(self) -> pd.DataFrame:
        """
        Load Enron email dataset
        Expected format: CSV with subject and body
        """
        email_path = self.raw_dir / "enron_emails.csv"
        
        if not email_path.exists():
            logger.warning(f"Enron dataset not found at {email_path}")
            return pd.DataFrame()
        
        try:
            df = pd.read_csv(email_path, nrows=50000)  # Limit for demo
            # Assume dataset has 'subject' and 'body' columns
            df['text'] = df.get('subject', '') + ' ' + df.get('body', '')
            df['source'] = 'email'
            df['label'] = 0  # Assuming Enron is mostly legitimate
            logger.info(f"Loaded Enron dataset with {len(df)} samples")
            return df[['label', 'text', 'source']]
        except Exception as e:
            logger.error(f"Error loading Enron dataset: {e}")
            return pd.DataFrame()
    
    def load_phishing_urls(self) -> pd.DataFrame:
        """
        Load phishing URL dataset
        This would typically come from PhishTank or OpenPhish
        """
        urls_path = self.raw_dir / "phishing_urls.csv"
        
        if not urls_path.exists():
            logger.warning(f"Phishing URLs dataset not found at {urls_path}")
            return pd.DataFrame()
        
        try:
            df = pd.read_csv(urls_path)
            df['source'] = 'url'
            # Assuming label column exists (1=malicious, 0=clean)
            logger.info(f"Loaded phishing URLs dataset with {len(df)} samples")
            return df
        except Exception as e:
            logger.error(f"Error loading phishing URLs dataset: {e}")
            return pd.DataFrame()
    
    def combine_datasets(self) -> pd.DataFrame:
        """Combine all datasets into unified training dataset"""
        dfs = []
        
        # Load SMS spam data
        sms_df = self.load_sms_spam()
        if not sms_df.empty:
            dfs.append(sms_df)
        
        # Load Enron email data
        email_df = self.load_enron_email()
        if not email_df.empty:
            dfs.append(email_df)
        
        if not dfs:
            logger.warning("No datasets loaded successfully")
            return pd.DataFrame()
        
        combined_df = pd.concat(dfs, ignore_index=True)
        logger.info(f"Combined dataset has {len(combined_df)} samples")
        
        # Add some synthetic phishing examples
        synthetic_scams = self._create_synthetic_scams()
        if not synthetic_scams.empty:
            combined_df = pd.concat([combined_df, synthetic_scams], ignore_index=True)
            logger.info(f"Added {len(synthetic_scams)} synthetic scam examples")
        
        return combined_df
    
    def _create_synthetic_scams(self, n_samples: int = 100) -> pd.DataFrame:
        """Create synthetic phishing/scam examples for training augmentation"""
        scam_phrases = [
            "Click here to verify your account now or it will be suspended",
            "Congratulations! You've won $1000. Claim your prize immediately",
            "Your payment failed. Update your credit card information urgently",
            "Suspicious activity on your account. Confirm your password",
            "Act now: Limited time offer for premium members only",
            "Your parcel delivery is pending. Confirm address now",
            "Urgent: Your bank account has been compromised. Call immediately",
            "You are eligible for a tax refund. Claim it now",
            "URGENT SECURITY ALERT: Unauthorized access detected on your account",
        ]
        
        synthetic_data = []
        for _ in range(n_samples):
            phrase = np.random.choice(scam_phrases)
            synthetic_data.append({
                'label': 1,  # Scam
                'text': phrase,
                'source': 'synthetic'
            })
        
        return pd.DataFrame(synthetic_data)
    
    def prepare_training_data(self, test_size: float = 0.2) -> Tuple[pd.DataFrame, pd.DataFrame]:
        """
        Load and split data into train/test sets
        
        Returns:
            Tuple of (train_df, test_df)
        """
        df = self.combine_datasets()
        
        if df.empty:
            logger.warning("Cannot prepare training data - no datasets available")
            return pd.DataFrame(), pd.DataFrame()
        
        # Remove duplicates
        df = df.drop_duplicates(subset=['text'], keep='first')
        
        # Filter out very short texts
        df = df[df['text'].str.len() > 5]
        
        # Handle missing values
        df = df.dropna(subset=['text', 'label'])
        
        # Shuffle
        df = df.sample(frac=1).reset_index(drop=True)
        
        # Split
        train_df, test_df = train_test_split(
            df, 
            test_size=test_size, 
            random_state=42,
            stratify=df['label']
        )
        
        logger.info(f"Training set: {len(train_df)} samples")
        logger.info(f"Test set: {len(test_df)} samples")
        logger.info(f"Class distribution (train): {train_df['label'].value_counts().to_dict()}")
        
        # Save splits
        train_df.to_csv(self.processed_dir / "train_data.csv", index=False)
        test_df.to_csv(self.processed_dir / "test_data.csv", index=False)
        
        return train_df, test_df
    
    def load_training_data(self) -> Tuple[pd.DataFrame, pd.DataFrame]:
        """Load pre-split training data"""
        train_path = self.processed_dir / "train_data.csv"
        test_path = self.processed_dir / "test_data.csv"
        
        if train_path.exists() and test_path.exists():
            return pd.read_csv(train_path), pd.read_csv(test_path)
        
        logger.info("No pre-split data found, preparing from raw data")
        return self.prepare_training_data()


if __name__ == "__main__":
    # Demo: Load and prepare data
    loader = DataLoader()
    print("\n=== Loading and preparing datasets ===\n")
    
    train_df, test_df = loader.prepare_training_data()
    
    print(f"\nTrain set shape: {train_df.shape}")
    print(f"Test set shape: {test_df.shape}")
    print(f"\nClass balance (train):\n{train_df['label'].value_counts()}")
