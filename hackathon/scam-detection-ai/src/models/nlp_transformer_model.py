"""
DistilBERT NLP model for semantic scam detection
"""
import logging
from typing import Tuple, Dict, List, Optional
from pathlib import Path
import numpy as np
import pandas as pd

import torch
from torch.utils.data import Dataset, DataLoader
from transformers import DistilBertTokenizer, DistilBertForSequenceClassification, AdamW
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score

from src.config import Config, MODELS_DIR

logger = logging.getLogger(__name__)

# Check for GPU
DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
logger.info(f"Using device: {DEVICE}")

class TextDataset(Dataset):
    """PyTorch dataset for text classification"""
    
    def __init__(self, texts: List[str], labels: List[int], tokenizer, max_length: int = 512):
        self.texts = texts
        self.labels = labels
        self.tokenizer = tokenizer
        self.max_length = max_length
    
    def __len__(self):
        return len(self.texts)
    
    def __getitem__(self, idx):
        text = self.texts[idx]
        label = self.labels[idx]
        
        encoding = self.tokenizer(
            text,
            max_length=self.max_length,
            padding='max_length',
            truncation=True,
            return_tensors='pt'
        )
        
        return {
            'input_ids': encoding['input_ids'].squeeze(),
            'attention_mask': encoding['attention_mask'].squeeze(),
            'label': torch.tensor(label, dtype=torch.long)
        }


class DistilBERTScamDetector:
    """DistilBERT-based transformer model for scam detection"""
    
    def __init__(self, model_name: str = "distilbert-base-uncased", model_dir: Path = MODELS_DIR):
        self.model_name = model_name
        self.model_dir = model_dir
        self.model_dir.mkdir(parents=True, exist_ok=True)
        
        self.tokenizer = DistilBertTokenizer.from_pretrained(model_name)
        self.model = DistilBertForSequenceClassification.from_pretrained(
            model_name,
            num_labels=2,  # Binary classification: scam or not
            problem_type="single_label_classification"
        )
        self.model.to(DEVICE)
        
        logger.info(f"Loaded {model_name} model")
    
    def prepare_dataloader(self, texts: List[str], labels: List[int], 
                          batch_size: int = 32, shuffle: bool = True) -> DataLoader:
        """Prepare PyTorch DataLoader from texts and labels"""
        dataset = TextDataset(texts, labels, self.tokenizer, Config.model.bert_max_length)
        return DataLoader(dataset, batch_size=batch_size, shuffle=shuffle)
    
    def train(self, train_dataloader: DataLoader, val_dataloader: Optional[DataLoader] = None,
              epochs: int = 3, learning_rate: float = 2e-5) -> Dict[str, List[float]]:
        """
        Train the model
        
        Returns:
            Dictionary with training metrics
        """
        optimizer = AdamW(self.model.parameters(), lr=learning_rate)
        criterion = torch.nn.CrossEntropyLoss()
        
        training_history = {
            'train_loss': [],
            'train_acc': [],
            'val_loss': [],
            'val_acc': []
        }
        
        self.model.train()
        
        for epoch in range(epochs):
            logger.info(f"\nEpoch {epoch + 1}/{epochs}")
            
            # Training phase
            total_loss = 0
            total_correct = 0
            total_samples = 0
            
            for batch_idx, batch in enumerate(train_dataloader):
                input_ids = batch['input_ids'].to(DEVICE)
                attention_mask = batch['attention_mask'].to(DEVICE)
                labels = batch['label'].to(DEVICE)
                
                optimizer.zero_grad()
                
                outputs = self.model(
                    input_ids=input_ids,
                    attention_mask=attention_mask,
                    labels=labels
                )
                
                loss = outputs.loss
                loss.backward()
                optimizer.step()
                
                # Calculate accuracy
                predictions = torch.argmax(outputs.logits, dim=1)
                correct = (predictions == labels).sum().item()
                
                total_loss += loss.item()
                total_correct += correct
                total_samples += labels.size(0)
                
                if (batch_idx + 1) % 10 == 0:
                    logger.info(f"  Batch {batch_idx + 1}/{len(train_dataloader)} - "
                               f"Loss: {loss.item():.4f}")
            
            avg_train_loss = total_loss / len(train_dataloader)
            avg_train_acc = total_correct / total_samples
            
            training_history['train_loss'].append(avg_train_loss)
            training_history['train_acc'].append(avg_train_acc)
            
            logger.info(f"  Train Loss: {avg_train_loss:.4f}, Accuracy: {avg_train_acc:.4f}")
            
            # Validation phase
            if val_dataloader:
                val_loss, val_acc = self.evaluate(val_dataloader)
                training_history['val_loss'].append(val_loss)
                training_history['val_acc'].append(val_acc)
                logger.info(f"  Val Loss: {val_loss:.4f}, Accuracy: {val_acc:.4f}")
        
        return training_history
    
    def evaluate(self, dataloader: DataLoader) -> Tuple[float, float]:
        """Evaluate model on a dataset"""
        self.model.eval()
        
        total_loss = 0
        total_correct = 0
        total_samples = 0
        
        with torch.no_grad():
            for batch in dataloader:
                input_ids = batch['input_ids'].to(DEVICE)
                attention_mask = batch['attention_mask'].to(DEVICE)
                labels = batch['label'].to(DEVICE)
                
                outputs = self.model(
                    input_ids=input_ids,
                    attention_mask=attention_mask,
                    labels=labels
                )
                
                loss = outputs.loss
                
                predictions = torch.argmax(outputs.logits, dim=1)
                correct = (predictions == labels).sum().item()
                
                total_loss += loss.item()
                total_correct += correct
                total_samples += labels.size(0)
        
        avg_loss = total_loss / len(dataloader)
        accuracy = total_correct / total_samples
        
        return avg_loss, accuracy
    
    def predict(self, texts: List[str], batch_size: int = 32) -> Tuple[np.ndarray, np.ndarray]:
        """
        Predict on texts
        
        Returns:
            Tuple of (predictions, probabilities)
        """
        self.model.eval()
        
        dataloader = self.prepare_dataloader(texts, [0]*len(texts), batch_size=batch_size, shuffle=False)
        
        all_predictions = []
        all_probabilities = []
        
        with torch.no_grad():
            for batch in dataloader:
                input_ids = batch['input_ids'].to(DEVICE)
                attention_mask = batch['attention_mask'].to(DEVICE)
                
                outputs = self.model(
                    input_ids=input_ids,
                    attention_mask=attention_mask
                )
                
                logits = outputs.logits
                probabilities = torch.softmax(logits, dim=1)
                predictions = torch.argmax(logits, dim=1)
                
                all_predictions.extend(predictions.cpu().numpy())
                all_probabilities.extend(probabilities[:, 1].cpu().numpy())  # Prob of class 1 (scam)
        
        return np.array(all_predictions), np.array(all_probabilities)
    
    def save(self):
        """Save model and tokenizer"""
        model_path = self.model_dir / "distilbert_model"
        self.model.save_pretrained(model_path)
        self.tokenizer.save_pretrained(model_path)
        logger.info(f"Model saved to {model_path}")
    
    def load(self):
        """Load model and tokenizer"""
        model_path = self.model_dir / "distilbert_model"
        try:
            self.model = DistilBertForSequenceClassification.from_pretrained(model_path)
            self.tokenizer = DistilBertTokenizer.from_pretrained(model_path)
            self.model.to(DEVICE)
            self.model.eval()
            logger.info(f"Model loaded from {model_path}")
            return True
        except Exception as e:
            logger.error(f"Error loading model: {e}")
            return False


class NLPPipeline:
    """High-level NLP pipeline for scam detection"""
    
    def __init__(self):
        self.detector = DistilBERTScamDetector()
    
    def train_from_dataframe(self, train_df: pd.DataFrame, val_df: Optional[pd.DataFrame] = None,
                            epochs: int = 3, batch_size: int = 32) -> Dict:
        """Train from pandas DataFrame"""
        logger.info("Preparing training data...")
        
        train_texts = train_df['text'].tolist()
        train_labels = train_df['label'].tolist()
        
        train_loader = self.detector.prepare_dataloader(train_texts, train_labels, batch_size)
        
        val_loader = None
        if val_df is not None:
            val_texts = val_df['text'].tolist()
            val_labels = val_df['label'].tolist()
            val_loader = self.detector.prepare_dataloader(val_texts, val_labels, batch_size, shuffle=False)
        
        logger.info("Starting training...")
        history = self.detector.train(train_loader, val_loader, epochs)
        
        self.detector.save()
        
        return history
    
    def predict_proba(self, texts: List[str]) -> np.ndarray:
        """Get probability of scam for texts"""
        _, proba = self.detector.predict(texts)
        return proba


if __name__ == "__main__":
    # Demo
    from src.data.loader import DataLoader
    
    logger = logging.getLogger("__main__")
    logger.setLevel(logging.INFO)
    
    handler = logging.StreamHandler()
    handler.setLevel(logging.INFO)
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    print("\n=== DistilBERT Model Demo ===\n")
    
    # Load sample data
    print("Loading data...")
    loader = DataLoader()
    train_df, test_df = loader.prepare_training_data(test_size=0.2)
    
    if not train_df.empty:
        # Split training data for validation
        val_split = int(len(train_df) * 0.1)
        val_df = train_df[:val_split]
        train_df_small = train_df[val_split:]
        
        # Train NLP model (using small dataset for demo)
        pipeline = NLPPipeline()
        history = pipeline.train_from_dataframe(train_df_small, val_df, epochs=1, batch_size=16)
        
        print("\n=== Training Complete ===")
        print(f"Final Train Accuracy: {history['train_acc'][-1]:.4f}")
        if history['val_acc']:
            print(f"Final Val Accuracy: {history['val_acc'][-1]:.4f}")
        
        # Test predictions
        print("\nTesting predictions...")
        sample_texts = test_df['text'].head(5).tolist()
        predictions, probabilities = pipeline.detector.predict(sample_texts)
        
        for i, (text, pred, prob) in enumerate(zip(sample_texts, predictions, probabilities)):
            print(f"\nSample {i+1}: {text[:50]}...")
            print(f"  Prediction: {'SCAM' if pred == 1 else 'CLEAN'}")
            print(f"  Probability: {prob:.4f}")
    else:
        print("No data available for training")
